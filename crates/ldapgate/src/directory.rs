//! LDAP directory abstraction and the production LDAP backend.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tracing::{debug, warn};

use crate::config::LdapConfig;

const MIN_AUTH_TIME: Duration = Duration::from_millis(500);

#[derive(Clone, Debug)]
pub struct AuthenticatedUser {
    pub username: String,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
    pub dn: Option<String>,
}

#[derive(Debug, Error)]
pub enum DirectoryError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("directory unavailable: {0}")]
    Unavailable(String),
    #[error("directory configuration invalid: {0}")]
    Configuration(String),
}

#[async_trait]
pub trait Directory: Send + Sync {
    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<AuthenticatedUser, DirectoryError>;

    /// Replace the local allowlist without a restart. The default keeps the
    /// directory unchanged for custom backends.
    fn replace_allowed_users(&self, _users: &[String]) -> Result<(), DirectoryError> {
        Ok(())
    }
}

pub struct LdapDirectory {
    config: LdapConfig,
    allowed: std::sync::RwLock<Option<std::collections::HashSet<String>>>,
    pool: ServicePool,
}

impl LdapDirectory {
    pub fn new(config: LdapConfig) -> Result<Self, DirectoryError> {
        config
            .validate()
            .map_err(|error| DirectoryError::Configuration(error.to_string()))?;
        let settings = build_settings(&config)?;
        let pool = ServicePool {
            config: config.clone(),
            settings,
            idle: Mutex::new(Vec::new()),
            permits: Arc::new(Semaphore::new(config.pool_size)),
            keepalive: Duration::from_secs(config.pool_keepalive),
        };
        let allowed = if config.allowed_users.is_empty() {
            None
        } else {
            Some(config.allowed_set())
        };
        Ok(Self {
            config,
            allowed: std::sync::RwLock::new(allowed),
            pool,
        })
    }

    async fn search_service(
        &self,
        base: &str,
        filter: &str,
        attributes: Vec<&str>,
    ) -> Result<
        (
            Vec<ldap3::ResultEntry>,
            ldap3::LdapResult,
            ServiceConnection<'_>,
        ),
        DirectoryError,
    > {
        let mut last_error = None;
        for attempt in 0..2 {
            let mut service = self.pool.acquire().await?;
            let result = service
                .ldap_mut()
                .search(base, Scope::Subtree, filter, attributes.clone())
                .await;
            match result {
                Ok(result) => match result.success() {
                    Ok((entries, result)) => return Ok((entries, result, service)),
                    Err(error) => last_error = Some(error.to_string()),
                },
                Err(error) => last_error = Some(error.to_string()),
            }
            service.release(false).await;
            if attempt == 1 {
                break;
            }
        }
        Err(DirectoryError::Unavailable(
            last_error.expect("search error"),
        ))
    }

    async fn authenticate_inner(
        &self,
        username: &str,
        password: &str,
    ) -> Result<AuthenticatedUser, DirectoryError> {
        let started = Instant::now();
        let username = username.trim();
        if username.is_empty()
            || password.is_empty()
            || username.len() > 256
            || password.len() > 1024
        {
            return Err(reject(started).await);
        }
        let normalized = username.to_ascii_lowercase();
        let denied_by_allowlist = self
            .allowed
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(&normalized));
        if denied_by_allowlist {
            debug!("user is not in the LDAPGate allowlist");
            return Err(reject(started).await);
        }

        let filter = self
            .config
            .user_filter
            .replace("{username}", &escape_filter(username));
        let (mut entries, result, mut service) = self
            .search_service(
                &self.config.base_dn,
                &filter,
                vec!["cn", "displayName", "memberOf"],
            )
            .await?;
        if entries.is_empty() && self.config.follow_referrals {
            for referral in &result.refs {
                if let Some(followed) = follow_referral(
                    &self.config,
                    &self.pool.settings,
                    &self.config.base_dn,
                    &filter,
                    &["cn", "displayName", "memberOf"],
                    referral,
                )
                .await
                {
                    entries = followed;
                    break;
                }
            }
        }
        if entries.len() != 1 {
            service.release(true).await;
            let count = entries.len();
            if count > 1 {
                let message = "LDAP user_filter returned multiple entries; refusing a login";
                warn!(count, "{message}");
            }
            return Err(reject(started).await);
        }
        let entry = SearchEntry::construct(entries.into_iter().next().expect("one entry"));
        let user_dn = entry.dn.clone();
        let display_name =
            attribute(&entry.attrs, "displayName").or_else(|| attribute(&entry.attrs, "cn"));
        let groups = entry
            .attrs
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("memberOf"))
            .map(|(_, values)| values.clone())
            .unwrap_or_default();

        if let Err(error) = bind_as(&self.pool.settings, &self.config.url, &user_dn, password).await
        {
            service.release(true).await;
            return match error {
                DirectoryError::InvalidCredentials => Err(reject(started).await),
                other => Err(other),
            };
        }

        if let Some(group_dn) = self
            .config
            .group_dn
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            let member = group_contains(
                service.ldap_mut(),
                &self.config,
                &self.pool.settings,
                group_dn,
                &user_dn,
            )
            .await;
            match member {
                Ok(true) => {}
                Ok(false) => {
                    service.release(true).await;
                    debug!("user is not a member of the required group");
                    return Err(reject(started).await);
                }
                Err(error) => {
                    service.release(false).await;
                    warn!(error = %error, "LDAP group membership search failed");
                    return Err(error);
                }
            }
        }
        service.release(true).await;
        pad(started).await;
        Ok(AuthenticatedUser {
            username: normalized,
            display_name,
            groups,
            dn: Some(user_dn),
        })
    }
}

impl LdapDirectory {
    fn set_allowed_users(&self, users: &[String]) -> Result<(), DirectoryError> {
        let set = users
            .iter()
            .map(|user| user.trim().to_ascii_lowercase())
            .filter(|user| !user.is_empty())
            .collect::<std::collections::HashSet<_>>();
        let has_group = self
            .config
            .group_dn
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty());
        if set.is_empty() && !has_group && self.config.require_authorization_rule {
            return Err(DirectoryError::Configuration(
                "cannot clear the last authorization rule".to_string(),
            ));
        }
        *self
            .allowed
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = (!set.is_empty()).then_some(set);
        Ok(())
    }
}

#[async_trait]
impl Directory for LdapDirectory {
    fn replace_allowed_users(&self, users: &[String]) -> Result<(), DirectoryError> {
        self.set_allowed_users(users)
    }

    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<AuthenticatedUser, DirectoryError> {
        match tokio::time::timeout(
            self.config.connect_timeout(),
            self.authenticate_inner(username, password),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(DirectoryError::Unavailable(
                "LDAP authentication timed out".to_string(),
            )),
        }
    }
}

struct ServicePool {
    config: LdapConfig,
    settings: LdapConnSettings,
    idle: Mutex<Vec<IdleConnection>>,
    permits: Arc<Semaphore>,
    keepalive: Duration,
}

struct IdleConnection {
    ldap: Ldap,
    since: Instant,
}

struct ServiceConnection<'a> {
    pool: &'a ServicePool,
    ldap: Option<Ldap>,
    permit: Option<OwnedSemaphorePermit>,
}

impl ServicePool {
    async fn acquire(&self) -> Result<ServiceConnection<'_>, DirectoryError> {
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| DirectoryError::Unavailable("LDAP pool is closed".to_string()))?;
        loop {
            let idle = {
                let mut idle = self.idle.lock().await;
                idle.pop()
            };
            if let Some(mut connection) = idle {
                if is_fresh(connection.since, self.keepalive) && !connection.ldap.is_closed() {
                    return Ok(ServiceConnection {
                        pool: self,
                        ldap: Some(connection.ldap),
                        permit: Some(permit),
                    });
                }
                let _ = connection.ldap.unbind().await;
                continue;
            }
            let ldap = connect(
                &self.settings,
                &self.config.url,
                &self.config.bind_dn,
                &self.config.bind_password,
            )
            .await?;
            return Ok(ServiceConnection {
                pool: self,
                ldap: Some(ldap),
                permit: Some(permit),
            });
        }
    }
}

fn is_fresh(since: Instant, keepalive: Duration) -> bool {
    since.elapsed() <= keepalive
}

impl ServiceConnection<'_> {
    fn ldap_mut(&mut self) -> &mut Ldap {
        self.ldap.as_mut().expect("live connection")
    }

    async fn release(mut self, reusable: bool) {
        let mut ldap = self.ldap.take().expect("connection");
        if reusable {
            self.pool.idle.lock().await.push(IdleConnection {
                ldap,
                since: Instant::now(),
            });
        } else {
            let _ = ldap.unbind().await;
        }
        drop(self.permit.take());
    }
}

async fn follow_referral(
    config: &LdapConfig,
    settings: &LdapConnSettings,
    fallback_base: &str,
    filter: &str,
    attributes: &[&str],
    referral: &str,
) -> Option<Vec<ldap3::ResultEntry>> {
    let (url, base) = referral_target(config, referral, fallback_base)?;
    let referral_settings = if url.starts_with("ldaps://") {
        settings.clone().set_starttls(false)
    } else {
        settings.clone()
    };
    let mut ldap = connect(
        &referral_settings,
        &url,
        &config.bind_dn,
        &config.bind_password,
    )
    .await
    .ok()?;
    let result = ldap
        .search(&base, Scope::Subtree, filter, attributes.to_vec())
        .await
        .ok()?
        .success()
        .ok()?
        .0;
    let _ = ldap.unbind().await;
    (!result.is_empty()).then_some(result)
}

fn referral_target(
    config: &LdapConfig,
    referral: &str,
    fallback_base: &str,
) -> Option<(String, String)> {
    let parsed = url::Url::parse(referral).ok()?;
    if !matches!(parsed.scheme(), "ldap" | "ldaps") {
        return None;
    }
    if parsed.password().is_some() || !parsed.username().is_empty() {
        return None;
    }
    if config.url.starts_with("ldaps://") && parsed.scheme() == "ldap" {
        return None;
    }
    let host = parsed.host_str()?;
    if config.referral_allowed_hosts.is_empty() {
        if config.block_unrestricted_referrals {
            return None;
        }
    } else if !config
        .referral_allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(host))
    {
        return None;
    }
    let origin = match parsed.port() {
        Some(port) => format!("{}://{}:{port}", parsed.scheme(), host),
        None => format!("{}://{}", parsed.scheme(), host),
    };
    let decoded = percent_encoding::percent_decode_str(parsed.path())
        .decode_utf8_lossy()
        .trim_start_matches('/')
        .to_string();
    let base = if decoded.is_empty() {
        fallback_base.to_string()
    } else {
        decoded
    };
    Some((origin, base))
}

async fn connect(
    settings: &LdapConnSettings,
    url: &str,
    bind_dn: &str,
    bind_password: &str,
) -> Result<Ldap, DirectoryError> {
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings.clone(), url)
        .await
        .map_err(|error| DirectoryError::Unavailable(error.to_string()))?;
    ldap3::drive!(conn);
    if !bind_dn.trim().is_empty() {
        ldap.simple_bind(bind_dn, bind_password)
            .await
            .map_err(|error| DirectoryError::Unavailable(error.to_string()))?
            .success()
            .map_err(|error| DirectoryError::Unavailable(error.to_string()))?;
    }
    Ok(ldap)
}

async fn bind_as(
    settings: &LdapConnSettings,
    url: &str,
    dn: &str,
    password: &str,
) -> Result<(), DirectoryError> {
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings.clone(), url)
        .await
        .map_err(|error| DirectoryError::Unavailable(error.to_string()))?;
    ldap3::drive!(conn);
    let result = ldap
        .simple_bind(dn, password)
        .await
        .map_err(|error| DirectoryError::Unavailable(error.to_string()))?
        .success();
    let outcome = match result {
        Ok(_) => Ok(()),
        Err(ldap3::LdapError::LdapResult { result }) if matches!(result.rc, 32 | 34 | 49) => {
            Err(DirectoryError::InvalidCredentials)
        }
        Err(error) => Err(DirectoryError::Unavailable(error.to_string())),
    };
    let _ = ldap.unbind().await;
    outcome
}

async fn group_contains(
    ldap: &mut Ldap,
    config: &LdapConfig,
    settings: &LdapConnSettings,
    group_dn: &str,
    user_dn: &str,
) -> Result<bool, DirectoryError> {
    let (mut entries, result) = search_group(ldap, group_dn, "(objectClass=groupOfNames)").await?;
    if entries.is_empty()
        && config.follow_referrals
        && let Some(followed) = follow_group_referral(
            config,
            settings,
            group_dn,
            "(objectClass=groupOfNames)",
            &result,
        )
        .await
    {
        entries = followed;
    }
    if entries.is_empty() {
        let (mut fallback, result) = search_group(ldap, group_dn, "(objectClass=*)").await?;
        if fallback.is_empty()
            && config.follow_referrals
            && let Some(followed) =
                follow_group_referral(config, settings, group_dn, "(objectClass=*)", &result).await
        {
            fallback = followed;
        }
        entries = fallback;
    }
    let expected_group_dn = normalize_dn(group_dn);
    let Some(entry) = entries
        .into_iter()
        .map(SearchEntry::construct)
        .find(|entry| normalize_dn(&entry.dn) == expected_group_dn)
    else {
        return Ok(false);
    };
    let user_dn = normalize_dn(user_dn);
    for attribute_name in ["member", "uniqueMember"] {
        if entry
            .attrs
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(attribute_name))
            .is_some_and(|(_, values)| values.iter().any(|value| normalize_dn(value) == user_dn))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn search_group(
    ldap: &mut Ldap,
    group_dn: &str,
    filter: &str,
) -> Result<(Vec<ldap3::ResultEntry>, ldap3::LdapResult), DirectoryError> {
    match ldap
        .search(
            group_dn,
            Scope::Base,
            filter,
            vec!["member", "uniqueMember"],
        )
        .await
    {
        Ok(result) => match result.success() {
            Ok(entries) => Ok(entries),
            Err(error) if missing_entry(&error) => Ok((
                Vec::new(),
                ldap3::LdapResult {
                    rc: 0,
                    matched: String::new(),
                    text: String::new(),
                    refs: Vec::new(),
                    ctrls: Vec::new(),
                },
            )),
            Err(error) => Err(DirectoryError::Unavailable(error.to_string())),
        },
        Err(error) => Err(DirectoryError::Unavailable(error.to_string())),
    }
}

async fn follow_group_referral(
    config: &LdapConfig,
    settings: &LdapConnSettings,
    fallback_base: &str,
    filter: &str,
    result: &ldap3::LdapResult,
) -> Option<Vec<ldap3::ResultEntry>> {
    for referral in &result.refs {
        if let Some(entries) = follow_referral(
            config,
            settings,
            fallback_base,
            filter,
            &["member", "uniqueMember"],
            referral,
        )
        .await
        {
            return Some(entries);
        }
    }
    None
}

fn missing_entry(error: &ldap3::LdapError) -> bool {
    matches!(
        error,
        ldap3::LdapError::LdapResult { result } if matches!(result.rc, 32 | 34)
    )
}

fn attribute(attrs: &HashMap<String, Vec<String>>, name: &str) -> Option<String> {
    attrs
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .and_then(|(_, values)| values.first())
        .cloned()
}

fn normalize_dn(value: &str) -> String {
    value
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(",")
        .to_ascii_lowercase()
}

async fn reject(started: Instant) -> DirectoryError {
    pad(started).await;
    DirectoryError::InvalidCredentials
}

async fn pad(started: Instant) {
    tokio::time::sleep_until((started + MIN_AUTH_TIME).into()).await;
}

fn build_settings(config: &LdapConfig) -> Result<LdapConnSettings, DirectoryError> {
    install_crypto_provider();
    let mut settings = LdapConnSettings::new()
        .set_conn_timeout(config.connect_timeout())
        .set_starttls(config.use_starttls);
    if !config.tls_verify() {
        settings = settings.set_no_tls_verify(true);
    } else if config.url.starts_with("ldaps://") || config.use_starttls {
        settings = settings.set_config(Arc::new(build_tls_config(config)?));
    }
    Ok(settings)
}

#[allow(deprecated)]
fn install_crypto_provider() {
    static PROVIDER: OnceLock<()> = OnceLock::new();
    PROVIDER.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn log_native_certificate_errors(errors: &[impl std::fmt::Display]) {
    for error in errors {
        warn!(error = %error, "could not load a native root certificate");
    }
}

fn log_native_certificate_summary(added: usize, ignored: usize) {
    if added == 0 {
        warn!("no native root certificates were usable for LDAP TLS");
    }
    if ignored > 0 {
        debug!(ignored, "ignored unusable native root certificates");
    }
}

#[allow(deprecated)]
fn build_tls_config(config: &LdapConfig) -> Result<rustls::ClientConfig, DirectoryError> {
    install_crypto_provider();
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    log_native_certificate_errors(&native.errors);
    let (added, ignored) = roots.add_parsable_certificates(native.certs);
    log_native_certificate_summary(added, ignored);
    if let Some(path) = &config.tls_ca_cert_file {
        let pem = std::fs::read(path).map_err(|error| {
            DirectoryError::Configuration(format!(
                "could not read CA file {}: {error}",
                path.display()
            ))
        })?;
        let mut reader = std::io::BufReader::new(pem.as_slice());
        for certificate in rustls_pemfile::certs(&mut reader) {
            let certificate: CertificateDer<'static> = certificate.map_err(|error| {
                DirectoryError::Configuration(format!("invalid CA certificate: {error}"))
            })?;
            roots.add(certificate).map_err(|error| {
                DirectoryError::Configuration(format!("could not add CA certificate: {error}"))
            })?;
        }
    }
    let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
    if let (Some(cert_path), Some(key_path)) =
        (&config.tls_client_cert_file, &config.tls_client_key_file)
    {
        let cert_pem = std::fs::read(cert_path).map_err(|error| {
            DirectoryError::Configuration(format!(
                "could not read client certificate {}: {error}",
                cert_path.display()
            ))
        })?;
        let mut cert_reader = std::io::BufReader::new(cert_pem.as_slice());
        let certificates = rustls_pemfile::certs(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| {
                DirectoryError::Configuration(format!("invalid client certificate: {error}"))
            })?;
        let key_pem = std::fs::read(key_path).map_err(|error| {
            DirectoryError::Configuration(format!(
                "could not read client key {}: {error}",
                key_path.display()
            ))
        })?;
        let mut key_reader = std::io::BufReader::new(key_pem.as_slice());
        let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|error| DirectoryError::Configuration(format!("invalid client key: {error}")))?
            .ok_or_else(|| {
                DirectoryError::Configuration("client key file has no private key".to_string())
            })?;
        return builder
            .with_client_auth_cert(certificates, key)
            .map_err(|error| {
                DirectoryError::Configuration(format!("invalid client certificate/key: {error}"))
            });
    }
    Ok(builder.with_no_client_auth())
}

/// In-memory directory for tests and local development. Never use this as a
/// production password store.
#[derive(Default)]
pub struct StaticDirectory {
    users: HashMap<String, (String, Vec<String>)>,
    unavailable: bool,
}

impl StaticDirectory {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_user(mut self, username: &str, password: &str) -> Self {
        self.users.insert(
            username.to_ascii_lowercase(),
            (password.to_string(), Vec::new()),
        );
        self
    }

    #[must_use]
    pub fn with_group(mut self, username: &str, group: &str) -> Self {
        if let Some((_, groups)) = self.users.get_mut(&username.to_ascii_lowercase()) {
            groups.push(group.to_string());
        }
        self
    }

    #[must_use]
    pub fn unavailable(mut self) -> Self {
        self.unavailable = true;
        self
    }
}

#[async_trait]
impl Directory for StaticDirectory {
    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<AuthenticatedUser, DirectoryError> {
        if self.unavailable {
            return Err(DirectoryError::Unavailable(
                "static test outage".to_string(),
            ));
        }
        let username = username.trim();
        let Some((expected, groups)) = self.users.get(&username.to_ascii_lowercase()) else {
            return Err(DirectoryError::InvalidCredentials);
        };
        if expected.as_bytes() != password.as_bytes() {
            return Err(DirectoryError::InvalidCredentials);
        }
        Ok(AuthenticatedUser {
            username: username.to_ascii_lowercase(),
            display_name: None,
            groups: groups.clone(),
            dn: None,
        })
    }
}

/// RFC 4515 filter escaping. Escape bytes outside printable ASCII as well, so
/// the resulting filter is safe regardless of how the directory interprets
/// multi-byte UTF-8.
pub fn escape_filter(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'\\' => escaped.push_str("\\5c"),
            b'*' => escaped.push_str("\\2a"),
            b'(' => escaped.push_str("\\28"),
            b')' => escaped.push_str("\\29"),
            0 => escaped.push_str("\\00"),
            0x20..=0x7e => escaped.push(*byte as char),
            other => escaped.push_str(&format!("\\{other:02x}")),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_escaping_covers_rfc4515_and_utf8() {
        assert_eq!(escape_filter("a\\*()\0b"), "a\\5c\\2a\\28\\29\\00b");
        assert_eq!(escape_filter("alice"), "alice");
        assert_eq!(escape_filter("Jörg"), "J\\c3\\b6rg");
    }

    #[tokio::test]
    async fn static_directory_authenticates_and_groups() {
        let directory = StaticDirectory::new()
            .with_user("Alice", "secret")
            .with_group("alice", "CN=app,DC=example,DC=com");
        let user = directory.authenticate("ALICE", "secret").await.unwrap();
        assert_eq!(user.username, "alice");
        assert_eq!(user.groups.len(), 1);
        assert!(directory.authenticate("alice", "wrong").await.is_err());
        assert!(directory.authenticate("missing", "secret").await.is_err());
    }

    #[tokio::test]
    async fn static_directory_can_simulate_an_outage() {
        let directory = StaticDirectory::new()
            .with_user("alice", "secret")
            .unavailable();
        let error = directory.authenticate("alice", "secret").await.unwrap_err();
        assert!(error.to_string().contains("directory unavailable"));
        let available = StaticDirectory::new().with_user("alice", "secret");
        let error = available.authenticate("alice", "wrong").await.unwrap_err();
        assert!(!error.to_string().contains("directory unavailable"));
    }

    #[test]
    fn referral_targets_enforce_scheme_host_and_tls() {
        let mut config: LdapConfig = serde_norway::from_str(
            r#"
url: ldaps://dc1.example.com
base_dn: dc=example,dc=com
user_filter: "(uid={username})"
allowed_users: [alice]
tls_validate: REQUIRED
referral_allowed_hosts: [dc2.example.com]
follow_referrals: true
"#,
        )
        .unwrap();
        assert_eq!(
            referral_target(
                &config,
                "ldaps://dc2.example.com/ou=users,dc=example,dc=com",
                "dc=example,dc=com"
            ),
            Some((
                "ldaps://dc2.example.com".to_string(),
                "ou=users,dc=example,dc=com".to_string()
            ))
        );
        assert!(referral_target(&config, "ldap://dc2.example.com", "dc=example,dc=com").is_none());
        assert!(
            referral_target(&config, "ldaps://evil.example.com", "dc=example,dc=com").is_none()
        );
        assert!(
            referral_target(&config, "ldaps://user@dc2.example.com", "dc=example,dc=com").is_none()
        );
        assert!(referral_target(&config, "http://dc2.example.com", "dc=example,dc=com").is_none());
        config.referral_allowed_hosts.clear();
        assert!(referral_target(&config, "ldaps://dc3.example.com", "dc=example,dc=com").is_none());
        config.block_unrestricted_referrals = false;
        assert!(referral_target(&config, "ldaps://dc3.example.com", "dc=example,dc=com").is_some());
    }

    #[test]
    fn tls_builder_covers_every_file_error_and_success() {
        let dir = tempfile::tempdir().unwrap();
        let mut config: LdapConfig = serde_norway::from_str(
            "url: ldaps://localhost\nbase_dn: dc=example,dc=com\nuser_filter: \"(uid={username})\"\nallowed_users: [alice]\ntls_validate: REQUIRED\n",
        )
        .unwrap();
        assert!(build_tls_config(&config).is_ok());
        config.tls_ca_cert_file = Some(dir.path().join("missing.pem"));
        assert!(build_tls_config(&config).is_err());

        let invalid = dir.path().join("invalid.pem");
        std::fs::write(
            &invalid,
            b"-----BEGIN CERTIFICATE-----\nnotbase64!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        config.tls_ca_cert_file = Some(invalid.clone());
        assert!(build_tls_config(&config).is_err());

        let bogus = dir.path().join("bogus.pem");
        std::fs::write(
            &bogus,
            b"-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        config.tls_ca_cert_file = Some(bogus);
        assert!(build_tls_config(&config).is_err());

        config.tls_ca_cert_file = None;
        config.tls_client_cert_file = Some(invalid.clone());
        config.tls_client_key_file = Some(dir.path().join("missing-key.pem"));
        assert!(build_tls_config(&config).is_err());

        let invalid_key = dir.path().join("invalid-key.pem");
        std::fs::write(&invalid_key, b"not a key").unwrap();
        config.tls_client_key_file = Some(invalid_key);
        assert!(build_tls_config(&config).is_err());

        config.tls_client_cert_file = Some(dir.path().join("missing-cert.pem"));
        config.tls_client_key_file = Some(invalid.clone());
        assert!(build_tls_config(&config).is_err());

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, certified.cert.pem()).unwrap();
        std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
        config.tls_client_cert_file = Some(invalid.clone());
        config.tls_client_key_file = Some(key.clone());
        assert!(build_tls_config(&config).is_err());
        config.tls_client_cert_file = Some(cert.clone());
        config.tls_client_key_file = Some(dir.path().join("missing-key.pem"));
        assert!(build_tls_config(&config).is_err());
        config.tls_client_cert_file = Some(cert.clone());
        config.tls_client_key_file = Some(invalid.clone());
        assert!(build_tls_config(&config).is_err());
        config.tls_ca_cert_file = Some(cert.clone());
        config.tls_client_cert_file = Some(cert.clone());
        config.tls_client_key_file = Some(key.clone());
        assert!(build_tls_config(&config).is_ok());

        let other = rcgen::generate_simple_self_signed(vec!["other".to_string()]).unwrap();
        let other_key = dir.path().join("other-key.pem");
        std::fs::write(&other_key, other.signing_key.serialize_pem()).unwrap();
        config.tls_client_cert_file = Some(cert);
        config.tls_client_key_file = Some(other_key);
        assert!(build_tls_config(&config).is_err());
    }

    #[tokio::test]
    async fn the_default_allowlist_replacement_is_a_no_op() {
        let directory = StaticDirectory::new();
        directory
            .replace_allowed_users(&["alice".to_string()])
            .unwrap();
    }

    #[test]
    fn with_group_ignores_unknown_users() {
        let directory = StaticDirectory::new().with_group("missing", "cn=group");
        assert!(directory.users.is_empty());
    }

    #[test]
    fn missing_entry_only_matches_no_such_object_results() {
        let result = |rc| ldap3::LdapResult {
            rc,
            matched: String::new(),
            text: String::new(),
            refs: Vec::new(),
            ctrls: Vec::new(),
        };
        for rc in [32, 34] {
            assert!(missing_entry(&ldap3::LdapError::LdapResult {
                result: result(rc)
            }));
        }
        assert!(!missing_entry(&ldap3::LdapError::LdapResult {
            result: result(50)
        }));
        assert!(!missing_entry(&ldap3::LdapError::Io {
            source: std::io::Error::other("offline")
        }));
    }

    #[test]
    fn certificate_logging_handles_empty_and_nonempty_inputs() {
        log_native_certificate_errors(&["broken".to_string()]);
        let empty: &[String] = &[];
        log_native_certificate_errors(empty);
        log_native_certificate_summary(0, 1);
        log_native_certificate_summary(2, 0);
    }

    #[test]
    fn referral_targets_cover_credentials_ports_and_empty_paths() {
        let mut config: LdapConfig = serde_norway::from_str(
            r#"
url: ldap://dc1.example.com
base_dn: dc=example,dc=com
user_filter: "(uid={username})"
allowed_users: [alice]
referral_allowed_hosts: [dc2.example.com]
block_plaintext_ldap: false
"#,
        )
        .unwrap();
        assert!(
            referral_target(
                &config,
                "ldap://user:secret@dc2.example.com/dc=example,dc=com",
                "dc=example,dc=com"
            )
            .is_none()
        );
        assert_eq!(
            referral_target(
                &config,
                "ldap://dc2.example.com/dc%3Dother,dc=example,dc=com",
                "dc=example,dc=com"
            ),
            Some((
                "ldap://dc2.example.com".to_string(),
                "dc=other,dc=example,dc=com".to_string()
            ))
        );
        config.referral_allowed_hosts.clear();
        config.block_unrestricted_referrals = false;
        assert_eq!(
            referral_target(&config, "ldaps://dc3.example.com", "dc=fallback"),
            Some((
                "ldaps://dc3.example.com".to_string(),
                "dc=fallback".to_string()
            ))
        );
        assert_eq!(
            referral_target(&config, "ldap://dc4.example.com:1389/dc=x", "dc=fallback"),
            Some((
                "ldap://dc4.example.com:1389".to_string(),
                "dc=x".to_string()
            ))
        );
    }

    #[test]
    fn settings_enable_starttls_for_plaintext_urls() {
        let config: LdapConfig = serde_norway::from_str(
            r#"
url: ldap://dc1.example.com
base_dn: dc=example,dc=com
user_filter: "(uid={username})"
allowed_users: [alice]
use_starttls: true
"#,
        )
        .unwrap();
        assert!(build_settings(&config).is_ok());
    }

    #[tokio::test]
    async fn connect_skips_the_service_bind_for_an_empty_dn() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let settings = LdapConnSettings::new();
        let url = format!("ldap://{address}");
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let result = connect(&settings, &url, "", "").await;
        if let Ok(ldap) = result {
            let _ = accept.await.unwrap();
            drop(ldap);
        } else {
            accept.abort();
            result.unwrap();
        }
    }

    #[test]
    fn dn_comparison_ignores_case_and_spacing() {
        assert_eq!(
            normalize_dn("cn=Alice, ou=People,dc=Example,dc=COM"),
            "cn=alice,ou=people,dc=example,dc=com"
        );
    }

    fn unavailable_config() -> LdapConfig {
        serde_norway::from_str(
            "url: ldap://127.0.0.1:1\nbase_dn: dc=example,dc=com\nuser_filter: \"(uid={username})\"\nallowed_users: [alice]\nblock_plaintext_ldap: false\ntimeout: 1\n",
        )
        .unwrap()
    }

    #[tokio::test]
    async fn poisoned_allowlist_locks_and_closed_pools_fail_closed() {
        let directory = LdapDirectory::new(unavailable_config()).unwrap();
        let poisoned = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _guard = directory.allowed.write().unwrap();
                    panic!("poison the allowlist lock");
                })
                .join()
        });
        assert!(poisoned.is_err());
        let error = directory.authenticate("alice", "secret").await.unwrap_err();
        assert!(
            error.to_string().contains("directory unavailable"),
            "{error:?}"
        );
        directory
            .replace_allowed_users(&["bob".to_string()])
            .unwrap();
        directory.pool.permits.close();
        let error = directory.authenticate("bob", "secret").await.unwrap_err();
        assert!(
            error.to_string().contains("directory unavailable"),
            "{error:?}"
        );
    }

    #[test]
    fn referral_targets_reject_malformed_and_hostless_urls() {
        let config = unavailable_config();
        assert!(referral_target(&config, "not a url", "dc=example").is_none());
        assert!(referral_target(&config, "ldap:opaque", "dc=example").is_none());
    }

    #[tokio::test]
    async fn connection_and_bind_failures_are_unavailable() {
        let settings = LdapConnSettings::new();
        let error = connect(&settings, "ldap://127.0.0.1:1", "", "")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("directory unavailable"));
        let error = bind_as(&settings, "ldap://127.0.0.1:1", "uid=alice", "secret")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("directory unavailable"));

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let error = bind_as(
            &settings,
            &format!("ldap://{address}"),
            "uid=alice",
            "secret",
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("directory unavailable"));
        if tokio::time::timeout(Duration::from_secs(1), accept)
            .await
            .is_err()
        {
            // Connect failed before reaching accept (e.g., sandbox EPERM).
        }

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let error = connect(
            &settings,
            &format!("ldap://{address}"),
            "cn=service",
            "secret",
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("directory unavailable"));
        if tokio::time::timeout(Duration::from_secs(1), accept)
            .await
            .is_err()
        {
            // Connect failed before reaching accept (e.g., sandbox EPERM).
        }
    }

    #[test]
    fn empty_allowlist_replacement_fails_closed_without_group() {
        let mut config = unavailable_config();
        config.group_dn = None;
        config.allowed_users = vec!["alice".to_string()];
        config.require_authorization_rule = true;
        let directory = LdapDirectory::new(config).unwrap();
        assert!(matches!(
            directory.replace_allowed_users(&[]),
            Err(DirectoryError::Configuration(_))
        ));

        let mut group_config = unavailable_config();
        group_config.group_dn = Some("cn=app,dc=example,dc=com".to_string());
        group_config.allowed_users = vec!["alice".to_string()];
        let group_directory = LdapDirectory::new(group_config).unwrap();
        group_directory.replace_allowed_users(&[]).unwrap();
    }
}
