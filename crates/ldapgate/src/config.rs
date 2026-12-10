//! YAML configuration compatible with the LDAPGate format.
//!
//! The embedded build reads the same `ldap:` and `proxy:` sections as the
//! standalone gateway. Transport fields that only make sense for a standalone
//! reverse proxy (`listen_host`, `backend_url`, body caps) are accepted but
//! ignored, so an existing LDAPGate file can be reused without a rewrite.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use ipnet::IpNet;
use serde::Deserialize;
use thiserror::Error;

pub const DEFAULT_USER_FILTER: &str = "(sAMAccountName={username})";
pub const DEFAULT_LOGIN_PATH: &str = "/_auth/login";
pub const DEFAULT_LOGOUT_PATH: &str = "/_auth/logout";
pub const DEFAULT_COOKIE_NAME: &str = "ldapgate_session";
pub const MIN_SECRET_CHARS: usize = 32;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("could not read config {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid YAML in {path}: {source}")]
    Yaml {
        path: PathBuf,
        #[source]
        source: serde_norway::Error,
    },
    #[error(
        "proxy.secret_key is too weak: use at least {MIN_SECRET_CHARS} random characters and avoid placeholders"
    )]
    WeakSecret,
    #[error("ldap.url must start with ldap:// or ldaps://")]
    LdapUrl,
    #[error("ldap.user_filter must contain {{username}}")]
    UserFilter,
    #[error("ldap.allowed_users entries must be non-empty usernames")]
    EmptyAllowedUser,
    #[error(
        "at least one authorization rule is required: set ldap.group_dn, ldap.allowed_users, or ldap.require_authorization_rule: false"
    )]
    NoAuthorizationRule,
    #[error("proxy.idle_timeout must not exceed proxy.session_ttl")]
    IdleExceedsTtl,
    #[error("proxy.session_ttl must be at least 1 second")]
    SessionTtl,
    #[error("invalid trusted proxy {0:?}")]
    Proxy(String),
    #[error("invalid trusted host {0:?}")]
    TrustedHost(String),
    #[error("invalid tls_validate {0:?}; use REQUIRED, OPTIONAL, or NONE")]
    TlsValidate(String),
    #[error("tls_validate=NONE is blocked; set ldap.block_tls_verify_none: false only for tests")]
    TlsVerifyNone,
    #[error(
        "plaintext ldap:// without STARTTLS is blocked; use ldaps:// or set ldap.block_plaintext_ldap: false only for tests"
    )]
    PlaintextLdap,
    #[error("could not read CA file {path}: {source}")]
    Ca {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("could not read client certificate or key {path}: {source}")]
    ClientCert {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    Invalid(String),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub ldap: LdapConfig,
    pub proxy: ProxyConfig,
}

impl Config {
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let config: Self = serde_norway::from_str(&text).map_err(|source| ConfigError::Yaml {
            path: path.to_path_buf(),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn from_yaml(text: &str) -> Result<Self, ConfigError> {
        let config: Self = serde_norway::from_str(text).map_err(|source| ConfigError::Yaml {
            path: PathBuf::from("<inline>"),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.proxy.validate()?;
        self.ldap.validate()
    }
}

fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LdapConfig {
    pub url: String,
    #[serde(default)]
    pub bind_dn: String,
    #[serde(default)]
    pub bind_password: String,
    pub base_dn: String,
    #[serde(default = "default_user_filter")]
    pub user_filter: String,
    #[serde(default)]
    pub group_dn: Option<String>,
    #[serde(default, deserialize_with = "null_to_default")]
    pub allowed_users: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    #[serde(default = "default_tls_validate")]
    pub tls_validate: String,
    #[serde(default)]
    pub tls_ca_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub tls_client_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub tls_client_key_file: Option<PathBuf>,
    #[serde(default)]
    pub use_starttls: bool,
    #[serde(default = "default_true")]
    pub require_authorization_rule: bool,
    #[serde(default = "default_true")]
    pub block_plaintext_ldap: bool,
    #[serde(default = "default_true")]
    pub block_tls_verify_none: bool,
    #[serde(default)]
    pub follow_referrals: bool,
    #[serde(default, deserialize_with = "null_to_default")]
    pub referral_allowed_hosts: Vec<String>,
    #[serde(default = "default_true")]
    pub block_unrestricted_referrals: bool,
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    /// Seconds an idle service connection stays reusable. `0` forces a fresh
    /// connection for every authentication.
    #[serde(default = "default_pool_keepalive")]
    pub pool_keepalive: u64,
}

impl std::fmt::Debug for LdapConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LdapConfig")
            .field("url", &self.url)
            .field("bind_dn", &self.bind_dn)
            .field("bind_password", &"[redacted]")
            .field("base_dn", &self.base_dn)
            .field("user_filter", &self.user_filter)
            .field("group_dn", &self.group_dn)
            .field("allowed_users", &self.allowed_users)
            .field("timeout", &self.timeout)
            .field("tls_validate", &self.tls_validate)
            .field("use_starttls", &self.use_starttls)
            .field("pool_size", &self.pool_size)
            .finish_non_exhaustive()
    }
}

impl LdapConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(self.url.starts_with("ldap://") || self.url.starts_with("ldaps://")) {
            return Err(ConfigError::LdapUrl);
        }
        if !self.user_filter.contains("{username}") {
            return Err(ConfigError::UserFilter);
        }
        let has_bind_dn = !self.bind_dn.trim().is_empty();
        let has_bind_password = !self.bind_password.is_empty();
        if has_bind_dn != has_bind_password {
            return Err(ConfigError::Invalid(
                "ldap.bind_dn and ldap.bind_password must be set together".to_string(),
            ));
        }
        for username in &self.allowed_users {
            let trimmed = username.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::EmptyAllowedUser);
            }
        }
        let tls = self.tls_validate.to_ascii_uppercase();
        if !matches!(tls.as_str(), "REQUIRED" | "OPTIONAL" | "NONE") {
            return Err(ConfigError::TlsValidate(self.tls_validate.clone()));
        }
        if tls == "NONE" && self.block_tls_verify_none {
            return Err(ConfigError::TlsVerifyNone);
        }
        if self.url.starts_with("ldap://") && !self.use_starttls && self.block_plaintext_ldap {
            return Err(ConfigError::PlaintextLdap);
        }
        if self.use_starttls && self.url.starts_with("ldaps://") {
            return Err(ConfigError::Invalid(
                "use_starttls cannot be combined with an ldaps:// URL".to_string(),
            ));
        }
        if self.require_authorization_rule
            && self.group_dn.as_deref().unwrap_or("").trim().is_empty()
            && self.allowed_users.is_empty()
        {
            return Err(ConfigError::NoAuthorizationRule);
        }
        if self.follow_referrals
            && self.referral_allowed_hosts.is_empty()
            && self.block_unrestricted_referrals
        {
            return Err(ConfigError::Invalid(
                "follow_referrals needs referral_allowed_hosts or block_unrestricted_referrals: false"
                    .to_string(),
            ));
        }
        if let Some(path) = &self.tls_ca_cert_file
            && !path.is_file()
        {
            return Err(ConfigError::Ca {
                path: path.clone(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            });
        }
        for path in [
            self.tls_client_cert_file.as_ref(),
            self.tls_client_key_file.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if !path.is_file() {
                return Err(ConfigError::ClientCert {
                    path: path.clone(),
                    source: std::io::Error::from(std::io::ErrorKind::NotFound),
                });
            }
        }
        if self.tls_client_cert_file.is_some() != self.tls_client_key_file.is_some() {
            return Err(ConfigError::Invalid(
                "tls_client_cert_file and tls_client_key_file must be set together".to_string(),
            ));
        }
        if self.timeout == 0 {
            return Err(ConfigError::Invalid(
                "ldap.timeout must be at least 1 second".to_string(),
            ));
        }
        if !(1..=64).contains(&self.pool_size) {
            return Err(ConfigError::Invalid(
                "ldap.pool_size must be between 1 and 64".to_string(),
            ));
        }
        Ok(())
    }

    pub fn tls_verify(&self) -> bool {
        !self.tls_validate.eq_ignore_ascii_case("NONE")
    }

    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.timeout.max(1))
    }

    pub fn allowed_set(&self) -> HashSet<String> {
        self.allowed_users
            .iter()
            .map(|user| user.trim().to_ascii_lowercase())
            .filter(|user| !user.is_empty())
            .collect()
    }

    pub fn has_authorization_rule(&self) -> bool {
        self.group_dn
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
            || !self.allowed_users.is_empty()
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub secret_key: String,
    #[serde(default = "default_session_ttl")]
    pub session_ttl: u64,
    #[serde(default)]
    pub idle_timeout: u64,
    #[serde(default = "default_user_header")]
    pub user_header: String,
    #[serde(default = "default_login_path")]
    pub login_path: String,
    #[serde(default = "default_logout_path")]
    pub logout_path: String,
    #[serde(default = "default_app_name")]
    pub app_name: String,
    #[serde(default = "default_true")]
    pub secure_cookies: bool,
    #[serde(default = "default_cookie_name", alias = "cookie_name")]
    pub session_cookie_name: String,
    #[serde(default = "default_true")]
    pub bind_client: bool,
    #[serde(default = "default_csrf_ttl")]
    pub csrf_ttl: u64,
    #[serde(default = "default_basic_cache_ttl")]
    pub basic_auth_cache_ttl: u64,
    #[serde(default = "default_max_failures")]
    pub rate_limit_max_failures: u32,
    #[serde(default = "default_rate_window")]
    pub rate_limit_window_seconds: u64,
    #[serde(default = "default_rate_lockout")]
    pub rate_limit_lockout_seconds: u64,
    #[serde(default, alias = "public_paths", deserialize_with = "null_to_default")]
    pub static_paths: Vec<String>,
    #[serde(default, deserialize_with = "null_to_default")]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub revocation_path: Option<PathBuf>,
    #[serde(default)]
    pub rate_limit_state_path: Option<PathBuf>,
    #[serde(default, deserialize_with = "null_to_default")]
    pub trusted_hosts: Vec<String>,
    #[serde(default = "default_samesite")]
    pub cookie_samesite: String,
    #[serde(default = "default_hsts_max_age")]
    pub hsts_max_age: u64,
    #[serde(default)]
    pub max_sessions_per_user: usize,
    #[serde(default = "default_true")]
    pub mask_usernames_in_logs: bool,
    /// Let the host application rewrite `ldap.allowed_users` from its admin
    /// user list. The host owns the LDAP YAML and applies changes live.
    #[serde(default = "default_true")]
    pub manage_ldap_allowlist: bool,
    // Standalone LDAPGate fields. They are accepted so an existing file can be
    // reused, but the embedded layer does not proxy bytes and ignores them.
    #[serde(default)]
    pub listen_host: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub backend_url: Option<String>,
    #[serde(default)]
    pub max_body_size: Option<u64>,
    #[serde(default)]
    pub max_response_size: Option<u64>,
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProxyConfig")
            .field("secret_key", &"[redacted]")
            .field("session_ttl", &self.session_ttl)
            .field("idle_timeout", &self.idle_timeout)
            .field("user_header", &self.user_header)
            .field("login_path", &self.login_path)
            .field("logout_path", &self.logout_path)
            .field("app_name", &self.app_name)
            .field("secure_cookies", &self.secure_cookies)
            .field("session_cookie_name", &self.session_cookie_name)
            .field("static_paths", &self.static_paths)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("revocation_path", &self.revocation_path)
            .field("rate_limit_state_path", &self.rate_limit_state_path)
            .field("manage_ldap_allowlist", &self.manage_ldap_allowlist)
            .finish_non_exhaustive()
    }
}

impl ProxyConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        validate_secret(&self.secret_key)?;
        if self.session_ttl == 0 {
            return Err(ConfigError::SessionTtl);
        }
        if self.idle_timeout > 0 && self.idle_timeout > self.session_ttl {
            return Err(ConfigError::IdleExceedsTtl);
        }
        if self.rate_limit_max_failures == 0
            || self.rate_limit_window_seconds == 0
            || self.rate_limit_lockout_seconds == 0
        {
            return Err(ConfigError::Invalid(
                "rate-limit failure count, window, and lockout must be at least 1".to_string(),
            ));
        }
        if self.login_path.is_empty()
            || !self.login_path.starts_with('/')
            || self
                .login_path
                .chars()
                .any(|character| !character.is_ascii() || character.is_ascii_control())
        {
            return Err(ConfigError::Invalid(
                "proxy.login_path must be visible ASCII starting with /".to_string(),
            ));
        }
        if self.logout_path.is_empty()
            || !self.logout_path.starts_with('/')
            || self
                .logout_path
                .chars()
                .any(|character| !character.is_ascii() || character.is_ascii_control())
        {
            return Err(ConfigError::Invalid(
                "proxy.logout_path must be visible ASCII starting with /".to_string(),
            ));
        }
        if self.login_path == self.logout_path {
            return Err(ConfigError::Invalid(
                "proxy.login_path and proxy.logout_path must differ".to_string(),
            ));
        }
        if !matches!(
            self.cookie_samesite.to_ascii_lowercase().as_str(),
            "lax" | "strict"
        ) {
            return Err(ConfigError::Invalid(
                "proxy.cookie_samesite must be lax or strict".to_string(),
            ));
        }
        if self.session_cookie_name.trim().is_empty()
            || self.base_cookie_name().is_empty()
            || !self.session_cookie_name.chars().all(|character| {
                character.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(character)
            })
        {
            return Err(ConfigError::Invalid(
                "proxy.session_cookie_name must be a valid cookie name".to_string(),
            ));
        }
        if self.session_cookie_name.starts_with("__Host-") && !self.secure_cookies {
            return Err(ConfigError::Invalid(
                "a __Host- cookie name requires secure_cookies: true".to_string(),
            ));
        }
        for proxy in &self.trusted_proxies {
            parse_proxy(proxy)?;
        }
        for host in &self.trusted_hosts {
            if !is_safe_host(host) {
                return Err(ConfigError::TrustedHost(host.clone()));
            }
        }
        for path in &self.static_paths {
            if !path.starts_with('/') {
                return Err(ConfigError::Invalid(format!(
                    "static path {path:?} must start with /"
                )));
            }
            if path == "/" {
                return Err(ConfigError::Invalid(
                    "static_paths cannot contain / because it would disable authentication"
                        .to_string(),
                ));
            }
            if path_covers(path, &self.login_path) || path_covers(path, &self.logout_path) {
                return Err(ConfigError::Invalid(format!(
                    "static path {path:?} overlaps the login or logout route"
                )));
            }
        }
        if http::HeaderName::from_bytes(self.user_header.as_bytes()).is_err() {
            return Err(ConfigError::Invalid(format!(
                "proxy.user_header is not a valid header name: {:?}",
                self.user_header
            )));
        }
        Ok(())
    }

    pub fn secure_cookie_name(&self) -> String {
        if self.secure_cookies {
            format!("__Host-{}", self.base_cookie_name())
        } else {
            self.base_cookie_name()
        }
    }

    fn base_cookie_name(&self) -> String {
        self.session_cookie_name
            .trim_start_matches("__Host-")
            .to_string()
    }

    pub fn is_public(&self, path: &str) -> bool {
        self.static_paths.iter().any(|prefix| {
            path == prefix
                || (path.starts_with(prefix)
                    && (prefix.ends_with('/') || path.as_bytes().get(prefix.len()) == Some(&b'/')))
        })
    }

    pub fn trusted_proxy_networks(&self) -> Vec<IpNet> {
        self.trusted_proxies
            .iter()
            .filter_map(|proxy| parse_proxy(proxy).ok())
            .collect()
    }
}

fn validate_secret(secret: &str) -> Result<(), ConfigError> {
    if secret.chars().count() < MIN_SECRET_CHARS {
        return Err(ConfigError::WeakSecret);
    }
    let lowered = secret.to_ascii_lowercase();
    for indicator in [
        "change-me",
        "replace",
        "local-dev-secret",
        "test-secret",
        "not-for-production",
        "replace-me",
        "default",
        "secret",
        "password",
        "123456",
        "abcdef",
        "qwerty",
        "admin",
        "root",
        "ldapgate",
        "ldap",
        "proxy",
    ] {
        if lowered.contains(indicator) {
            return Err(ConfigError::WeakSecret);
        }
    }
    if secret.chars().collect::<HashSet<_>>().len() < 8 {
        return Err(ConfigError::WeakSecret);
    }
    Ok(())
}

fn path_covers(prefix: &str, path: &str) -> bool {
    path == prefix
        || (path.starts_with(prefix)
            && (prefix.ends_with('/') || path.as_bytes().get(prefix.len()) == Some(&b'/')))
}

pub fn is_safe_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 || host.contains("://") {
        return false;
    }
    !host.chars().any(|character| {
        matches!(
            character,
            '\t' | '\n' | '\r' | '\x0b' | '\x0c' | '\0' | '/' | '\\' | '@'
        )
    })
}

fn parse_proxy(value: &str) -> Result<IpNet, ConfigError> {
    if let Ok(network) = IpNet::from_str(value.trim()) {
        return Ok(network);
    }
    IpAddr::from_str(value.trim())
        .map(IpNet::from)
        .map_err(|_| ConfigError::Proxy(value.to_string()))
}

fn default_user_filter() -> String {
    DEFAULT_USER_FILTER.to_string()
}
fn default_timeout() -> u64 {
    10
}
fn default_tls_validate() -> String {
    "REQUIRED".to_string()
}
fn default_true() -> bool {
    true
}
fn default_session_ttl() -> u64 {
    3600
}
fn default_user_header() -> String {
    "X-Forwarded-User".to_string()
}
fn default_login_path() -> String {
    DEFAULT_LOGIN_PATH.to_string()
}
fn default_logout_path() -> String {
    DEFAULT_LOGOUT_PATH.to_string()
}
fn default_app_name() -> String {
    "ldapgate".to_string()
}
fn default_csrf_ttl() -> u64 {
    24 * 3600
}
fn default_basic_cache_ttl() -> u64 {
    60
}
fn default_max_failures() -> u32 {
    5
}
fn default_rate_window() -> u64 {
    300
}
fn default_rate_lockout() -> u64 {
    60
}
fn default_samesite() -> String {
    "lax".to_string()
}
fn default_hsts_max_age() -> u64 {
    31_536_000
}
fn default_pool_size() -> usize {
    1
}
fn default_pool_keepalive() -> u64 {
    300
}
fn default_cookie_name() -> String {
    DEFAULT_COOKIE_NAME.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8";

    fn yaml(extra_proxy: &str, extra_ldap: &str) -> String {
        format!(
            r#"
ldap:
  url: ldap://127.0.0.1:1389
  base_dn: dc=example,dc=com
  user_filter: "(uid={{username}})"
  allowed_users: [alice]
  block_plaintext_ldap: false
  {extra_ldap}
proxy:
  secret_key: {SECRET}
  secure_cookies: false
  {extra_proxy}
"#
        )
    }

    #[test]
    fn from_path_reports_read_yaml_and_validation_errors() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.yaml");
        assert!(matches!(
            Config::from_path(&missing),
            Err(ConfigError::Read { .. })
        ));
        let invalid = dir.path().join("invalid.yaml");
        std::fs::write(&invalid, "ldap: [").unwrap();
        assert!(matches!(
            Config::from_path(&invalid),
            Err(ConfigError::Yaml { .. })
        ));
        let invalid_value = dir.path().join("invalid-value.yaml");
        std::fs::write(&invalid_value, yaml("", "")).unwrap();
        std::fs::write(
            &invalid_value,
            yaml("", "allowed_users: []").replace("allowed_users: [alice]", "allowed_users: []"),
        )
        .unwrap();
        assert!(Config::from_path(&invalid_value).is_err());
    }

    #[test]
    fn empty_allow_entries_are_rejected() {
        let body = yaml("", "").replace("allowed_users: [alice]", "allowed_users: [\"\"]");
        assert!(matches!(
            Config::from_yaml(&body),
            Err(ConfigError::EmptyAllowedUser)
        ));
    }

    #[test]
    fn minimal_config_parses_and_validates() {
        let config = Config::from_yaml(&yaml("", "")).unwrap();
        assert_eq!(config.proxy.secure_cookie_name(), "ldapgate_session");
        assert!(config.ldap.tls_verify());
        assert!(config.ldap.has_authorization_rule());
    }

    #[test]
    fn weak_or_placeholder_secrets_are_rejected() {
        for secret in [
            "short",
            "replace-with-at-least-32-random-characters",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "this-is-a-test-secret-value-that-is-long",
        ] {
            let body = yaml("", "").replace(SECRET, secret);
            assert!(Config::from_yaml(&body).is_err(), "{secret}");
        }
    }

    #[test]
    fn authorization_rule_is_required_unless_disabled() {
        let body = yaml("", "").replace("allowed_users: [alice]", "");
        assert!(matches!(
            Config::from_yaml(&body),
            Err(ConfigError::NoAuthorizationRule)
        ));
        let body = body.replace(
            "user_filter:",
            "require_authorization_rule: false\n  user_filter:",
        );
        assert!(Config::from_yaml(&body).is_ok());
    }

    #[test]
    fn plaintext_and_insecure_tls_are_blocked_by_default() {
        let body = yaml("", "").replace("block_plaintext_ldap: false", "");
        assert!(matches!(
            Config::from_yaml(&body),
            Err(ConfigError::PlaintextLdap)
        ));
        let body = yaml("", "tls_validate: NONE");
        assert!(matches!(
            Config::from_yaml(&body),
            Err(ConfigError::TlsVerifyNone)
        ));
    }

    #[test]
    fn idle_must_not_exceed_session_ttl() {
        let body = yaml("idle_timeout: 4000\n  session_ttl: 3600", "");
        assert!(matches!(
            Config::from_yaml(&body),
            Err(ConfigError::IdleExceedsTtl)
        ));
    }

    #[test]
    fn insecure_bypass_and_zero_rate_limits_are_rejected() {
        let body = yaml("static_paths: [\"/\"]", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("rate_limit_max_failures: 0", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("rate_limit_window_seconds: 0", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("static_paths: [\"/_auth\"]", "");
        assert!(Config::from_yaml(&body).is_err());
    }

    #[test]
    fn static_paths_use_segment_boundaries() {
        let config =
            Config::from_yaml(&yaml("static_paths: [\"/static\", \"/favicon.svg\"]", "")).unwrap();
        assert!(config.proxy.is_public("/static"));
        assert!(config.proxy.is_public("/static/app.js"));
        assert!(!config.proxy.is_public("/staticity"));
        assert!(config.proxy.is_public("/favicon.svg"));
        assert!(!config.proxy.is_public("/favicon.svg.bak"));
    }

    #[test]
    fn ldapgate_aliases_are_accepted() {
        let body = yaml(
            "public_paths: [\"/assets\"]\n  cookie_name: custom_session",
            "",
        );
        let config = Config::from_yaml(&body).unwrap();
        assert!(config.proxy.is_public("/assets/app.js"));
        assert_eq!(config.proxy.secure_cookie_name(), "custom_session");
    }

    #[test]
    fn bind_dn_and_password_must_be_set_together() {
        let body = yaml("", "").replace(
            "  user_filter:",
            "  bind_dn: cn=svc,dc=example,dc=com\n  user_filter:",
        );
        assert!(Config::from_yaml(&body).is_err());
    }

    #[test]
    fn referral_chasing_needs_an_allowlist() {
        let body = yaml("", "follow_referrals: true");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml(
            "",
            "follow_referrals: true\n  referral_allowed_hosts: [dc2.example.com]",
        );
        assert!(Config::from_yaml(&body).is_ok());
        let body = yaml(
            "",
            "follow_referrals: true\n  block_unrestricted_referrals: false",
        );
        assert!(Config::from_yaml(&body).is_ok());
    }

    #[test]
    fn every_validation_branch_rejects_a_bad_value() {
        let cases = [
            ("url: http://example.com", "url"),
            (r#"user_filter: "(uid=alice)""#, "filter"),
            (r#"allowed_users: [alice, ""]"#, "empty allowed"),
            ("tls_validate: MAYBE", "tls"),
            ("tls_validate: NONE", "tls none"),
            ("timeout: 0", "timeout"),
            ("pool_size: 0", "pool low"),
            ("pool_size: 65", "pool high"),
            ("tls_ca_cert_file: /definitely/missing.pem", "ca"),
            (
                "tls_client_cert_file: /definitely/missing.pem",
                "client cert",
            ),
        ];
        for (setting, label) in cases {
            let body = if setting.starts_with("url:") {
                yaml("", "").replace("  url: ldap://127.0.0.1:1389", &format!("  {setting}"))
            } else if setting.starts_with("user_filter:") {
                yaml("", "").replace("user_filter: \"(uid={username})\"", setting)
            } else {
                yaml("", setting)
            };
            assert!(Config::from_yaml(&body).is_err(), "{label}: {body}");
        }
        let body = yaml("session_ttl: 0", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("", "").replace(
            "  url: ldap://127.0.0.1:1389",
            "  url: ldaps://127.0.0.1:636\n  use_starttls: true",
        );
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("login_path: login", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("logout_path: logout", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("logout_path: /_auth/login", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("cookie_samesite: none", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("session_cookie_name: \"bad name\"", "");
        assert!(Config::from_yaml(&body).is_err(), "{body}");
        let body = yaml("session_cookie_name: __Host-x", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("static_paths: [static]", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("static_paths: [\"/\"]", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("static_paths: [\"/_auth\"]", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("trusted_hosts: [\"bad/host\"]", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("user_header: \"bad header\"", "");
        assert!(Config::from_yaml(&body).is_err());
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let config = Config::from_yaml(&yaml("", "")).unwrap();
        let text = format!("{config:?}");
        assert!(text.contains("bind_password"));
        assert!(!text.contains("service-password"));
        assert!(text.contains("secret_key"));
        assert!(!text.contains(SECRET));
    }

    #[test]
    fn defaults_and_path_helpers_are_exercised() {
        let body = yaml("static_paths: [\"/static/\"]", "")
            .replace("  user_filter: \"(uid={username})\"", "");
        let config = Config::from_yaml(&body).unwrap();
        assert_eq!(config.ldap.user_filter, DEFAULT_USER_FILTER);
        assert_eq!(config.ldap.timeout, 10);
        assert_eq!(config.ldap.pool_size, 1);
        assert_eq!(config.ldap.tls_validate, "REQUIRED");
        assert!(config.proxy.is_public("/static/app.js"));
        assert!(!config.proxy.is_public("/staticity"));
        assert_eq!(config.ldap.allowed_set().len(), 1);
        assert!(is_safe_host("files.example.com:443"));
        assert!(!is_safe_host(""));
        assert!(!is_safe_host("a".repeat(256).as_str()));
    }

    #[test]
    fn unknown_keys_are_rejected_but_standalone_fields_are_accepted() {
        let body = yaml("unknown_setting: true", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml(
            "listen_host: 0.0.0.0\n  listen_port: 9000\n  backend_url: http://127.0.0.1:8989\n  max_body_size: 1024\n  max_response_size: 2048",
            "",
        );
        let config = Config::from_yaml(&body).unwrap();
        assert_eq!(config.proxy.max_body_size, Some(1024));
    }

    #[test]
    fn trusted_hosts_and_proxies_are_validated() {
        let body = yaml("trusted_proxies: [\"127.0.0.1\", \"10.0.0.0/8\"]", "");
        assert!(Config::from_yaml(&body).is_ok());
        let body = yaml("trusted_proxies: [\"nonsense\"]", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("trusted_hosts: [\"files.example.com\"]", "");
        assert!(Config::from_yaml(&body).is_ok());
        let body = yaml("trusted_hosts: [\"files.example.com/path\"]", "");
        assert!(Config::from_yaml(&body).is_err());
    }

    #[test]
    fn secure_cookie_name_gets_the_host_prefix_once() {
        let body = yaml("", "").replace(
            "secure_cookies: false",
            "secure_cookies: true\n  session_cookie_name: __Host-ldapgate",
        );
        let config = Config::from_yaml(&body).unwrap();
        assert_eq!(config.proxy.secure_cookie_name(), "__Host-ldapgate");
    }

    #[test]
    fn remaining_validation_edges_are_covered() {
        let config = Config::from_yaml(&yaml(
            "",
            "tls_validate: NONE\n  block_tls_verify_none: false",
        ))
        .unwrap();
        assert!(!config.ldap.tls_verify());

        let body = yaml("", "").replace(
            "  url: ldap://127.0.0.1:1389",
            "  url: ldap://127.0.0.1:389\n  use_starttls: true",
        );
        assert!(Config::from_yaml(&body).is_ok(), "{body}");

        let body = yaml("", "").replace("allowed_users: [alice]", "group_dn: \"\"");
        assert!(matches!(
            Config::from_yaml(&body),
            Err(ConfigError::NoAuthorizationRule)
        ));

        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, "certificate").unwrap();
        let body = yaml("", &format!("tls_ca_cert_file: {}", ca.display()));
        assert!(Config::from_yaml(&body).is_ok(), "{body}");

        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, "certificate").unwrap();
        std::fs::write(&key, "key").unwrap();
        let body = yaml(
            "",
            &format!(
                "tls_client_cert_file: {}\n  tls_client_key_file: {}",
                cert.display(),
                key.display()
            ),
        );
        assert!(Config::from_yaml(&body).is_ok(), "{body}");
        let body = yaml("", &format!("tls_client_cert_file: {}", cert.display()));
        assert!(Config::from_yaml(&body).is_err(), "{body}");

        let body = yaml("idle_timeout: 3600\n  session_ttl: 3600", "");
        assert!(Config::from_yaml(&body).is_ok());
        let body = yaml("rate_limit_lockout_seconds: 0", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("login_path: \"\"", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("logout_path: \"\"", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("session_cookie_name: \"\"", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("", "").replace(
            "secure_cookies: false",
            "secure_cookies: true\n  session_cookie_name: __Host-",
        );
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("login_path: \"/café\"", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("logout_path: \"/out\\n\"", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("static_paths: [\"/_auth/logout\"]", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml("static_paths: [\"/_auth/login\"]", "");
        assert!(Config::from_yaml(&body).is_err());
        let body = yaml(
            "static_paths: [\"/static/\"]\n  login_path: /static/login",
            "",
        );
        assert!(Config::from_yaml(&body).is_err());

        let body = yaml("", "").replace("allowed_users: [alice]", "group_dn: cn=group");
        let config = Config::from_yaml(&body).unwrap();
        assert!(config.ldap.has_authorization_rule());
        assert!(!is_safe_host("http://files.example"));

        let null_lists = yaml(
            "static_paths: null\n  trusted_proxies: null\n  trusted_hosts: null",
            "group_dn: cn=group\n  referral_allowed_hosts: null",
        )
        .replace("allowed_users: [alice]", "allowed_users: null");
        let null_config = Config::from_yaml(&null_lists).unwrap();
        assert!(null_config.ldap.allowed_users.is_empty());
        assert!(null_config.ldap.referral_allowed_hosts.is_empty());
        assert!(null_config.proxy.static_paths.is_empty());
        assert!(null_config.proxy.trusted_proxies.is_empty());
        assert!(null_config.proxy.trusted_hosts.is_empty());
    }
}
