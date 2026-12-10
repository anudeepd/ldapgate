//! Signed, stateless sessions, revocation, and one-time CSRF tokens.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::ProxyConfig;
use crate::shared::RevocationStore;

type HmacSha256 = Hmac<Sha256>;

const MAX_USERNAME_CHARS: usize = 128;
const MAX_TOKEN_LEN: usize = 4096;
const MAX_TRACKED_CSRF: usize = 10_000;
const MAX_TRACKED_SESSION_USERS: usize = 10_000;

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("session token is malformed")]
    Malformed,
    #[error("session signature is invalid")]
    BadSignature,
    #[error("session is expired")]
    Expired,
    #[error("session is idle")]
    Idle,
    #[error("session is revoked")]
    Revoked,
    #[error("session client binding does not match")]
    WrongClient,
    #[error("session username is invalid")]
    Username,
    #[error("csrf token is invalid")]
    BadCsrf,
    #[error("session secret is invalid")]
    Secret,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Claims {
    pub v: u8,
    pub sub: String,
    pub sid: String,
    pub iat: u64,
    pub exp: u64,
    pub seen: u64,
    pub bind: String,
}

#[derive(Clone, Debug)]
pub struct SessionGrant {
    pub token: String,
    pub claims: Claims,
}

#[derive(Clone, Debug)]
pub struct CsrfClaims {
    pub exp: u64,
    pub nonce: String,
}

#[derive(Clone, Copy, Debug)]
enum SameSite {
    Lax,
    Strict,
}

#[derive(Clone)]
pub struct SessionManager {
    session_key: Arc<[u8]>,
    legacy_session_key: Arc<[u8]>,
    csrf_key: Arc<[u8]>,
    pub ttl: u64,
    pub idle: u64,
    pub bind_client: bool,
    cookie_name: String,
    secure_cookies: bool,
    same_site: SameSite,
    max_sessions_per_user: usize,
    revocation: RevocationStore,
    user_sessions: Arc<DashMap<String, VecDeque<SessionRef>>>,
    csrf_used: Arc<DashMap<String, u64>>,
    refresh_after: u64,
}

#[derive(Clone, Debug)]
struct SessionRef {
    sid: String,
    exp: u64,
}

impl SessionManager {
    pub fn new(proxy: &ProxyConfig) -> Result<Self, SessionError> {
        if proxy.secret_key.chars().count() < 32 {
            return Err(SessionError::Secret);
        }
        let same_site = if proxy.cookie_samesite.eq_ignore_ascii_case("strict") {
            SameSite::Strict
        } else {
            SameSite::Lax
        };
        Ok(Self {
            session_key: derive_domain_key(proxy.secret_key.as_bytes(), b"ldapgate-session"),
            legacy_session_key: Arc::from(format!(":{}", proxy.secret_key).into_bytes()),
            csrf_key: derive_domain_key(proxy.secret_key.as_bytes(), b"ldapgate-csrf"),
            ttl: proxy.session_ttl,
            idle: proxy.idle_timeout,
            bind_client: proxy.bind_client,
            cookie_name: proxy.secure_cookie_name(),
            secure_cookies: proxy.secure_cookies,
            same_site,
            max_sessions_per_user: proxy.max_sessions_per_user,
            revocation: RevocationStore::new(proxy.revocation_path.clone()),
            user_sessions: Arc::new(DashMap::new()),
            csrf_used: Arc::new(DashMap::new()),
            refresh_after: 30_u64.min(proxy.session_ttl / 2).max(1),
        })
    }

    pub fn issue(
        &self,
        username: &str,
        client_binding: &str,
    ) -> Result<SessionGrant, SessionError> {
        if username.is_empty() || username.chars().count() > MAX_USERNAME_CHARS {
            return Err(SessionError::Username);
        }
        let now = now();
        let claims = Claims {
            v: 1,
            sub: username.to_string(),
            sid: uuid::Uuid::new_v4().simple().to_string(),
            iat: now,
            exp: now.saturating_add(self.ttl),
            seen: now,
            bind: self.binding(client_binding),
        };
        let token = self.sign(&claims);
        self.track_user_session(&claims, now);
        Ok(SessionGrant { token, claims })
    }

    pub fn verify(&self, token: &str, client_binding: &str) -> Result<Claims, SessionError> {
        let now = now();
        let (claims, is_legacy) = match self.open(token) {
            Ok(claims) => (claims, false),
            Err(error) => match self.open_legacy_python(token) {
                Ok(claims) => (claims, true),
                Err(_) => return Err(error),
            },
        };
        if now >= claims.exp {
            return Err(SessionError::Expired);
        }
        if self.user_is_revoked(&claims.sub, now) {
            return Err(SessionError::Revoked);
        }
        if self.idle > 0 && now.saturating_sub(claims.seen) >= self.idle {
            return Err(SessionError::Idle);
        }
        let expected_bind = if is_legacy {
            legacy_binding(self.bind_client, client_binding)
        } else {
            self.binding(client_binding)
        };
        if claims.bind != expected_bind {
            return Err(SessionError::WrongClient);
        }
        if self.revocation.contains(&claims.sid, now)
            || (is_legacy && self.revocation.contains(token, now))
        {
            return Err(SessionError::Revoked);
        }
        if is_legacy {
            return Ok(Claims {
                bind: self.binding(client_binding),
                ..claims
            });
        }
        Ok(claims)
    }

    pub fn refresh(&self, claims: &Claims) -> SessionGrant {
        let mut next = claims.clone();
        next.seen = now();
        SessionGrant {
            token: self.sign(&next),
            claims: next,
        }
    }

    pub fn needs_refresh(&self, claims: &Claims) -> bool {
        self.idle > 0 && now().saturating_sub(claims.seen) >= self.refresh_after
    }

    pub fn revoke(&self, session_id: &str) {
        self.revocation
            .revoke(session_id, now().saturating_add(self.ttl));
    }

    /// Revoke the session in a cookie without requiring a valid client binding.
    /// Used on logout and before issuing a replacement cookie at login.
    pub fn revoke_token(&self, token: &str) {
        if let Ok(claims) = self.open(token) {
            self.revocation
                .revoke(&claims.sid, now().saturating_add(self.ttl));
        } else if self.open_legacy_python(token).is_ok() {
            self.revocation
                .revoke(token, now().saturating_add(self.ttl));
        }
    }

    /// Revoke every tracked session for a user and reject new cookies for that
    /// user until the session TTL passes. Returns the number of tracked
    /// sessions that were revoked.
    pub fn revoke_user(&self, username: &str) -> usize {
        let now = now();
        let username = username.to_ascii_lowercase();
        self.revocation
            .revoke_user(&username, now.saturating_add(self.ttl));
        let Some((_, sessions)) = self.user_sessions.remove(&username) else {
            return 0;
        };
        let mut revoked = 0;
        for session in sessions {
            if session.exp > now && !self.revocation.contains(&session.sid, now) {
                self.revocation.revoke(&session.sid, session.exp);
                revoked += 1;
            }
        }
        revoked
    }

    pub fn clear_user_revocation(&self, username: &str) {
        self.revocation.remove_user(username);
    }

    pub fn is_user_revoked(&self, username: &str) -> bool {
        self.user_is_revoked(username, now())
    }

    pub fn cookie_header(&self, token: &str, claims: &Claims) -> String {
        let max_age = claims.exp.saturating_sub(now());
        let secure = if self.secure_cookies {
            "; Secure; Partitioned"
        } else {
            ""
        };
        format!(
            "{}={token}; Path=/; HttpOnly; SameSite={}; Max-Age={max_age}{secure}",
            self.cookie_name,
            self.same_site.as_str()
        )
    }

    pub fn clear_cookie(&self) -> String {
        let secure = if self.secure_cookies {
            "; Secure; Partitioned"
        } else {
            ""
        };
        format!(
            "{}=; Path=/; HttpOnly; SameSite={}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT{secure}",
            self.cookie_name,
            self.same_site.as_str()
        )
    }

    pub fn cookie_name(&self) -> &str {
        &self.cookie_name
    }

    pub fn has_shared_state(&self) -> bool {
        self.revocation.has_shared_state()
    }

    pub fn csrf_token(&self, ttl: Duration, client_binding: &str) -> String {
        let payload = serde_json::json!({
            "p": "csrf",
            "exp": now().saturating_add(ttl.as_secs()),
            "nonce": uuid::Uuid::new_v4().simple().to_string(),
            "bind": self.binding(client_binding),
        });
        let bytes = serde_json::to_vec(&payload).expect("csrf json");
        let encoded = URL_SAFE_NO_PAD.encode(bytes);
        let signature = sign_with_key(&self.csrf_key, encoded.as_bytes());
        format!("{encoded}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    pub fn verify_csrf(
        &self,
        token: &str,
        client_binding: &str,
    ) -> Result<CsrfClaims, SessionError> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(SessionError::BadCsrf);
        }
        let (payload, signature) = token.rsplit_once('.').ok_or(SessionError::BadCsrf)?;
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| SessionError::BadCsrf)?;
        verify_with_key(&self.csrf_key, payload, &signature).map_err(|_| SessionError::BadCsrf)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| SessionError::BadCsrf)?;
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| SessionError::BadCsrf)?;
        if value["p"] != "csrf" {
            return Err(SessionError::BadCsrf);
        }
        let exp = value["exp"].as_u64().ok_or(SessionError::BadCsrf)?;
        if now() >= exp {
            return Err(SessionError::BadCsrf);
        }
        if value["bind"].as_str().unwrap_or("") != self.binding(client_binding) {
            return Err(SessionError::BadCsrf);
        }
        let nonce = value["nonce"]
            .as_str()
            .ok_or(SessionError::BadCsrf)?
            .to_string();
        Ok(CsrfClaims { exp, nonce })
    }

    /// Validate and consume a CSRF token. A token cannot be used twice.
    pub fn consume_csrf(
        &self,
        token: &str,
        client_binding: &str,
    ) -> Result<CsrfClaims, SessionError> {
        let claims = self.verify_csrf(token, client_binding)?;
        let now = now();
        self.cap_csrf_tracking(now);
        match self.csrf_used.entry(claims.nonce.clone()) {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                if *entry.get() > now {
                    return Err(SessionError::BadCsrf);
                }
                entry.insert(claims.exp);
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                entry.insert(claims.exp);
            }
        }
        Ok(claims)
    }

    fn open(&self, token: &str) -> Result<Claims, SessionError> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(SessionError::Malformed);
        }
        let (payload, signature) = token.rsplit_once('.').ok_or(SessionError::Malformed)?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| SessionError::Malformed)?;
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| SessionError::Malformed)?;
        verify_with_key(&self.session_key, payload, &signature)?;
        let claims: Claims =
            serde_json::from_slice(&payload_bytes).map_err(|_| SessionError::Malformed)?;
        if claims.v != 1
            || claims.sub.is_empty()
            || claims.sub.chars().count() > MAX_USERNAME_CHARS
            || claims.sid.is_empty()
            || claims.iat > claims.exp
            || claims.seen > now().saturating_add(300)
        {
            return Err(SessionError::Malformed);
        }
        Ok(claims)
    }

    fn open_legacy_python(&self, token: &str) -> Result<Claims, SessionError> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(SessionError::Malformed);
        }
        let (payload, sig_hex) = token.rsplit_once('.').ok_or(SessionError::Malformed)?;
        let signature = hex::decode(sig_hex).map_err(|_| SessionError::Malformed)?;
        verify_with_key(&self.legacy_session_key, payload, &signature)?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| SessionError::Malformed)?;
        let envelope: LegacyEnvelope =
            serde_json::from_slice(&payload_bytes).map_err(|_| SessionError::Malformed)?;
        if envelope.d.u.is_empty()
            || envelope.d.u.chars().count() > MAX_USERNAME_CHARS
            || !envelope.t.is_finite()
            || envelope.t < 0.0
        {
            return Err(SessionError::Malformed);
        }
        let iat = envelope.t.floor() as u64;
        Ok(Claims {
            v: 1,
            sub: envelope.d.u,
            sid: legacy_sid(token),
            iat,
            exp: iat.saturating_add(self.ttl),
            seen: iat,
            bind: envelope.d.c,
        })
    }

    fn sign(&self, claims: &Claims) -> String {
        let payload = serde_json::to_vec(claims).expect("claims json");
        let encoded = URL_SAFE_NO_PAD.encode(payload);
        let signature = sign_with_key(&self.session_key, encoded.as_bytes());
        format!("{encoded}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    fn binding(&self, client_binding: &str) -> String {
        if !self.bind_client {
            return String::new();
        }
        let mut hasher = Sha256::new();
        hasher.update(client_binding.as_bytes());
        hex::encode(&hasher.finalize()[..16])
    }

    fn track_user_session(&self, claims: &Claims, now: u64) {
        self.cap_user_sessions(now);
        let mut sessions = self
            .user_sessions
            .entry(claims.sub.to_ascii_lowercase())
            .or_default();
        sessions.retain(|session| session.exp > now);
        sessions.push_back(SessionRef {
            sid: claims.sid.clone(),
            exp: claims.exp,
        });
        if self.max_sessions_per_user > 0 && sessions.len() > self.max_sessions_per_user {
            while sessions.len() > self.max_sessions_per_user {
                let oldest = sessions.pop_front().expect("tracked session");
                self.revocation.revoke(&oldest.sid, oldest.exp.max(now));
            }
        }
    }

    fn cap_csrf_tracking(&self, now: u64) {
        if self.csrf_used.len() <= MAX_TRACKED_CSRF {
            return;
        }
        self.csrf_used.retain(|_, expiry| *expiry > now);
        if self.csrf_used.len() <= MAX_TRACKED_CSRF {
            return;
        }
        let mut entries = self
            .csrf_used
            .iter()
            .map(|entry| (entry.key().clone(), *entry.value()))
            .collect::<Vec<_>>();
        entries.sort_by_key(|(_, expiry)| *expiry);
        let remove = self.csrf_used.len() - MAX_TRACKED_CSRF / 2;
        for (nonce, _) in entries.into_iter().take(remove) {
            self.csrf_used.remove(&nonce);
        }
    }

    fn cap_user_sessions(&self, now: u64) {
        if self.user_sessions.len() <= MAX_TRACKED_SESSION_USERS {
            return;
        }
        self.user_sessions.retain(|_, sessions| {
            sessions.retain(|session| session.exp > now);
            !sessions.is_empty()
        });
        if self.user_sessions.len() <= MAX_TRACKED_SESSION_USERS {
            return;
        }
        let mut entries = self
            .user_sessions
            .iter()
            .map(|entry| {
                let expiry = entry
                    .value()
                    .iter()
                    .map(|session| session.exp)
                    .max()
                    .unwrap_or(0);
                (entry.key().clone(), expiry)
            })
            .collect::<Vec<_>>();
        entries.sort_by_key(|(_, expiry)| *expiry);
        let remove = self.user_sessions.len() - MAX_TRACKED_SESSION_USERS / 2;
        for (username, _) in entries.into_iter().take(remove) {
            self.user_sessions.remove(&username);
        }
    }

    fn user_is_revoked(&self, username: &str, now: u64) -> bool {
        self.revocation.contains_user(username, now)
    }
}

fn derive_domain_key(secret: &[u8], domain: &[u8]) -> Arc<[u8]> {
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac key");
    mac.update(domain);
    Arc::from(mac.finalize().into_bytes().as_slice())
}

#[derive(Deserialize)]
struct LegacyEnvelope {
    d: LegacySessionData,
    t: f64,
}

#[derive(Deserialize)]
struct LegacySessionData {
    u: String,
    #[serde(default)]
    c: String,
}

fn legacy_sid(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    format!("legacy:{}", hex::encode(&digest[..16]))
}

fn legacy_binding(bind_client: bool, client_binding: &str) -> String {
    if !bind_client {
        return String::new();
    }
    let (ip, user_agent) = client_binding
        .split_once('\n')
        .unwrap_or((client_binding, ""));
    let payload = format!("{ip}:{user_agent}");
    hex::encode(&Sha256::digest(payload.as_bytes())[..16])
}

fn sign_with_key(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn verify_with_key(key: &[u8], payload: &str, signature: &[u8]) -> Result<(), SessionError> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(payload.as_bytes());
    mac.verify_slice(signature)
        .map_err(|_| SessionError::BadSignature)
}

impl SameSite {
    fn as_str(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
        }
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0)
}

pub fn parse_cookie<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(http::header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|value| {
            value.split(';').find_map(|part| {
                let (key, value) = part.trim().split_once('=')?;
                (key == name).then_some(value.trim_matches('"'))
            })
        })
}

pub fn client_binding(ip: &str, user_agent: &str) -> String {
    format!("{ip}\n{user_agent}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyConfig;

    fn proxy() -> ProxyConfig {
        // Build the fixture key at runtime so no credential-shaped literal lives in source.
        let secret: String = "jkmnpqrs"
            .chars()
            .cycle()
            .take(crate::config::MIN_SECRET_CHARS)
            .collect();
        serde_norway::from_str(&format!(
            r#"
secret_key: {secret}
session_ttl: 3600
idle_timeout: 300
secure_cookies: false
"#
        ))
        .unwrap()
    }

    #[test]
    fn session_round_trip_and_binding() {
        let manager = SessionManager::new(&proxy()).unwrap();
        let grant = manager
            .issue("alice", &client_binding("1.2.3.4", "ua"))
            .unwrap();
        let claims = manager
            .verify(&grant.token, &client_binding("1.2.3.4", "ua"))
            .unwrap();
        assert_eq!(claims.sub, "alice");
        assert!(matches!(
            manager.verify(&grant.token, &client_binding("1.2.3.5", "ua")),
            Err(SessionError::WrongClient)
        ));
    }

    #[test]
    fn tampered_and_expired_sessions_are_rejected() {
        let manager = SessionManager::new(&proxy()).unwrap();
        let grant = manager.issue("alice", "").unwrap();
        let tampered = format!("{}x", grant.token);
        assert!(manager.verify(&tampered, "").is_err());
        let mut claims = grant.claims;
        claims.iat = 1;
        claims.seen = 1;
        claims.exp = 1;
        let expired = manager.sign(&claims);
        assert!(matches!(
            manager.verify(&expired, ""),
            Err(SessionError::Expired)
        ));
    }

    #[test]
    fn malformed_token_envelopes_are_rejected() {
        let manager = SessionManager::new(&proxy()).unwrap();

        assert!(matches!(
            manager.verify_csrf("payload.!!", ""),
            Err(SessionError::BadCsrf)
        ));
        let signature = URL_SAFE_NO_PAD.encode([0_u8; 32]);
        assert!(matches!(
            manager.verify_csrf(&format!("payload.{signature}"), ""),
            Err(SessionError::BadCsrf)
        ));
        let payload = "!!";
        let signature =
            URL_SAFE_NO_PAD.encode(sign_with_key(&manager.csrf_key, payload.as_bytes()));
        assert!(matches!(
            manager.verify_csrf(&format!("{payload}.{signature}"), ""),
            Err(SessionError::BadCsrf)
        ));

        assert!(matches!(
            manager.verify("!!.AAAA", ""),
            Err(SessionError::Malformed)
        ));
        let payload = URL_SAFE_NO_PAD.encode(b"{}");
        assert!(matches!(
            manager.verify(&format!("{payload}.!!"), ""),
            Err(SessionError::Malformed)
        ));
    }

    #[test]
    fn idle_sessions_expire() {
        let mut config = proxy();
        config.idle_timeout = 1;
        let manager = SessionManager::new(&config).unwrap();
        let grant = manager.issue("alice", "").unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        assert!(matches!(
            manager.verify(&grant.token, ""),
            Err(SessionError::Idle)
        ));
    }

    #[test]
    fn csrf_tokens_are_signed_bound_and_single_use() {
        let manager = SessionManager::new(&proxy()).unwrap();
        let token = manager.csrf_token(Duration::from_secs(60), "client");
        manager.verify_csrf(&token, "client").unwrap();
        assert!(manager.verify_csrf(&token, "other").is_err());
        manager.consume_csrf(&token, "client").unwrap();
        assert!(manager.consume_csrf(&token, "client").is_err());
        assert!(manager.verify_csrf("bad", "client").is_err());
        let expired = manager.csrf_token(Duration::from_secs(0), "client");
        assert!(manager.verify_csrf(&expired, "client").is_err());
    }

    #[test]
    fn cookie_attributes_and_clearing() {
        let mut config = proxy();
        config.secure_cookies = true;
        let manager = SessionManager::new(&config).unwrap();
        let grant = manager.issue("alice", "").unwrap();
        let cookie = manager.cookie_header(&grant.token, &grant.claims);
        assert!(cookie.starts_with("__Host-ldapgate_session="));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("Partitioned"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(manager.clear_cookie().contains("Max-Age=0"));
    }

    #[test]
    fn revocation_is_checked_by_session_and_user() {
        let manager = SessionManager::new(&proxy()).unwrap();
        let grant = manager.issue("alice", "").unwrap();
        manager.revoke(&grant.claims.sid);
        assert!(matches!(
            manager.verify(&grant.token, ""),
            Err(SessionError::Revoked)
        ));
        let grant = manager.issue("alice", "").unwrap();
        assert_eq!(manager.revoke_user("alice"), 1);
        assert!(matches!(
            manager.verify(&grant.token, ""),
            Err(SessionError::Revoked)
        ));
        let next = manager.issue("alice", "").unwrap();
        assert!(matches!(
            manager.verify(&next.token, ""),
            Err(SessionError::Revoked)
        ));
        manager.clear_user_revocation("alice");
        let next = manager.issue("alice", "").unwrap();
        manager.verify(&next.token, "").unwrap();
    }

    #[test]
    fn oldest_session_is_revoked_at_the_per_user_limit() {
        let mut config = proxy();
        config.max_sessions_per_user = 1;
        let manager = SessionManager::new(&config).unwrap();
        let first = manager.issue("alice", "").unwrap();
        let second = manager.issue("alice", "").unwrap();
        assert!(matches!(
            manager.verify(&first.token, ""),
            Err(SessionError::Revoked)
        ));
        manager.verify(&second.token, "").unwrap();
    }

    #[test]
    fn logout_revokes_a_token_without_client_binding() {
        let manager = SessionManager::new(&proxy()).unwrap();
        let grant = manager
            .issue("alice", &client_binding("1.2.3.4", "ua"))
            .unwrap();
        manager.revoke_token(&grant.token);
        assert!(matches!(
            manager.verify(&grant.token, &client_binding("1.2.3.4", "ua")),
            Err(SessionError::Revoked)
        ));
    }

    #[test]
    fn cookies_parse_case_sensitively_by_name() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::COOKIE,
            "a=1; ldapgate_session=\"token\"; b=2".parse().unwrap(),
        );
        assert_eq!(parse_cookie(&headers, "ldapgate_session"), Some("token"));
        assert_eq!(parse_cookie(&headers, "missing"), None);
    }

    #[test]
    fn shared_revocation_crosses_session_managers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        let mut config = proxy();
        config.revocation_path = Some(path);
        let first = SessionManager::new(&config).unwrap();
        let second = SessionManager::new(&config).unwrap();
        let grant = first.issue("alice", "").unwrap();
        second.verify(&grant.token, "").unwrap();
        first.revoke(&grant.claims.sid);
        assert!(matches!(
            second.verify(&grant.token, ""),
            Err(SessionError::Revoked)
        ));

        let grant = first.issue("alice", "").unwrap();
        second.verify(&grant.token, "").unwrap();
        assert_eq!(first.revoke_user("alice"), 1);
        assert!(matches!(
            second.verify(&grant.token, ""),
            Err(SessionError::Revoked)
        ));
        let grant = first.issue("alice", "").unwrap();
        first.revoke(&grant.claims.sid);
        assert_eq!(first.revoke_user("alice"), 0);
        first.clear_user_revocation("alice");
        let grant = first.issue("alice", "").unwrap();
        second.verify(&grant.token, "").unwrap();
    }

    #[test]
    fn weak_secrets_and_empty_usernames_are_rejected() {
        let mut config = proxy();
        config.secret_key = "short".to_string();
        assert!(SessionManager::new(&config).is_err());
        let manager = SessionManager::new(&proxy()).unwrap();
        assert!(matches!(manager.issue("", ""), Err(SessionError::Username)));
    }

    #[test]
    fn refresh_updates_seen_and_strict_cookies_are_supported() {
        let mut config = proxy();
        config.cookie_samesite = "strict".to_string();
        let manager = SessionManager::new(&config).unwrap();
        let grant = manager.issue("alice", "").unwrap();
        let mut claims = grant.claims.clone();
        claims.seen = now().saturating_sub(31);
        assert!(manager.needs_refresh(&claims));
        let refreshed = manager.refresh(&claims);
        assert!(refreshed.claims.seen >= claims.seen);
        let cookie = manager.cookie_header(&refreshed.token, &refreshed.claims);
        assert!(cookie.contains("SameSite=Strict"));
        let clear = manager.clear_cookie();
        assert!(clear.contains("Max-Age=0"));
        assert!(!clear.contains("Secure"));
        let mut secure_config = proxy();
        secure_config.secure_cookies = true;
        let secure = SessionManager::new(&secure_config).unwrap();
        assert!(secure.clear_cookie().contains("Secure"));
        assert!(
            secure
                .cookie_header("token", &grant.claims)
                .contains("Partitioned")
        );
    }

    #[test]
    fn malformed_claim_shapes_are_rejected() {
        let manager = SessionManager::new(&proxy()).unwrap();
        let grant = manager.issue("alice", "").unwrap();
        let mut claims = grant.claims.clone();
        claims.v = 2;
        assert!(manager.verify(&manager.sign(&claims), "").is_err());
        let mut claims = grant.claims.clone();
        claims.sub.clear();
        assert!(manager.verify(&manager.sign(&claims), "").is_err());
        let mut claims = grant.claims.clone();
        claims.sid.clear();
        assert!(manager.verify(&manager.sign(&claims), "").is_err());
        let mut claims = grant.claims.clone();
        claims.iat = 10;
        claims.exp = 5;
        assert!(manager.verify(&manager.sign(&claims), "").is_err());
        let mut claims = grant.claims.clone();
        claims.seen = now() + 400;
        assert!(manager.verify(&manager.sign(&claims), "").is_err());
        let mut claims = grant.claims.clone();
        claims.sub = "a".repeat(MAX_USERNAME_CHARS + 1);
        assert!(manager.verify(&manager.sign(&claims), "").is_err());
    }

    #[test]
    fn revoking_an_unknown_user_is_a_no_op() {
        let manager = SessionManager::new(&proxy()).unwrap();
        assert_eq!(manager.revoke_user("missing"), 0);
        manager.clear_user_revocation("missing");
    }

    #[test]
    fn csrf_wrong_purpose_and_unbound_sessions_are_rejected() {
        let manager = SessionManager::new(&proxy()).unwrap();
        let payload = serde_json::json!({
            "p": "not-csrf",
            "exp": now() + 60,
            "nonce": "n",
            "bind": manager.binding(""),
        });
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!(
            "{encoded}.{}",
            URL_SAFE_NO_PAD.encode(sign_with_key(&manager.csrf_key, encoded.as_bytes()))
        );
        assert!(matches!(
            manager.verify_csrf(&token, ""),
            Err(SessionError::BadCsrf)
        ));

        let mut config = proxy();
        config.bind_client = false;
        let manager = SessionManager::new(&config).unwrap();
        let grant = manager.issue("alice", "anything").unwrap();
        manager.verify(&grant.token, "different").unwrap();
        let now = now();
        manager.cap_user_sessions(now);
        manager.cap_csrf_tracking(now);
    }

    #[test]
    fn tracking_maps_are_capped() {
        let manager = SessionManager::new(&proxy()).unwrap();
        let now = now();
        for index in 0..10_001 {
            manager.user_sessions.insert(
                format!("user{index}"),
                VecDeque::from([SessionRef {
                    sid: format!("sid{index}"),
                    exp: now + 60,
                }]),
            );
            manager.csrf_used.insert(format!("nonce{index}"), now + 60);
        }
        manager.cap_user_sessions(now);
        manager.cap_csrf_tracking(now);
        assert!(manager.user_sessions.len() <= 5_000);
        assert!(manager.csrf_used.len() <= 5_000);

        manager.user_sessions.clear();
        manager.csrf_used.clear();
        for index in 0..10_001 {
            manager.user_sessions.insert(
                format!("expired{index}"),
                VecDeque::from([SessionRef {
                    sid: format!("sid{index}"),
                    exp: now.saturating_sub(1),
                }]),
            );
            manager
                .csrf_used
                .insert(format!("expired{index}"), now.saturating_sub(1));
        }
        manager.cap_user_sessions(now);
        manager.cap_csrf_tracking(now);
        assert!(manager.user_sessions.is_empty());
        assert!(manager.csrf_used.is_empty());
    }

    #[test]
    fn multiple_cookie_headers_are_searched() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::COOKIE, "a=1".parse().unwrap());
        headers.append(
            http::header::COOKIE,
            "ldapgate_session=token; b=2".parse().unwrap(),
        );
        assert_eq!(parse_cookie(&headers, "ldapgate_session"), Some("token"));
    }

    #[test]
    fn overlong_usernames_are_rejected() {
        let manager = SessionManager::new(&proxy()).unwrap();
        let username = "a".repeat(129);
        assert!(matches!(
            manager.issue(&username, ""),
            Err(SessionError::Username)
        ));
    }

    #[test]
    fn malformed_tokens_and_expired_tracked_sessions_are_safe() {
        let manager = SessionManager::new(&proxy()).unwrap();
        manager.revoke_token("not-a-token");
        let grant = manager.issue("alice", "").unwrap();
        manager.revoke(&grant.claims.sid);
        assert_eq!(manager.revoke_user("alice"), 0);
        manager.user_sessions.insert(
            "bob".to_string(),
            VecDeque::from([SessionRef {
                sid: "expired".to_string(),
                exp: now().saturating_sub(1),
            }]),
        );
        assert_eq!(manager.revoke_user("bob"), 0);
    }

    #[test]
    fn oversized_tokens_and_idle_zero_refresh_and_domain_separation_are_enforced() {
        let mut config = proxy();
        config.idle_timeout = 0;
        let manager = SessionManager::new(&config).unwrap();
        let grant = manager.issue("alice", "").unwrap();
        let mut stale_seen = grant.claims.clone();
        stale_seen.seen = now().saturating_sub(3600);
        assert!(!manager.needs_refresh(&stale_seen));

        let oversized = "a".repeat(MAX_TOKEN_LEN + 1);
        assert!(matches!(
            manager.verify(&oversized, ""),
            Err(SessionError::Malformed)
        ));
        assert!(matches!(
            manager.verify_csrf(&oversized, ""),
            Err(SessionError::BadCsrf)
        ));

        // Session token cannot verify as CSRF token and vice versa.
        assert!(matches!(
            manager.verify_csrf(&grant.token, ""),
            Err(SessionError::BadCsrf)
        ));
        let csrf = manager.csrf_token(Duration::from_secs(60), "");
        assert!(manager.verify(&csrf, "").is_err());

        // Re-consuming an expired nonce entry succeeds while active nonce rejects.
        let nonce_only = manager.csrf_token(Duration::from_secs(60), "");
        let parsed = manager.consume_csrf(&nonce_only, "").unwrap();
        manager
            .csrf_used
            .insert(parsed.nonce.clone(), now().saturating_sub(1));
        manager.consume_csrf(&nonce_only, "").unwrap();
        assert!(matches!(
            manager.consume_csrf(&nonce_only, ""),
            Err(SessionError::BadCsrf)
        ));
    }

    fn sign_legacy_python(secret: &str, payload: serde_json::Value) -> String {
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let key = format!(":{secret}");
        let sig = hex::encode(sign_with_key(key.as_bytes(), encoded.as_bytes()));
        format!("{encoded}.{sig}")
    }

    #[test]
    fn legacy_python_cookies_verify_bind_and_revoke() {
        let dir = tempfile::tempdir().unwrap();
        let rev_path = dir.path().join("revoked.json");
        let mut config = proxy();
        config.revocation_path = Some(rev_path.clone());
        let manager = SessionManager::new(&config).unwrap();
        let secret = &config.secret_key;
        let now_ts = now() as f64;
        let client = client_binding("1.2.3.4", "ua");
        let py_bind = legacy_binding(true, &client);

        let token = sign_legacy_python(
            secret,
            serde_json::json!({"d": {"u": "alice", "c": py_bind, "n": "nonce"}, "t": now_ts}),
        );
        let claims = manager.verify(&token, &client).unwrap();
        assert_eq!(claims.sub, "alice");
        assert_eq!(claims.bind, manager.binding(&client));
        assert!(matches!(
            manager.verify(&token, &client_binding("9.9.9.9", "ua")),
            Err(SessionError::WrongClient)
        ));

        // Revoking a legacy token persists the raw token string for Python too.
        manager.revoke_token(&token);
        assert!(matches!(
            manager.verify(&token, &client),
            Err(SessionError::Revoked)
        ));

        // Legacy tokens issued before bind_client=false work without client hash.
        let mut unbound_cfg = proxy();
        unbound_cfg.bind_client = false;
        let unbound = SessionManager::new(&unbound_cfg).unwrap();
        let unbound_token = sign_legacy_python(
            &unbound_cfg.secret_key,
            serde_json::json!({"d": {"u": "bob", "c": "", "n": "n"}, "t": now_ts}),
        );
        assert_eq!(unbound.verify(&unbound_token, "any").unwrap().sub, "bob");

        // Malformed legacy payloads are rejected cleanly.
        manager.revoke_token(&"a".repeat(MAX_TOKEN_LEN + 1));
        for bad in [
            serde_json::json!({"d": {"u": "", "c": ""}, "t": now_ts}),
            serde_json::json!({"d": {"u": "a".repeat(MAX_USERNAME_CHARS + 1), "c": ""}, "t": now_ts}),
            serde_json::json!({"d": {"u": "alice", "c": ""}, "t": -1.0}),
            serde_json::json!({"wrong": true}),
        ] {
            let bad_token = sign_legacy_python(secret, bad);
            assert!(manager.verify(&bad_token, &client).is_err());
        }
        let non_b64_key = format!(":{secret}");
        let bad_b64_sig = hex::encode(sign_with_key(non_b64_key.as_bytes(), b"!!!"));
        assert!(
            manager
                .verify(&format!("!!!.{bad_b64_sig}"), &client)
                .is_err()
        );
    }
}
