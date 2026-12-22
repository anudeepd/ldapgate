//! Axum middleware for embedded LDAP authentication.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use dashmap::DashMap;
use ipnet::IpNet;
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};

use crate::config::{Config, ConfigError, ProxyConfig, is_safe_host};
use crate::directory::{Directory, DirectoryError, LdapDirectory};
use crate::login::{login_page, safe_redirect};
use crate::session::{Claims, SessionError, SessionManager, client_binding, parse_cookie};
use crate::shared::{RateLimiter, RatePolicy};

const LOGIN_BODY_LIMIT: usize = 64 * 1024;
const MAX_BASIC_CACHE_ENTRIES: usize = 10_000;

#[derive(Clone, Debug)]
pub struct AuthUser {
    pub username: String,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
    pub method: AuthMethod,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthMethod {
    Session,
    Basic,
}

pub struct LoginRender<'a> {
    pub app_name: &'a str,
    pub action: &'a str,
    pub csrf: &'a str,
    pub redirect: &'a str,
    pub error: Option<&'a str>,
    pub nonce: &'a str,
}

pub type LoginRenderer = Arc<dyn Fn(&LoginRender<'_>) -> String + Send + Sync>;

#[derive(Clone)]
pub struct AuthState {
    inner: Arc<Inner>,
    login_renderer: LoginRenderer,
}

struct Inner {
    config: Config,
    sessions: SessionManager,
    directory: Arc<dyn Directory>,
    basic_cache: DashMap<String, BasicCacheEntry>,
    rate: RateLimiter,
    header_name: HeaderName,
    trusted_proxies: Vec<IpNet>,
}

#[derive(Clone)]
struct BasicCacheEntry {
    user: AuthUser,
    expires: Instant,
}

impl AuthState {
    pub fn new(config: Config, directory: Arc<dyn Directory>) -> Result<Self, ConfigError> {
        config.validate()?;
        let sessions = SessionManager::new(&config.proxy).expect("validated session manager");
        let header_name =
            HeaderName::from_bytes(config.proxy.user_header.as_bytes()).expect("validated header");
        let trusted_proxies = config.proxy.trusted_proxy_networks();
        let rate = RateLimiter::new(
            config.proxy.rate_limit_state_path.clone(),
            RatePolicy {
                max_failures: config.proxy.rate_limit_max_failures,
                window_seconds: config.proxy.rate_limit_window_seconds,
                lockout_seconds: config.proxy.rate_limit_lockout_seconds,
            },
        );
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                sessions,
                directory,
                basic_cache: DashMap::new(),
                rate,
                header_name,
                trusted_proxies,
            }),
            login_renderer: Arc::new(default_login_render),
        })
    }

    pub fn from_config(config: Config) -> Result<Self, ConfigError> {
        let directory = LdapDirectory::new(config.ldap.clone())
            .map_err(|error| ConfigError::Invalid(error.to_string()))?;
        Self::new(config, Arc::new(directory))
    }

    pub fn from_path(path: impl AsRef<std::path::Path>) -> Result<Self, ConfigError> {
        Self::from_config(Config::from_path(path)?)
    }

    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    pub fn sessions(&self) -> &SessionManager {
        &self.inner.sessions
    }

    pub fn user_header(&self) -> &HeaderName {
        &self.inner.header_name
    }

    #[must_use]
    pub fn with_login_renderer(mut self, renderer: LoginRenderer) -> Self {
        self.login_renderer = renderer;
        self
    }

    /// Apply a new local allowlist to the directory without a restart.
    pub fn replace_allowed_users(&self, users: &[String]) -> Result<(), DirectoryError> {
        self.inner.directory.replace_allowed_users(users)?;
        self.inner.basic_cache.clear();
        Ok(())
    }

    /// Revoke every session and cached Basic credential for a user.
    pub fn revoke_user(&self, username: &str) -> usize {
        let normalized = username.trim().to_ascii_lowercase();
        self.inner
            .basic_cache
            .retain(|_, entry| entry.user.username.to_ascii_lowercase() != normalized);
        self.inner.sessions.revoke_user(&normalized)
    }
}

/// Axum middleware. Mount it outside the application middleware so it can
/// short-circuit login, logout, and challenge requests before the app sees
/// them.
pub async fn middleware(
    State(state): State<AuthState>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    let client = client_info(&state, &request);
    let scheme = effective_scheme(&state, &request);
    let requires_https = state.inner.config.proxy.secure_cookies && scheme != "https";
    let mut response = if requires_https {
        https_required()
    } else {
        strip_forwarded_headers(&mut request);
        strip_user_header(&mut request, &state.inner.header_name);
        if path == state.inner.config.proxy.login_path {
            strip_authorization(&mut request);
            login_route(&state, request, &client).await
        } else if path == state.inner.config.proxy.logout_path {
            strip_authorization(&mut request);
            logout_route(&state, request).await
        } else if state.inner.config.proxy.is_public(&path) {
            strip_authorization(&mut request);
            inject_forwarded_headers(&state, &mut request, &client, &scheme);
            next.run(request).await
        } else {
            authenticated_request(&state, request, next, &client, &scheme).await
        }
    };
    apply_security_headers(&state, &mut response, &path, &scheme);
    if method == Method::HEAD {
        // Axum handles HEAD body removal, but keep the header policy explicit
        // for short-circuited responses.
        response.headers_mut().remove(header::TRANSFER_ENCODING);
    }
    response
}

async fn run_auth_op<T, F>(has_disk_state: bool, op: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    if has_disk_state {
        tokio::task::spawn_blocking(op)
            .await
            .expect("blocking auth task")
    } else {
        op()
    }
}

async fn authenticated_request(
    state: &AuthState,
    mut request: Request,
    next: Next,
    client: &ClientInfo,
    scheme: &str,
) -> Response {
    let binding = client_binding(&client.ip, &client.user_agent);
    let mut refresh: Option<(String, Claims)> = None;
    let mut clear_session = false;
    let mut authenticated: Option<AuthUser> = None;

    if let Some(header) = request.headers().get(header::AUTHORIZATION)
        && let Ok(value) = header.to_str()
        && let Some(credentials) = basic_credentials(value)
    {
        match basic_auth(state, client, credentials).await {
            Ok(user) => authenticated = Some(user),
            Err(error) => {
                warn!(error = %error, "basic authentication failed");
                return match error {
                    DirectoryError::Unavailable(_) => {
                        StatusCode::SERVICE_UNAVAILABLE.into_response()
                    }
                    DirectoryError::Configuration(_) => {
                        StatusCode::INTERNAL_SERVER_ERROR.into_response()
                    }
                    DirectoryError::InvalidCredentials => unauthorized(state),
                };
            }
        }
    }

    if authenticated.is_none()
        && let Some(token) = parse_cookie(request.headers(), state.inner.sessions.cookie_name())
    {
        let sessions = state.inner.sessions.clone();
        let token_owned = token.to_string();
        let binding_owned = binding.clone();
        let verify_result = run_auth_op(sessions.has_shared_state(), move || {
            sessions.verify(&token_owned, &binding_owned)
        })
        .await;
        match verify_result {
            Ok(claims) => {
                if state.inner.sessions.needs_refresh(&claims) {
                    let grant = state.inner.sessions.refresh(&claims);
                    refresh = Some((grant.token, grant.claims));
                }
                authenticated = Some(AuthUser {
                    username: claims.sub.clone(),
                    display_name: None,
                    groups: Vec::new(),
                    method: AuthMethod::Session,
                });
            }
            Err(error) => {
                debug!(error = %error, "session rejected");
                if !matches!(error, SessionError::WrongClient) {
                    clear_session = true;
                }
            }
        }
    }

    let Some(user) = authenticated else {
        let mut response = if wants_html(request.headers())
            && (request.method() == Method::GET || request.method() == Method::HEAD)
        {
            login_redirect(state, request.uri().path(), request.uri().query())
        } else {
            unauthorized(state)
        };
        if clear_session {
            response.headers_mut().append(
                header::SET_COOKIE,
                header_value(state.inner.sessions.clear_cookie()),
            );
        }
        return response;
    };

    strip_authorization(&mut request);
    let safe_username = user.username.replace(['\r', '\n'], "");
    if let Ok(value) = HeaderValue::from_str(&safe_username) {
        request
            .headers_mut()
            .insert(state.inner.header_name.clone(), value);
    }
    request.extensions_mut().insert(user);
    inject_forwarded_headers(state, &mut request, client, scheme);

    let mut response = next.run(request).await;
    if let Some((token, claims)) = refresh {
        response.headers_mut().append(
            header::SET_COOKIE,
            header_value(state.inner.sessions.cookie_header(&token, &claims)),
        );
    }
    response
}

async fn login_route(state: &AuthState, request: Request, client: &ClientInfo) -> Response {
    let binding = client_binding(&client.ip, &client.user_agent);
    match *request.method() {
        Method::GET | Method::HEAD => {
            if let Some(token) = parse_cookie(request.headers(), state.inner.sessions.cookie_name())
            {
                let sessions = state.inner.sessions.clone();
                let token_owned = token.to_string();
                let binding_owned = binding.clone();
                let valid = run_auth_op(sessions.has_shared_state(), move || {
                    sessions.verify(&token_owned, &binding_owned).is_ok()
                })
                .await;
                if valid {
                    let target = redirect_target(request.uri().query(), "/");
                    return redirect(&target);
                }
            }
            let target = redirect_target(request.uri().query(), "/");
            let error = query_error(request.uri().query());
            login_response(state, StatusCode::OK, &target, error, &binding)
        }
        Method::POST => {
            if !same_origin(&state.inner.config.proxy, request.headers()) {
                return StatusCode::FORBIDDEN.into_response();
            }
            let content_type = request
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            if !content_type.starts_with("application/x-www-form-urlencoded") {
                return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
            }
            let old_session = parse_cookie(request.headers(), state.inner.sessions.cookie_name())
                .map(str::to_string);
            if request
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<usize>().ok())
                .is_some_and(|length| length > LOGIN_BODY_LIMIT)
            {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            }
            let body = match axum::body::to_bytes(request.into_body(), LOGIN_BODY_LIMIT).await {
                Ok(body) => body,
                Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
            };
            let form = url::form_urlencoded::parse(&body)
                .into_owned()
                .collect::<HashMap<_, _>>();
            let username = form
                .get("username")
                .map(String::as_str)
                .unwrap_or("")
                .trim();
            let password = form.get("password").map(String::as_str).unwrap_or("");
            let csrf = form
                .get("csrf_token")
                .or_else(|| form.get("csrf"))
                .map(String::as_str)
                .unwrap_or("");
            let redirect_to =
                safe_redirect(form.get("redirect").map(String::as_str).unwrap_or("/"));
            if state.inner.sessions.consume_csrf(csrf, &binding).is_err() {
                return login_response(
                    state,
                    StatusCode::OK,
                    &redirect_to,
                    Some("Your sign-in page expired. Please try again."),
                    &binding,
                );
            }
            let rate_check = {
                let rate = state.inner.rate.clone();
                let ip = client.ip.clone();
                let user = username.to_string();
                run_auth_op(rate.has_shared_state(), move || rate.check(&ip, &user)).await
            };
            if rate_check.is_err() {
                warn!(ip = %client.ip, "login locked out");
                return login_response(
                    state,
                    StatusCode::OK,
                    &redirect_to,
                    Some("Too many attempts. Try again later."),
                    &binding,
                );
            }
            if username.is_empty()
                || password.is_empty()
                || username.len() > 256
                || password.len() > 1024
            {
                let rate = state.inner.rate.clone();
                let ip = client.ip.clone();
                let user = username.to_string();
                run_auth_op(rate.has_shared_state(), move || {
                    rate.record_failure(&ip, &user)
                })
                .await;
                return login_response(
                    state,
                    StatusCode::OK,
                    &redirect_to,
                    Some("Enter a username and password."),
                    &binding,
                );
            }
            match state.inner.directory.authenticate(username, password).await {
                Ok(user) => {
                    let rate = state.inner.rate.clone();
                    let sessions = state.inner.sessions.clone();
                    let ip = client.ip.clone();
                    let user_owned = username.to_string();
                    let old = old_session.clone();
                    run_auth_op(
                        rate.has_shared_state() || sessions.has_shared_state(),
                        move || {
                            rate.record_success(&ip, &user_owned);
                            if let Some(old) = old.as_deref() {
                                sessions.revoke_token(old);
                            }
                        },
                    )
                    .await;
                    let grant = match state.inner.sessions.issue(&user.username, &binding) {
                        Ok(grant) => grant,
                        Err(error) => {
                            warn!(error = %error, "could not issue a session");
                            return login_response(
                                state,
                                StatusCode::INTERNAL_SERVER_ERROR,
                                &redirect_to,
                                Some("Authentication service is misconfigured."),
                                &binding,
                            );
                        }
                    };
                    let cookie = state
                        .inner
                        .sessions
                        .cookie_header(&grant.token, &grant.claims);
                    let mut response = redirect(&redirect_to);
                    response
                        .headers_mut()
                        .append(header::SET_COOKIE, header_value(cookie));
                    let log_user = username_log(&state.inner.config.proxy, &user.username);
                    info!(user = %log_user, ip = %client.ip, "login succeeded");
                    response
                }
                Err(DirectoryError::InvalidCredentials) => {
                    let log_user = username_log(&state.inner.config.proxy, username);
                    debug!(user = %log_user, ip = %client.ip, "login failed");
                    let rate = state.inner.rate.clone();
                    let ip = client.ip.clone();
                    let user_owned = username.to_string();
                    run_auth_op(rate.has_shared_state(), move || {
                        rate.record_failure(&ip, &user_owned)
                    })
                    .await;
                    login_response(
                        state,
                        StatusCode::OK,
                        &redirect_to,
                        Some("Invalid username or password."),
                        &binding,
                    )
                }
                Err(DirectoryError::Unavailable(message)) => {
                    warn!(error = %message, "directory unavailable during login");
                    login_response(
                        state,
                        StatusCode::SERVICE_UNAVAILABLE,
                        &redirect_to,
                        Some("Authentication service is unavailable."),
                        &binding,
                    )
                }
                Err(error) => {
                    warn!(error = %error, "directory configuration error");
                    login_response(
                        state,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &redirect_to,
                        Some("Authentication service is misconfigured."),
                        &binding,
                    )
                }
            }
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn logout_route(state: &AuthState, request: Request) -> Response {
    if !matches!(*request.method(), Method::POST) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    if !same_origin(&state.inner.config.proxy, request.headers()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(token) = parse_cookie(request.headers(), state.inner.sessions.cookie_name()) {
        let sessions = state.inner.sessions.clone();
        let token_owned = token.to_string();
        run_auth_op(sessions.has_shared_state(), move || {
            sessions.revoke_token(&token_owned)
        })
        .await;
    }
    let mut response = redirect(&state.inner.config.proxy.login_path);
    response.headers_mut().append(
        header::SET_COOKIE,
        header_value(state.inner.sessions.clear_cookie()),
    );
    response
}

async fn basic_auth(
    state: &AuthState,
    client: &ClientInfo,
    credentials: &str,
) -> Result<AuthUser, DirectoryError> {
    let decoded = STANDARD
        .decode(credentials)
        .map_err(|_| DirectoryError::InvalidCredentials)?;
    let decoded = String::from_utf8(decoded).map_err(|_| DirectoryError::InvalidCredentials)?;
    let (username, password) = decoded
        .split_once(':')
        .ok_or(DirectoryError::InvalidCredentials)?;
    let username = username.trim();
    if username.is_empty() || password.is_empty() || username.len() > 256 || password.len() > 1024 {
        return Err(DirectoryError::InvalidCredentials);
    }
    let key = hash_header(credentials);
    let (rate_locked, user_revoked) = {
        let rate = state.inner.rate.clone();
        let sessions = state.inner.sessions.clone();
        let ip = client.ip.clone();
        let user = username.to_string();
        run_auth_op(
            rate.has_shared_state() || sessions.has_shared_state(),
            move || {
                (
                    rate.check(&ip, &user).is_err(),
                    sessions.is_user_revoked(&user),
                )
            },
        )
        .await
    };
    if rate_locked {
        return Err(DirectoryError::InvalidCredentials);
    }
    if user_revoked {
        state.inner.basic_cache.remove(&key);
        return Err(DirectoryError::InvalidCredentials);
    }
    if let Some(cached) = state.inner.basic_cache.get(&key)
        && cached.expires > Instant::now()
    {
        return Ok(cached.user.clone());
    }
    let user = match state.inner.directory.authenticate(username, password).await {
        Ok(user) => user,
        Err(error) => {
            if matches!(error, DirectoryError::InvalidCredentials) {
                let rate = state.inner.rate.clone();
                let ip = client.ip.clone();
                let user = username.to_string();
                run_auth_op(rate.has_shared_state(), move || {
                    rate.record_failure(&ip, &user)
                })
                .await;
            }
            return Err(error);
        }
    };
    let rate = state.inner.rate.clone();
    let ip = client.ip.clone();
    let user_owned = username.to_string();
    run_auth_op(rate.has_shared_state(), move || {
        rate.record_success(&ip, &user_owned)
    })
    .await;
    let auth_user = AuthUser {
        username: user.username,
        display_name: user.display_name,
        groups: user.groups,
        method: AuthMethod::Basic,
    };
    if state.inner.config.proxy.basic_auth_cache_ttl > 0 {
        cap_basic_cache(&state.inner.basic_cache);
        state.inner.basic_cache.insert(
            key,
            BasicCacheEntry {
                user: auth_user.clone(),
                expires: Instant::now()
                    + Duration::from_secs(state.inner.config.proxy.basic_auth_cache_ttl),
            },
        );
    }
    Ok(auth_user)
}

fn default_login_render(context: &LoginRender<'_>) -> String {
    login_page(
        context.app_name,
        context.action,
        context.csrf,
        context.redirect,
        context.error,
        context.nonce,
    )
}

fn login_response(
    state: &AuthState,
    status: StatusCode,
    redirect_to: &str,
    error: Option<&str>,
    binding: &str,
) -> Response {
    let csrf = state.inner.sessions.csrf_token(
        Duration::from_secs(state.inner.config.proxy.csrf_ttl.max(30)),
        binding,
    );
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let page = (state.login_renderer)(&LoginRender {
        app_name: &state.inner.config.proxy.app_name,
        action: &state.inner.config.proxy.login_path,
        csrf: &csrf,
        redirect: redirect_to,
        error,
        nonce: &nonce,
    });
    let csp = format!(
        "default-src 'self'; form-action 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'nonce-{nonce}'; img-src 'self' data:; font-src 'self' data:"
    );
    let mut response = (status, Html(page)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp).expect("ascii CSP"),
    );
    response
}

fn login_redirect(state: &AuthState, path: &str, query: Option<&str>) -> Response {
    let target = match query {
        Some(query) if !query.is_empty() => format!("{path}?{query}"),
        _ => path.to_string(),
    };
    let encoded =
        percent_encoding::utf8_percent_encode(&target, percent_encoding::NON_ALPHANUMERIC);
    redirect(&format!(
        "{}?redirect={encoded}",
        state.inner.config.proxy.login_path
    ))
}

fn header_value(value: String) -> HeaderValue {
    HeaderValue::from_str(&value).expect("internally generated header value")
}

fn redirect(location: &str) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    let value = HeaderValue::from_str(location).unwrap_or_else(|_| HeaderValue::from_static("/"));
    response.headers_mut().insert(header::LOCATION, value);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn unauthorized(state: &AuthState) -> Response {
    let realm = state.inner.config.proxy.app_name.replace(['"', '\\'], "");
    let mut response = StatusCode::UNAUTHORIZED.into_response();
    if let Ok(value) = HeaderValue::from_str(&format!("Basic realm=\"{realm}\"")) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    response
}

fn https_required() -> Response {
    let mut response = (StatusCode::MISDIRECTED_REQUEST, "HTTPS required").into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false)
}

fn query_error(query: Option<&str>) -> Option<&'static str> {
    let query = query?;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == "error" {
            return match value.as_ref() {
                "invalid" => Some("Invalid username or password."),
                "required" => Some("Username and password required."),
                "locked" => Some("Too many failed attempts. Please try again later."),
                "expired" => Some("Your sign-in page expired. Please try again."),
                _ => None,
            };
        }
    }
    None
}

fn redirect_target(query: Option<&str>, fallback: &str) -> String {
    let Some(query) = query else {
        return fallback.to_string();
    };
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == "redirect" {
            return safe_redirect(&value);
        }
    }
    fallback.to_string()
}

fn basic_credentials(value: &str) -> Option<&str> {
    let (scheme, credentials) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("basic")
        .then_some(credentials.trim())
}

fn strip_user_header(request: &mut Request, header_name: &HeaderName) {
    request.headers_mut().remove(header_name);
}

fn strip_authorization(request: &mut Request) {
    request.headers_mut().remove(header::AUTHORIZATION);
}

fn strip_forwarded_headers(request: &mut Request) {
    let names = request
        .headers()
        .keys()
        .filter(|name| name.as_str().starts_with("x-forwarded-"))
        .cloned()
        .collect::<Vec<_>>();
    for name in names {
        request.headers_mut().remove(name);
    }
}

fn inject_forwarded_headers(
    state: &AuthState,
    request: &mut Request,
    client: &ClientInfo,
    scheme: &str,
) {
    request
        .headers_mut()
        .insert("x-forwarded-for", header_value(client.direct_ip.clone()));
    request
        .headers_mut()
        .insert("x-forwarded-proto", header_value(scheme.to_string()));
    if let Some(host) = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .filter(|value| is_safe_host(value))
        .filter(|value| {
            state.inner.config.proxy.trusted_hosts.is_empty()
                || state
                    .inner
                    .config
                    .proxy
                    .trusted_hosts
                    .iter()
                    .any(|trusted| trusted.eq_ignore_ascii_case(value))
        })
    {
        let host = host.to_string();
        request
            .headers_mut()
            .insert("x-forwarded-host", header_value(host));
    }
}

#[derive(Debug)]
struct ClientInfo {
    ip: String,
    direct_ip: String,
    user_agent: String,
}

fn client_info(state: &AuthState, request: &Request) -> ClientInfo {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let direct_ip = peer
        .map(|address| address.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let mut ip = direct_ip.clone();
    if let Some(peer) = peer
        && state
            .inner
            .trusted_proxies
            .iter()
            .any(|network| network.contains(&peer.ip()))
        && let Some(forwarded) = request
            .headers()
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
    {
        let entries = forwarded
            .split(',')
            .filter_map(|entry| entry.trim().parse::<IpAddr>().ok())
            .collect::<Vec<_>>();
        for entry in entries.into_iter().rev() {
            if !state
                .inner
                .trusted_proxies
                .iter()
                .any(|network| network.contains(&entry))
            {
                ip = entry.to_string();
                break;
            }
        }
    }
    let user_agent = request
        .headers()
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(256)
        .collect();
    ClientInfo {
        ip,
        direct_ip,
        user_agent,
    }
}

fn effective_scheme(state: &AuthState, request: &Request) -> String {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    if let Some(peer) = peer
        && state
            .inner
            .trusted_proxies
            .iter()
            .any(|network| network.contains(&peer.ip()))
        && let Some(value) = request
            .headers()
            .get("x-forwarded-proto")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .map(str::trim)
            .filter(|value| {
                value.eq_ignore_ascii_case("http") || value.eq_ignore_ascii_case("https")
            })
    {
        return value.to_ascii_lowercase();
    }
    if request
        .uri()
        .scheme_str()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
    {
        return "https".to_string();
    }
    "http".to_string()
}

fn same_origin(config: &ProxyConfig, headers: &HeaderMap) -> bool {
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    if !is_safe_host(host) {
        return false;
    }
    if !config.trusted_hosts.is_empty()
        && !config
            .trusted_hosts
            .iter()
            .any(|trusted| trusted.eq_ignore_ascii_case(host))
    {
        return false;
    }
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let referer = headers
        .get(header::REFERER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if origin.is_empty() || referer.is_empty() {
        return false;
    }
    url_matches_host(origin, host) && url_matches_host(referer, host)
}

fn url_matches_host(value: &str, host: &str) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let url_host = url.host_str().expect("http URLs have a host");
    let Some((host_name, host_port)) = host_parts(host) else {
        return false;
    };
    if !url_host.eq_ignore_ascii_case(&host_name) {
        return false;
    }
    let url_port = url
        .port()
        .unwrap_or(if url.scheme() == "https" { 443 } else { 80 });
    match host_port {
        Some(host_port) => host_port == url_port,
        None => url_port == 80 || url_port == 443,
    }
}

fn host_parts(host: &str) -> Option<(String, Option<u16>)> {
    // A custom scheme keeps an explicit ":80" from being normalized away.
    let url = url::Url::parse(&format!("x://{host}")).ok()?;
    Some((url.host_str()?.to_string(), url.port()))
}

fn cap_basic_cache(cache: &DashMap<String, BasicCacheEntry>) {
    if cache.len() <= MAX_BASIC_CACHE_ENTRIES {
        return;
    }
    let now = Instant::now();
    cache.retain(|_, entry| entry.expires > now);
    if cache.len() <= MAX_BASIC_CACHE_ENTRIES {
        return;
    }
    let mut entries = cache
        .iter()
        .map(|entry| (entry.key().clone(), entry.value().expires))
        .collect::<Vec<_>>();
    entries.sort_by_key(|(_, expires)| *expires);
    let remove = cache.len() - MAX_BASIC_CACHE_ENTRIES / 2;
    for (key, _) in entries.into_iter().take(remove) {
        cache.remove(&key);
    }
}

fn username_log(config: &ProxyConfig, username: &str) -> String {
    if !config.mask_usernames_in_logs {
        return username.replace(['\r', '\n'], "");
    }
    let digest = Sha256::digest(username.as_bytes());
    let first = username.chars().next().unwrap_or('?');
    format!("{first}***{}", hex::encode(&digest[..4]))
}

fn hash_header(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    hex::encode(hasher.finalize())
}

fn apply_security_headers(state: &AuthState, response: &mut Response, path: &str, scheme: &str) {
    let status = response.status();
    let is_auth_path =
        path == state.inner.config.proxy.login_path || path == state.inner.config.proxy.logout_path;
    let headers = response.headers_mut();
    for (name, value) in [
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=()",
        ),
        ("pragma", "no-cache"),
    ] {
        headers
            .entry(HeaderName::from_static(name))
            .or_insert(HeaderValue::from_static(value));
    }
    if !is_auth_path {
        headers.entry(header::CONTENT_SECURITY_POLICY).or_insert(
            HeaderValue::from_static(
                "default-src 'self'; form-action 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self' data:",
            ),
        );
    }
    if scheme == "https" {
        headers
            .entry("cross-origin-opener-policy")
            .or_insert(HeaderValue::from_static("same-origin"));
        if state.inner.config.proxy.secure_cookies && state.inner.config.proxy.hsts_max_age > 0 {
            headers
                .entry(header::STRICT_TRANSPORT_SECURITY)
                .or_insert(header_value(format!(
                    "max-age={}; includeSubDomains",
                    state.inner.config.proxy.hsts_max_age
                )));
        }
    }
    if is_auth_path || (status.is_client_error() || status.is_server_error()) {
        headers
            .entry(header::CACHE_CONTROL)
            .or_insert(HeaderValue::from_static("no-store"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_target_accepts_one_level_of_encoding_and_rejects_offsite() {
        assert_eq!(
            redirect_target(Some("redirect=%2Ffiles%2Fx"), "/"),
            "/files/x"
        );
        assert_eq!(
            redirect_target(Some("redirect=https%3A%2F%2Fevil"), "/"),
            "/"
        );
        assert_eq!(redirect_target(None, "/"), "/");
    }

    #[test]
    fn html_detection_is_explicit() {
        assert!(wants_html(&HeaderMap::from_iter([(
            header::ACCEPT,
            HeaderValue::from_static("text/html,application/xhtml+xml")
        )])));
        assert!(!wants_html(&HeaderMap::new()));
    }

    #[test]
    fn basic_scheme_is_case_insensitive() {
        assert_eq!(basic_credentials("Basic abc"), Some("abc"));
        assert_eq!(basic_credentials("basic abc"), Some("abc"));
        assert_eq!(basic_credentials("Bearer abc"), None);
    }

    #[test]
    fn same_origin_requires_origin_and_referer() {
        let config: ProxyConfig = serde_norway::from_str(
            "secret_key: p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8\nsecure_cookies: false\n",
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("files.example:8443"));
        assert!(!same_origin(&config, &headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://files.example:8443"),
        );
        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://files.example:8443/login"),
        );
        assert!(same_origin(&config, &headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example:8443"),
        );
        assert!(!same_origin(&config, &headers));
    }

    #[test]
    fn query_errors_are_limited_to_known_codes() {
        assert_eq!(
            query_error(Some("error=invalid")),
            Some("Invalid username or password.")
        );
        assert_eq!(
            query_error(Some("error=required")),
            Some("Username and password required.")
        );
        assert_eq!(
            query_error(Some("error=locked")),
            Some("Too many failed attempts. Please try again later.")
        );
        assert_eq!(
            query_error(Some("error=expired")),
            Some("Your sign-in page expired. Please try again.")
        );
        assert_eq!(query_error(Some("error=unknown")), None);
        assert_eq!(query_error(Some("other=1")), None);
        assert_eq!(query_error(None), None);
    }

    #[test]
    fn username_log_masks_and_unmasks() {
        let mut config: ProxyConfig = serde_norway::from_str(
            "secret_key: p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8\nsecure_cookies: false\n",
        )
        .unwrap();
        let masked = username_log(&config, "alice");
        assert!(masked.starts_with("a***"));
        config.mask_usernames_in_logs = false;
        assert_eq!(username_log(&config, "alice\r\n"), "alice");
    }

    #[test]
    fn basic_cache_and_cookie_name_helpers_are_capped() {
        let cache = DashMap::new();
        let expires = Instant::now() + Duration::from_secs(60);
        for index in 0..10_001 {
            cache.insert(
                format!("key{index}"),
                BasicCacheEntry {
                    user: AuthUser {
                        username: format!("user{index}"),
                        display_name: None,
                        groups: Vec::new(),
                        method: AuthMethod::Basic,
                    },
                    expires,
                },
            );
        }
        cap_basic_cache(&cache);
        assert!(cache.len() <= 5_000);
    }

    #[test]
    fn origin_and_host_helpers_cover_edge_cases() {
        let mut config: ProxyConfig = serde_norway::from_str(
            "secret_key: p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8\nsecure_cookies: false\ntrusted_hosts: [\"files.example\"]\n",
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("files.example"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://files.example"),
        );
        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://files.example/login"),
        );
        assert!(same_origin(&config, &headers));
        headers.insert(header::HOST, HeaderValue::from_static("other.example"));
        assert!(!same_origin(&config, &headers));
        config.trusted_hosts.clear();
        headers.insert(header::HOST, HeaderValue::from_static("files.example:80"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://files.example"),
        );
        assert!(!same_origin(&config, &headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("ftp://files.example"),
        );
        assert!(!same_origin(&config, &headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://files.example:443"),
        );
        headers.insert(header::HOST, HeaderValue::from_static("files.example"));
        assert!(same_origin(&config, &headers));
        assert!(host_parts("bad host").is_none());
        assert!(!url_matches_host("https:///path", "host"));
        assert!(url_matches_host("http://host", "host"));
        headers.insert(header::HOST, HeaderValue::from_static("bad/host"));
        assert!(!same_origin(&config, &headers));
    }

    #[test]
    fn state_accessors_and_constructors_are_exercised() {
        let directory = Arc::new(crate::directory::StaticDirectory::new());
        let state = AuthState::new(
            crate::config::Config::from_yaml(
                "ldap:\n  url: ldap://127.0.0.1:1\n  base_dn: dc=example,dc=com\n  user_filter: \"(uid={username})\"\n  allowed_users: [alice]\n  block_plaintext_ldap: false\nproxy:\n  secret_key: p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8\n  secure_cookies: false\n",
            )
            .unwrap(),
            directory,
        )
        .unwrap();
        assert_eq!(state.config().proxy.app_name, "ldapgate");
        assert_eq!(state.user_header().as_str(), "x-forwarded-user");
        assert!(!state.sessions().cookie_name().is_empty());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ldap.yaml");
        std::fs::write(
            &path,
            "ldap:\n  url: ldap://127.0.0.1:1\n  base_dn: dc=example,dc=com\n  user_filter: \"(uid={username})\"\n  allowed_users: [alice]\n  block_plaintext_ldap: false\nproxy:\n  secret_key: p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8\n  secure_cookies: false\n",
        )
        .unwrap();
        let state = AuthState::from_path(&path).unwrap();
        assert!(!state.config().proxy.secure_cookies);
        let _ = AuthState::from_config(state.config().clone()).unwrap();

        let cache = DashMap::new();
        cap_basic_cache(&cache);
        let expired = Instant::now() - Duration::from_secs(1);
        for index in 0..10_001 {
            cache.insert(
                format!("expired{index}"),
                BasicCacheEntry {
                    user: AuthUser {
                        username: "user".to_string(),
                        display_name: None,
                        groups: Vec::new(),
                        method: AuthMethod::Basic,
                    },
                    expires: expired,
                },
            );
        }
        cap_basic_cache(&cache);
        assert!(cache.is_empty());
    }

    #[test]
    fn client_info_and_scheme_helpers_cover_proxy_chains() {
        let directory = Arc::new(crate::directory::StaticDirectory::new());
        let state = AuthState::new(
            crate::config::Config::from_yaml(
                "ldap:\n  url: ldap://127.0.0.1:1\n  base_dn: dc=example,dc=com\n  user_filter: \"(uid={username})\"\n  allowed_users: [alice]\n  block_plaintext_ldap: false\nproxy:\n  secret_key: p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8\n  secure_cookies: false\n  trusted_proxies: [\"127.0.0.1/32\"]\n",
            )
            .unwrap(),
            directory,
        )
        .unwrap();
        let mut request = Request::builder()
            .uri("/")
            .header(header::USER_AGENT, "ua")
            .header("x-forwarded-for", "203.0.113.1, 127.0.0.1")
            .header("x-forwarded-proto", "https")
            .body(axum::body::Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1))));
        let info = client_info(&state, &request);
        assert_eq!(info.ip, "203.0.113.1");
        assert_eq!(effective_scheme(&state, &request), "https");
        let request = Request::builder()
            .uri("/")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(effective_scheme(&state, &request), "http");
        state.replace_allowed_users(&["alice".to_string()]).unwrap();
    }

    #[test]
    fn url_and_redirect_helpers_cover_rejections() {
        assert_eq!(redirect_target(Some("x=1"), "/"), "/");
        assert_eq!(basic_credentials("Basic"), None);
        assert!(!url_matches_host("not a url", "host"));
        assert!(!url_matches_host("ftp://host", "host"));
        assert!(!url_matches_host("https://host", "bad host"));
        assert!(!url_matches_host("https://host", "other"));
        assert!(url_matches_host("https://host:443", "host"));
        assert!(url_matches_host("https://host", "host:443"));
        assert!(url_matches_host("https://host", "host"));
        assert!(!url_matches_host("https://host:444", "host"));
        let mut config: ProxyConfig = serde_norway::from_str(
            "secret_key: p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8\nsecure_cookies: false\n",
        )
        .unwrap();
        let headers = HeaderMap::new();
        assert!(!same_origin(&config, &headers));
        config.trusted_hosts = vec!["files.example".to_string()];
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("files.example"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://files.example"),
        );
        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://files.example/x"),
        );
        assert!(same_origin(&config, &headers));
    }

    #[test]
    fn login_is_revoked_after_a_token_is_used() {
        let manager = SessionManager::new(
            &serde_norway::from_str(
                "secret_key: p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8\nsecure_cookies: false\n",
            )
            .unwrap(),
        )
        .unwrap();
        let grant = manager.issue("alice", "").unwrap();
        manager.revoke_token(&grant.token);
        assert!(manager.verify(&grant.token, "").is_err());
    }

    fn test_state(proxy: &str, users: &[(&str, &str)]) -> AuthState {
        let mut directory = crate::directory::StaticDirectory::new();
        for (user, password) in users {
            directory = directory.with_user(user, password);
        }
        let proxy = proxy.replace('\n', "\n  ");
        AuthState::new(
            crate::config::Config::from_yaml(&format!(
                "ldap:\n  url: ldap://127.0.0.1:1\n  base_dn: dc=example,dc=com\n  user_filter: \"(uid={{username}})\"\n  allowed_users: [alice]\n  block_plaintext_ldap: false\nproxy:\n  secret_key: p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8\n  {proxy}\n"
            ))
            .unwrap(),
            Arc::new(directory),
        )
        .unwrap()
    }

    #[test]
    fn client_info_handles_missing_peers_and_trusted_chains() {
        let state = test_state(
            "secure_cookies: false\ntrusted_proxies: [\"127.0.0.1/32\"]",
            &[],
        );
        let request = Request::builder()
            .uri("/")
            .body(axum::body::Body::empty())
            .unwrap();
        let info = client_info(&state, &request);
        assert_eq!(info.ip, "unknown");
        assert_eq!(info.direct_ip, "unknown");

        let mut request = Request::builder()
            .uri("/")
            .body(axum::body::Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1))));
        let info = client_info(&state, &request);
        assert_eq!(info.ip, "127.0.0.1");

        request.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.1.1.1, 127.0.0.1, 127.0.0.1"),
        );
        let info = client_info(&state, &request);
        assert_eq!(info.ip, "10.1.1.1");

        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("127.0.0.1"));
        let info = client_info(&state, &request);
        assert_eq!(info.ip, "127.0.0.1");

        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("not-an-ip"));
        let info = client_info(&state, &request);
        assert_eq!(info.ip, "127.0.0.1");
    }

    #[test]
    fn effective_scheme_rejects_unknown_forwarded_protocols() {
        let state = test_state(
            "secure_cookies: false\ntrusted_proxies: [\"127.0.0.1/32\"]",
            &[],
        );
        let mut request = Request::builder()
            .uri("/")
            .header("x-forwarded-proto", "ftp")
            .body(axum::body::Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1))));
        assert_eq!(effective_scheme(&state, &request), "http");
        request
            .headers_mut()
            .insert("x-forwarded-proto", HeaderValue::from_static("http"));
        assert_eq!(effective_scheme(&state, &request), "http");
        assert_eq!(
            effective_scheme(&test_state("secure_cookies: false", &[]), &request),
            "http"
        );
    }

    #[test]
    fn same_origin_rejects_a_missing_referer() {
        let config: ProxyConfig = serde_norway::from_str(
            "secret_key: p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8\nsecure_cookies: false\n",
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("files.example"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://files.example"),
        );
        assert!(!same_origin(&config, &headers));
    }

    #[test]
    fn unauthorized_omits_an_invalid_challenge() {
        let state = test_state("secure_cookies: false\napp_name: \"bad\\nname\"", &[]);
        let response = unauthorized(&state);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());
    }

    #[test]
    fn forwarded_headers_skip_missing_untrusted_and_unsafe_hosts() {
        let state = test_state(
            "secure_cookies: false\ntrusted_hosts: [\"files.example\"]",
            &[],
        );
        let client = ClientInfo {
            ip: "127.0.0.1".to_string(),
            direct_ip: "127.0.0.1".to_string(),
            user_agent: String::new(),
        };
        let mut request = Request::builder()
            .uri("/")
            .body(axum::body::Body::empty())
            .unwrap();
        inject_forwarded_headers(&state, &mut request, &client, "https");
        assert_eq!(request.headers()["x-forwarded-for"], "127.0.0.1");
        assert_eq!(request.headers()["x-forwarded-proto"], "https");
        assert!(request.headers().get("x-forwarded-host").is_none());

        let mut request = Request::builder()
            .uri("/")
            .header(header::HOST, "other.example")
            .body(axum::body::Body::empty())
            .unwrap();
        inject_forwarded_headers(&state, &mut request, &client, "http");
        assert!(request.headers().get("x-forwarded-host").is_none());

        let mut request = Request::builder()
            .uri("/")
            .header(header::HOST, "bad/host")
            .body(axum::body::Body::empty())
            .unwrap();
        inject_forwarded_headers(&state, &mut request, &client, "https");
        assert!(request.headers().get("x-forwarded-host").is_none());

        let mut request = Request::builder()
            .uri("/")
            .header(header::HOST, "files.example")
            .body(axum::body::Body::empty())
            .unwrap();
        inject_forwarded_headers(&state, &mut request, &client, "https");
        assert_eq!(request.headers()["x-forwarded-host"], "files.example");
    }

    #[tokio::test]
    async fn basic_auth_ignores_an_expired_cache_entry() {
        let state = test_state("secure_cookies: false", &[("alice", "secret")]);
        let client = ClientInfo {
            ip: "127.0.0.1".to_string(),
            direct_ip: "127.0.0.1".to_string(),
            user_agent: "ua".to_string(),
        };
        let credentials = STANDARD.encode("alice:secret");
        state.inner.basic_cache.insert(
            hash_header(&credentials),
            BasicCacheEntry {
                user: AuthUser {
                    username: "stale".to_string(),
                    display_name: None,
                    groups: Vec::new(),
                    method: AuthMethod::Basic,
                },
                expires: Instant::now() - Duration::from_secs(1),
            },
        );
        let user = basic_auth(&state, &client, &credentials).await.unwrap();
        assert_eq!(user.username, "alice");
        assert_eq!(
            state
                .inner
                .basic_cache
                .get(&hash_header(&credentials))
                .unwrap()
                .user
                .username,
            "alice"
        );
    }

    #[tokio::test]
    async fn basic_auth_with_a_zero_cache_ttl_does_not_cache() {
        let state = test_state(
            "secure_cookies: false\nbasic_auth_cache_ttl: 0",
            &[("alice", "secret")],
        );
        let client = ClientInfo {
            ip: "127.0.0.1".to_string(),
            direct_ip: "127.0.0.1".to_string(),
            user_agent: "ua".to_string(),
        };
        let credentials = STANDARD.encode("alice:secret");
        assert!(basic_auth(&state, &client, &credentials).await.is_ok());
        assert!(state.inner.basic_cache.is_empty());
    }

    fn raw_config() -> crate::config::Config {
        serde_norway::from_str(
            "ldap:\n  url: ldap://127.0.0.1:1\n  base_dn: dc=example,dc=com\n  user_filter: \"(uid={username})\"\n  allowed_users: [alice]\n  block_plaintext_ldap: false\nproxy:\n  secret_key: p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8\n  secure_cookies: false\n",
        )
        .unwrap()
    }

    #[test]
    fn auth_state_construction_reports_each_configuration_error() {
        let directory = Arc::new(crate::directory::StaticDirectory::new());
        let mut invalid = raw_config();
        invalid.proxy.session_cookie_name = "bad name".to_string();
        assert!(AuthState::new(invalid, directory.clone()).is_err());
        let mut weak = raw_config();
        weak.proxy.secret_key = "short".to_string();
        assert!(AuthState::new(weak, directory.clone()).is_err());
        let mut header = raw_config();
        header.proxy.user_header = "bad header".to_string();
        assert!(AuthState::new(header, directory.clone()).is_err());
        assert!(AuthState::from_config(raw_config()).is_ok());
        let mut broken = raw_config();
        broken.ldap.tls_ca_cert_file = Some(std::path::PathBuf::from("/definitely/missing.pem"));
        assert!(AuthState::from_config(broken).is_err());
        assert!(AuthState::from_path(std::path::Path::new("/definitely/missing.yaml")).is_err());
    }

    #[test]
    fn host_parsing_rejects_empty_and_malformed_hosts() {
        assert!(host_parts("").is_none());
        assert!(host_parts("bad host").is_none());
        assert_eq!(
            host_parts("files.example:8443"),
            Some(("files.example".to_string(), Some(8443)))
        );
    }

    #[tokio::test]
    async fn basic_auth_cache_respects_revocation_lockout_and_allowlist_changes() {
        let state = test_state(
            "secure_cookies: false\nrate_limit_max_failures: 1\nrate_limit_lockout_seconds: 60",
            &[("alice", "secret")],
        );
        let client = ClientInfo {
            ip: "127.0.0.1".to_string(),
            direct_ip: "127.0.0.1".to_string(),
            user_agent: "ua".to_string(),
        };
        let credentials = STANDARD.encode("alice:secret");
        assert!(basic_auth(&state, &client, &credentials).await.is_ok());

        // Revoking the user invalidates cached Basic auth immediately.
        state.revoke_user("alice");
        assert!(matches!(
            basic_auth(&state, &client, &credentials).await,
            Err(DirectoryError::InvalidCredentials)
        ));
        state.sessions().clear_user_revocation("alice");

        // Re-cache, then clear via allowlist replacement.
        assert!(basic_auth(&state, &client, &credentials).await.is_ok());
        state.replace_allowed_users(&["alice".to_string()]).unwrap();
        assert!(state.inner.basic_cache.is_empty());

        // Re-cache, then lock out the IP via rate limiter.
        assert!(basic_auth(&state, &client, &credentials).await.is_ok());
        state.inner.rate.record_failure(&client.ip, "alice");
        assert!(matches!(
            basic_auth(&state, &client, &credentials).await,
            Err(DirectoryError::InvalidCredentials)
        ));
    }

    #[test]
    fn direct_https_uri_and_custom_auth_paths_work_without_proxy() {
        let state = test_state(
            "secure_cookies: false\nlogin_path: /signin\nlogout_path: /signout",
            &[],
        );
        let request = Request::builder()
            .uri("https://files.example/private")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(effective_scheme(&state, &request), "https");

        let mut response = StatusCode::OK.into_response();
        apply_security_headers(&state, &mut response, "/signin", "https");
        assert!(
            response
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .is_none()
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            response.headers()["permissions-policy"],
            "camera=(), microphone=(), geolocation=()"
        );

        let non_ascii = redirect("/café");
        assert_eq!(non_ascii.headers()[header::LOCATION], "/");
    }
}
