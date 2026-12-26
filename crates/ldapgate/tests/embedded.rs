use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use axum::Extension;
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::middleware;
use axum::response::IntoResponse;
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use ldapgate::{
    AuthState, AuthUser, Config, Directory, DirectoryError, StaticDirectory, middleware as auth,
};
use tower::ServiceExt;

const ORIGIN: &str = "http://testserver";
const REFERER: &str = "http://testserver/_auth/login";

fn config(extra_proxy: &str) -> Config {
    let secure = if extra_proxy.contains("secure_cookies") {
        ""
    } else {
        "secure_cookies: false"
    };
    let session_ttl = if extra_proxy.contains("session_ttl") {
        ""
    } else {
        "session_ttl: 3600"
    };
    let idle_timeout = if extra_proxy.contains("idle_timeout") {
        ""
    } else {
        "idle_timeout: 300"
    };
    serde_norway::from_str(&format!(
        r#"
ldap:
  url: ldap://127.0.0.1:389
  base_dn: dc=example,dc=com
  user_filter: "(uid={{username}})"
  allowed_users: [alice, bob]
  block_plaintext_ldap: false
proxy:
  secret_key: p8Kq2vN7xR4mT9wY6cJ3hF5sD1aL0zB8
  {session_ttl}
  {idle_timeout}
  app_name: Test Gate
  user_header: X-Forwarded-User
  {secure}
  {extra_proxy}
"#,
        secure = secure,
        session_ttl = session_ttl,
        idle_timeout = idle_timeout
    ))
    .unwrap()
}

async fn app(extra_proxy: &str) -> Router {
    let directory = StaticDirectory::new()
        .with_user("alice", "secret")
        .with_user("bob", "bob-secret");
    app_with_directory(extra_proxy, Arc::new(directory)).await
}

async fn app_with_directory(extra_proxy: &str, directory: Arc<dyn Directory>) -> Router {
    let state = AuthState::new(config(extra_proxy), directory).unwrap();
    app_with_state(state).await
}

async fn app_with_state(state: AuthState) -> Router {
    Router::new()
        .route("/", get(whoami))
        .route("/public", get(public_headers))
        .layer(middleware::from_fn_with_state(state, auth))
}

async fn whoami(
    Extension(user): Extension<AuthUser>,
    headers: http::HeaderMap,
) -> impl IntoResponse {
    format!(
        "{}:{}:{}:{}:{}:{}:{}",
        user.method as u8,
        user.username,
        headers
            .get("x-forwarded-user")
            .and_then(|value| value.to_str().ok())
            .unwrap_or(""),
        headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .unwrap_or(""),
        headers
            .get("x-forwarded-proto")
            .and_then(|value| value.to_str().ok())
            .unwrap_or(""),
        headers
            .get("x-forwarded-host")
            .and_then(|value| value.to_str().ok())
            .unwrap_or(""),
        headers.get(header::AUTHORIZATION).is_some(),
    )
}

async fn public_headers(headers: http::HeaderMap) -> impl IntoResponse {
    format!(
        "{}:{}",
        headers
            .get("x-forwarded-user")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("none"),
        headers.get(header::AUTHORIZATION).is_some()
    )
}

async fn read_response(response: http::Response<Body>) -> (StatusCode, http::HeaderMap, String) {
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&bytes).to_string())
}

fn request(method: &str, uri: &str) -> http::request::Builder {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "testserver")
        .header(header::USER_AGENT, "ldapgate-test")
}

fn form_request(uri: &str, form: &str) -> http::Request<Body> {
    let mut request = request("POST", uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, ORIGIN)
        .header(header::REFERER, REFERER)
        .body(Body::from(form.to_string()))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000))));
    request
}

fn with_peer(mut request: http::Request<Body>) -> http::Request<Body> {
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000))));
    request
}

fn csrf_from(html: &str) -> String {
    let marker = "name=\"csrf_token\" value=\"";
    let start = html.find(marker).expect("csrf field") + marker.len();
    html[start..].split('"').next().unwrap().to_string()
}

fn cookie_from(headers: &http::HeaderMap) -> String {
    headers
        .get(header::SET_COOKIE)
        .expect("set-cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

async fn start_login(app: &Router) -> String {
    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", "/_auth/login").body(Body::empty()).unwrap(),
        ))
        .await
        .unwrap();
    let (status, _, html) = read_response(response).await;
    assert_eq!(status, StatusCode::OK);
    csrf_from(&html)
}

async fn login(app: &Router, username: &str, password: &str) -> http::Response<Body> {
    let csrf = start_login(app).await;
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("username", username)
        .append_pair("password", password)
        .append_pair("csrf_token", &csrf)
        .append_pair("redirect", "/")
        .finish();
    app.clone()
        .oneshot(form_request("/_auth/login", &form))
        .await
        .unwrap()
}

async fn follow_login_error(app: &Router, response: http::Response<Body>) -> (String, String) {
    let (status, headers, _) = read_response(response).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = headers
        .get(header::LOCATION)
        .expect("login redirect location")
        .to_str()
        .unwrap()
        .to_string();
    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", &location).body(Body::empty()).unwrap(),
        ))
        .await
        .unwrap();
    let (page_status, _, html) = read_response(response).await;
    assert_eq!(page_status, StatusCode::OK);
    (location, html)
}

#[tokio::test]
async fn browser_login_cookie_headers_and_logout() {
    let app = app("").await;

    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let (status, headers, _) = read_response(response).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        headers
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("/_auth/login?redirect=")
    );

    let response = login(&app, "alice", "secret").await;
    let (status, headers, _) = read_response(response).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let cookie = cookie_from(&headers);
    assert!(cookie.starts_with("ldapgate_session="));

    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::COOKIE, &cookie)
                .header("x-forwarded-user", "mallory")
                .header("x-forwarded-for", "203.0.113.9")
                .header("x-forwarded-proto", "https")
                .header("x-forwarded-host", "evil.example")
                .header(header::AUTHORIZATION, "Bearer spoofed")
                .header(header::HOST, "testserver")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let (status, headers, body_text) = read_response(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body_text, "0:alice:alice:127.0.0.1:http:testserver:false");
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");

    let form = url::form_urlencoded::Serializer::new(String::new()).finish();
    let mut logout = form_request("/_auth/logout", &form);
    logout
        .headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    let response = app.clone().oneshot(logout).await.unwrap();
    let (status, headers, _) = read_response(response).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/_auth/login");
    assert!(
        headers
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );

    let response = app
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::COOKIE, &cookie)
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

struct CountingDirectory {
    inner: StaticDirectory,
    calls: AtomicUsize,
}

#[async_trait]
impl Directory for CountingDirectory {
    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<ldapgate::AuthenticatedUser, DirectoryError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.authenticate(username, password).await
    }
}

#[tokio::test]
async fn basic_auth_challenges_accepts_caches_and_strips_headers() {
    let directory = Arc::new(CountingDirectory {
        inner: StaticDirectory::new().with_user("alice", "secret"),
        calls: AtomicUsize::new(0),
    });
    let app = app_with_directory("", directory.clone()).await;

    let response = app
        .clone()
        .oneshot(with_peer(request("GET", "/").body(Body::empty()).unwrap()))
        .await
        .unwrap();
    let (status, headers, _) = read_response(response).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        headers
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Basic realm=\"Test Gate\"")
    );

    let credentials = STANDARD.encode("alice:secret");
    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::AUTHORIZATION, format!("Basic {credentials}"))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let (status, headers, body_text) = read_response(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body_text, "1:alice:alice:127.0.0.1:http:testserver:false");
    assert!(headers.get(header::AUTHORIZATION).is_none());
    assert_eq!(directory.calls.load(Ordering::SeqCst), 1);

    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::AUTHORIZATION, format!("Basic {credentials}"))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(directory.calls.load(Ordering::SeqCst), 1);

    let wrong = STANDARD.encode("alice:wrong");
    let response = app
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::AUTHORIZATION, format!("Basic {wrong}"))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(directory.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn login_failures_lock_out_the_ip_and_user() {
    let app = app("rate_limit_max_failures: 3\n  rate_limit_window_seconds: 60\n  rate_limit_lockout_seconds: 60").await;
    for _ in 0..3 {
        let response = login(&app, "alice", "wrong").await;
        let (location, html) = follow_login_error(&app, response).await;
        assert!(location.contains("error=invalid"));
        assert!(html.contains("Invalid username or password"));
    }
    let response = login(&app, "alice", "secret").await;
    let (location, html) = follow_login_error(&app, response).await;
    assert!(location.contains("error=locked"));
    assert!(html.contains("Too many failed attempts"));
}

#[tokio::test]
async fn csrf_origin_and_logout_method_are_enforced() {
    let app = app("").await;

    let form = "username=alice&password=secret&csrf_token=x";
    let response = app
        .clone()
        .oneshot(with_peer(
            request("POST", "/_auth/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = app
        .clone()
        .oneshot(form_request("/_auth/login", form))
        .await
        .unwrap();
    let (location, html) = follow_login_error(&app, response).await;
    assert!(location.contains("error=expired"));
    assert!(html.contains("Your sign-in page expired. Please try again."));
    assert!(!html.contains("Invalid form submission"));

    let csrf = start_login(&app).await;
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("username", "alice")
        .append_pair("password", "secret")
        .append_pair("csrf_token", &csrf)
        .finish();
    let response = app
        .clone()
        .oneshot(form_request("/_auth/login", &form))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let response = app
        .clone()
        .oneshot(form_request("/_auth/login", &form))
        .await
        .unwrap();
    let (location, html) = follow_login_error(&app, response).await;
    assert!(location.contains("error=expired"));
    assert!(html.contains("Your sign-in page expired. Please try again."));
    assert!(!html.contains("Invalid form submission"));

    let response = app
        .oneshot(with_peer(
            request("GET", "/_auth/logout").body(Body::empty()).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn public_paths_skip_auth_and_spoofing_is_stripped() {
    let app = app("static_paths: [\"/public\"]").await;
    let response = app
        .oneshot(with_peer(
            request("GET", "/public")
                .header("x-forwarded-user", "mallory")
                .header(header::AUTHORIZATION, "Basic c3Bvb2Y6c3Bvb2Y=")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let (status, headers, body_text) = read_response(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body_text, "none:false");
    assert!(headers.get("x-forwarded-user").is_none());
}

#[tokio::test]
async fn secure_cookies_require_https_from_a_trusted_proxy() {
    let app = app(
        "secure_cookies: true\n  trusted_proxies: [\"127.0.0.1\"]\n  static_paths: [\"/public\"]",
    )
    .await;

    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", "/public").body(Body::empty()).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);

    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", "/public")
                .header("x-forwarded-proto", "https")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let mut untrusted = request("GET", "/_auth/login").body(Body::empty()).unwrap();
    untrusted
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 2], 4000))));
    untrusted
        .headers_mut()
        .insert("x-forwarded-proto", "https".parse().unwrap());
    let response = app.clone().oneshot(untrusted).await.unwrap();
    assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);

    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", "/_auth/login").body(Body::empty()).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);

    let response = app
        .oneshot(with_peer(
            request("GET", "/_auth/login")
                .header("x-forwarded-proto", "https")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let (status, headers, _) = read_response(response).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get(header::SET_COOKIE).is_none());
    assert!(headers.get(header::STRICT_TRANSPORT_SECURITY).is_some());
}

#[tokio::test]
async fn shared_revocation_crosses_app_instances() {
    let dir = tempfile::tempdir().unwrap();
    let revoked = dir.path().join("revoked.json");
    let extra = format!("revocation_path: {:?}", revoked);
    let first = app(&extra).await;
    let second = app(&extra).await;
    let response = login(&first, "alice", "secret").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let cookie = cookie_from(response.headers());

    let response = second
        .clone()
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let mut logout = form_request("/_auth/logout", "");
    logout
        .headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    let response = second.oneshot(logout).await.unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let response = first
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::COOKIE, &cookie)
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn shared_rate_limit_crosses_app_instances() {
    let dir = tempfile::tempdir().unwrap();
    let rate = dir.path().join("rate.json");
    let extra = format!(
        "rate_limit_max_failures: 2\n  rate_limit_window_seconds: 60\n  rate_limit_lockout_seconds: 60\n  rate_limit_state_path: {rate:?}"
    );
    let first = app(&extra).await;
    let second = app(&extra).await;
    for _ in 0..2 {
        let response = login(&first, "alice", "wrong").await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
    }
    let response = login(&second, "alice", "secret").await;
    let (location, html) = follow_login_error(&second, response).await;
    assert!(location.contains("error=locked"));
    assert!(html.contains("Too many failed attempts"));
}

#[tokio::test]
async fn login_rejects_bad_content_length_media_type_and_empty_fields() {
    let app = app("").await;
    let response = app
        .clone()
        .oneshot(form_request("/_auth/login", "").tap(|request| {
            request.headers_mut().insert(
                header::CONTENT_LENGTH,
                header::HeaderValue::from_static("999999"),
            );
        }))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let mut request = form_request("/_auth/login", "{}");
    request.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let csrf = start_login(&app).await;
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("username", "")
        .append_pair("password", "")
        .append_pair("csrf_token", &csrf)
        .finish();
    let response = app
        .clone()
        .oneshot(form_request("/_auth/login", &form))
        .await
        .unwrap();
    let (location, html) = follow_login_error(&app, response).await;
    assert!(location.contains("error=required"));
    assert!(html.contains("Username and password required"));
}

trait Tap: Sized {
    fn tap(mut self, f: impl FnOnce(&mut Self)) -> Self {
        f(&mut self);
        self
    }
}
impl Tap for http::Request<Body> {}

#[tokio::test]
async fn logout_requires_a_safe_origin() {
    let app = app("").await;
    let response = app
        .clone()
        .oneshot(with_peer(
            request("POST", "/_auth/logout")
                .header(header::COOKIE, "ldapgate_session=x")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn unavailable_directories_return_service_errors() {
    let directory = Arc::new(StaticDirectory::new().unavailable());
    let app = app_with_directory("", directory).await;
    let response = login(&app, "alice", "secret").await;
    let (location, html) = follow_login_error(&app, response).await;
    assert!(location.contains("error=unavailable"));
    assert!(html.contains("Authentication service is unavailable"));

    let credentials = STANDARD.encode("alice:secret");
    let response = app
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::AUTHORIZATION, format!("Basic {credentials}"))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

struct BrokenDirectory;
#[async_trait]
impl Directory for BrokenDirectory {
    async fn authenticate(
        &self,
        _username: &str,
        _password: &str,
    ) -> Result<ldapgate::AuthenticatedUser, DirectoryError> {
        Err(DirectoryError::Configuration("bad config".to_string()))
    }
}

#[tokio::test]
async fn non_ascii_redirect_query_does_not_panic() {
    let app = app("").await;
    let response = login(&app, "alice", "secret").await;
    let cookie = cookie_from(response.headers());
    let response = app
        .oneshot(with_peer(
            request("GET", "/_auth/login?redirect=/caf%C3%A9")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/");
}

#[tokio::test]
async fn configuration_errors_redirect_to_the_login_page_with_an_error() {
    let app = app_with_directory("", Arc::new(BrokenDirectory)).await;
    let response = login(&app, "alice", "secret").await;
    let (location, html) = follow_login_error(&app, response).await;
    assert!(location.contains("error=misconfigured"));
    assert!(html.contains("misconfigured"));
}

#[tokio::test]
async fn a_custom_login_renderer_replaces_the_page() {
    let directory = Arc::new(StaticDirectory::new().with_user("alice", "secret"));
    let state = AuthState::new(config(""), directory)
        .unwrap()
        .with_login_renderer(Arc::new(|context| format!("custom:{}", context.nonce)));
    let app = app_with_state(state).await;
    let response = app
        .oneshot(with_peer(
            request("GET", "/_auth/login").body(Body::empty()).unwrap(),
        ))
        .await
        .unwrap();
    let (status, _, html) = read_response(response).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.starts_with("custom:"));
}

#[tokio::test]
async fn login_get_redirects_with_a_valid_session_and_refreshes_it() {
    let app = app("session_ttl: 5\n  idle_timeout: 4").await;
    let response = login(&app, "alice", "secret").await;
    let cookie = cookie_from(response.headers());
    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", "/_auth/login")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    let response = app
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get(header::SET_COOKIE).is_some());
}

#[tokio::test]
async fn basic_auth_rejects_malformed_credentials_without_directory_calls() {
    let directory = Arc::new(CountingDirectory {
        inner: StaticDirectory::new().with_user("alice", "secret"),
        calls: AtomicUsize::new(0),
    });
    let app = app_with_directory("", directory.clone()).await;
    for value in ["Basic !!!", "Basic bm9jb2xvbg==", "Basic YWxpY2U6"] {
        let response = app
            .clone()
            .oneshot(with_peer(
                request("GET", "/")
                    .header(header::AUTHORIZATION, value)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(directory.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn login_method_and_trusted_host_are_checked() {
    let app = app("trusted_hosts: [\"other.example\"]").await;
    let csrf = start_login(&app).await;
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("username", "alice")
        .append_pair("password", "secret")
        .append_pair("csrf_token", &csrf)
        .finish();
    let response = app
        .clone()
        .oneshot(form_request("/_auth/login", &form))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = app
        .oneshot(with_peer(
            request("PUT", "/_auth/login").body(Body::empty()).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn a_session_that_cannot_be_issued_returns_a_server_error() {
    let username = "a".repeat(129);
    let directory = Arc::new(StaticDirectory::new().with_user(&username, "secret"));
    let app = app_with_directory("", directory).await;
    let response = login(&app, &username, "secret").await;
    let (location, html) = follow_login_error(&app, response).await;
    assert!(location.contains("error=misconfigured"));
    assert!(html.contains("misconfigured"));
}

#[tokio::test]
async fn relogin_revokes_the_old_cookie_and_alias_csrf_works() {
    let app = app("").await;
    let first = login(&app, "alice", "secret").await;
    let old = cookie_from(first.headers());
    let csrf = start_login(&app).await;
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("username", "alice")
        .append_pair("password", "secret")
        .append_pair("csrf", &csrf)
        .append_pair("redirect", "/sub?a=1")
        .finish();
    let mut relogin = form_request("/_auth/login", &form);
    relogin
        .headers_mut()
        .insert(header::COOKIE, old.parse().unwrap());
    let response = app.clone().oneshot(relogin).await.unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let new = cookie_from(response.headers());
    assert_ne!(old, new);
    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::COOKIE, &old)
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let response = app
        .oneshot(with_peer(
            request("HEAD", "/_auth/login").body(Body::empty()).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn basic_configuration_errors_and_lockouts_are_handled() {
    let broken = app_with_directory("", Arc::new(BrokenDirectory)).await;
    let credentials = STANDARD.encode("alice:secret");
    let response = broken
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::AUTHORIZATION, format!("Basic {credentials}"))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let locked = app("rate_limit_max_failures: 1\n  rate_limit_window_seconds: 60\n  rate_limit_lockout_seconds: 60").await;
    let wrong = STANDARD.encode("alice:wrong");
    let response = locked
        .clone()
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::AUTHORIZATION, format!("Basic {wrong}"))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = locked
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::AUTHORIZATION, format!("Basic {credentials}"))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn oversized_login_body_without_content_length_is_rejected() {
    let app = app("").await;
    let csrf = start_login(&app).await;
    let body = format!(
        "csrf_token={csrf}&username={}&password=x",
        "a".repeat(70_000)
    );
    let response = app
        .oneshot(form_request("/_auth/login", &body))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn login_redirect_keeps_the_query_and_trusted_host_is_injected() {
    let app = app("trusted_hosts: [\"testserver\"]").await;
    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", "/missing?x=1")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(
        response
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("%3Fx%3D1")
    );

    let response = login(&app, "alice", "secret").await;
    let cookie = cookie_from(response.headers());
    let response = app
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let (_, _, body_text) = read_response(response).await;
    assert!(body_text.ends_with(":testserver:false"));
}

#[tokio::test]
async fn malformed_session_cookies_are_cleared() {
    let app = app("").await;
    let response = app
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::COOKIE, "ldapgate_session=garbage")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let (status, headers, _) = read_response(response).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        headers
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
}

#[tokio::test]
async fn invalid_authorization_bytes_are_ignored() {
    let app = app("").await;
    let mut request = with_peer(request("GET", "/").body(Body::empty()).unwrap());
    request.headers_mut().insert(
        header::AUTHORIZATION,
        http::HeaderValue::from_bytes(b"Basic \xff").unwrap(),
    );
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_session_from_another_client_is_not_cleared() {
    let app = app("").await;
    let cookie = cookie_from(login(&app, "alice", "secret").await.headers());
    let mut request = request("GET", "/")
        .header(header::COOKIE, &cookie)
        .header(header::ACCEPT, "text/html")
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 2], 4000))));
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(response.headers().get(header::SET_COOKIE).is_none());
}

#[tokio::test]
async fn unauthenticated_html_posts_are_unauthorized() {
    let app = app("").await;
    let response = app
        .oneshot(with_peer(
            request("POST", "/")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_control_character_username_does_not_inject_a_header() {
    let directory = Arc::new(StaticDirectory::new().with_user("\u{1}alice", "secret"));
    let app = app_with_directory("", directory).await;
    let response = login(&app, "\u{1}alice", "secret").await;
    let cookie = cookie_from(response.headers());
    let response = app
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let (status, _, body) = read_response(response).await;
    assert_eq!(status, StatusCode::OK);
    let fields = body.split(':').collect::<Vec<_>>();
    assert_eq!(fields[2], "");
}

#[tokio::test]
async fn login_refresh_marker_renders_a_fresh_token_with_a_valid_session_cookie() {
    let app = app("").await;
    let response = login(&app, "alice", "secret").await;
    let cookie = cookie_from(response.headers());
    let response = app
        .oneshot(with_peer(
            request("GET", "/_auth/login?csrf_refresh=1")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let (status, headers, html) = read_response(response).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get(header::LOCATION).is_none());
    assert!(!csrf_from(&html).is_empty());
}

#[tokio::test]
async fn login_error_query_stays_visible_with_a_valid_session_cookie() {
    let app = app("").await;
    let response = login(&app, "alice", "secret").await;
    let cookie = cookie_from(response.headers());
    let response = app
        .clone()
        .oneshot(with_peer(
            request("GET", "/_auth/login?error=invalid&redirect=%2Ffiles")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let (status, headers, html) = read_response(response).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get(header::LOCATION).is_none());
    assert!(html.contains("Invalid username or password."));
    assert!(html.contains(r#"name="redirect" value="/files""#));

    let response = app
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn an_invalid_session_cookie_does_not_redirect_the_login_page() {
    let app = app("").await;
    let response = app
        .oneshot(with_peer(
            request("GET", "/_auth/login")
                .header(header::COOKIE, "ldapgate_session=garbage")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn login_rejects_oversized_credentials() {
    let app = app("").await;
    for (username, password) in [
        ("a".repeat(257), "secret".to_string()),
        ("alice".to_string(), "p".repeat(1025)),
    ] {
        let csrf = start_login(&app).await;
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("username", &username)
            .append_pair("password", &password)
            .append_pair("csrf_token", &csrf)
            .finish();
        let response = app
            .clone()
            .oneshot(form_request("/_auth/login", &form))
            .await
            .unwrap();
        let (location, _) = follow_login_error(&app, response).await;
        assert!(location.contains("error=required"));
    }
}

#[tokio::test]
async fn logout_with_a_cookie_clears_it() {
    let app = app("").await;
    let cookie = cookie_from(login(&app, "alice", "secret").await.headers());
    let response = app
        .oneshot(with_peer(
            request("POST", "/_auth/logout")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, ORIGIN)
                .header(header::REFERER, REFERER)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(
        response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
}

#[tokio::test]
async fn basic_auth_rejects_empty_and_oversized_credentials() {
    let directory = Arc::new(CountingDirectory {
        inner: StaticDirectory::new().with_user("alice", "secret"),
        calls: AtomicUsize::new(0),
    });
    let app = app_with_directory("", directory.clone()).await;
    for credentials in [
        STANDARD.encode(":secret"),
        STANDARD.encode("alice:"),
        STANDARD.encode(format!("{}:secret", "a".repeat(257))),
        STANDARD.encode(format!("alice:{}", "p".repeat(1025))),
    ] {
        let response = app
            .clone()
            .oneshot(with_peer(
                request("GET", "/")
                    .header(header::AUTHORIZATION, format!("Basic {credentials}"))
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(directory.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_empty_query_keeps_the_redirect_path_clean() {
    let app = app("").await;
    let response = app
        .oneshot(with_peer(
            request("GET", "/?")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(location.contains("redirect=%2F"));
    assert!(!location.contains("%3F"));
}

#[tokio::test]
async fn unauthenticated_html_head_requests_redirect_to_login() {
    let app = app("").await;
    let response = app
        .oneshot(with_peer(
            request("HEAD", "/")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn login_rejects_an_empty_password_for_a_present_username() {
    let app = app("").await;
    let csrf = start_login(&app).await;
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("username", "alice")
        .append_pair("password", "")
        .append_pair("csrf_token", &csrf)
        .finish();
    let response = app
        .clone()
        .oneshot(form_request("/_auth/login", &form))
        .await
        .unwrap();
    let (location, html) = follow_login_error(&app, response).await;
    assert!(location.contains("error=required"));
    assert!(html.contains("Username and password required"));
}

#[tokio::test]
async fn logout_without_a_cookie_still_redirects() {
    let app = app("").await;
    let response = app
        .oneshot(with_peer(
            request("POST", "/_auth/logout")
                .header(header::ORIGIN, ORIGIN)
                .header(header::REFERER, REFERER)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn hsts_is_skipped_for_plain_cookies_and_zero_age() {
    for extra in [
        "secure_cookies: false\n  trusted_proxies: [\"127.0.0.1\"]",
        "secure_cookies: true\n  hsts_max_age: 0\n  trusted_proxies: [\"127.0.0.1\"]",
    ] {
        let app = app(extra).await;
        let response = app
            .oneshot(with_peer(
                request("GET", "/_auth/login")
                    .header("x-forwarded-proto", "https")
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response
                .headers()
                .get(header::STRICT_TRANSPORT_SECURITY)
                .is_none()
        );
    }
}

#[tokio::test]
async fn basic_auth_rejects_non_utf8_credentials() {
    let app = app("").await;
    let credentials = STANDARD.encode([0xff_u8, 0xfe]);
    let response = app
        .oneshot(with_peer(
            request("GET", "/")
                .header(header::AUTHORIZATION, format!("Basic {credentials}"))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
