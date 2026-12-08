# ldapgate

Embedded LDAP/AD authentication for Axum applications.

This crate is the in-process Rust implementation of LDAPGate. It never proxies
request or response bodies and adds no network hop: the application owns the
listener, and authentication runs as an outer Axum layer.

## Use

Until the crate is published to crates.io, depend on a release tag:

```toml
ldapgate = { git = "https://github.com/anudeepd/ldapgate", tag = "rust-v0.1.1" }
```

```rust,no_run
use std::net::SocketAddr;

use axum::{Router, routing::get};
use ldapgate::{AuthState, middleware};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let auth = AuthState::from_path("/etc/ldapgate.yaml")?;
let app: Router = Router::new()
    .route("/", get(|| async { "hello" }))
    .layer(axum::middleware::from_fn_with_state(auth, middleware));
let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
axum::serve(
    listener,
    app.into_make_service_with_connect_info::<SocketAddr>(),
)
.await?;
# Ok(())
# }
```

The middleware:

- serves `proxy.login_path` (`/_auth/login` by default),
- handles `proxy.logout_path` on `POST`,
- accepts signed session cookies and HTTP Basic credentials,
- injects `AuthUser` into request extensions and the configured user header,
- strips client-supplied identity headers, `Authorization`, and
  `X-Forwarded-*` before forwarding.

An application reads the authenticated identity with:

```rust
use axum::Extension;
use ldapgate::AuthUser;

async fn handler(Extension(user): Extension<AuthUser>) -> String {
    user.username
}
```

## Core pieces

- `Config` / `ProxyConfig` / `LdapConfig`: LDAPGate-compatible YAML.
- `LdapDirectory`: `ldap3` bind/search, allowlist and group checks, bounded
  service-connection pool, TLS and STARTTLS, and a 500 ms timing floor.
- `SessionManager`: HMAC-signed stateless cookies, idle and absolute expiry,
  one-time CSRF tokens, logout and per-user revocation, shared revocation files,
  and per-user session caps.
- `RateLimiter`: in-memory or file-backed login and Basic-auth failure state.
- `LoginRenderer`: replace the built-in login page with the host application's
  template.
- `StaticDirectory`: an in-memory directory for tests and local development.
- `login_page`: the self-contained login form, with a CSP nonce.

The session, config, and directory types do not depend on Axum. The `middleware`
function is the Axum adapter; another framework can adapt the same core.

## Configuration

The file is compatible with the LDAPGate `ldap:` and `proxy:` sections. A
minimal config:

```yaml
ldap:
  url: ldaps://dc.example.com:636
  bind_dn: CN=svc-app,CN=Users,DC=example,DC=com
  bind_password: "service-password"
  base_dn: DC=example,DC=com
  user_filter: "(sAMAccountName={username})"
  group_dn: CN=app-users,CN=Users,DC=example,DC=com

proxy:
  secret_key: "u7Qm2xK9pR4sT8vW6yC3nH5jF1dL0aZb" # generate your own
  secure_cookies: true
  trusted_proxies: ["127.0.0.1/32"]
```

Standalone-only fields (`backend_url`, `listen_host`, `listen_port`,
`max_body_size`, `max_response_size`) are accepted but ignored. Referrals are
followed only when `follow_referrals: true` and the target host is allowlisted,
or when unrestricted referrals are explicitly enabled.

## Limits

- The login form and Basic challenge protect every path except
  `proxy.static_paths`, login, and logout.
- Serve the Axum router with `into_make_service_with_connect_info::<SocketAddr>()`
  so rate limiting, client session binding, and `trusted_proxies` see the real
  peer address.
- `secure_cookies: true` requires an HTTPS request or
  `X-Forwarded-Proto: https` from a trusted proxy for every path, including
  static files and health probes. Set `secure_cookies: false` for plain HTTP
  development.
- Set `revocation_path` and `rate_limit_state_path` to share logout revocation
  and rate limits across processes.
- The default `axum` feature provides the middleware. Use
  `--no-default-features` for the framework-neutral config, directory, session,
  shared-state, and login-rendering core.
- LDAP transport, filter, and group changes require a restart. The admin
  allowlist sync updates `ldap.allowed_users` live through
  `LdapDirectory::replace_allowed_users`. `users.yaml` hot reload belongs to the
  host application.

## License

MIT.
