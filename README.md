<p align="center">
  <img src="https://raw.githubusercontent.com/anudeepd/ldapgate/main/assets/logo.svg" alt="LDAPGate" width="120"/>
</p>

<h1 align="center">LDAPGate</h1>

<p align="center">Embedded LDAP/AD authentication for Rust web applications.</p>

LDAPGate is an in-process authentication layer. It never proxies request or
response bodies and adds no network hop: your application owns the listener, and
authentication runs as an outer Axum layer.

## Features

- Signed session cookies with idle and absolute expiry, CSRF protection, logout,
  and per-user revocation.
- HTTP Basic authentication for WebDAV and command-line clients.
- OpenLDAP and Active Directory bind/search with group or allowlist
  authorization.
- TLS, STARTTLS, custom CAs, and mutual TLS client certificates.
- Bounded LDAP connection pooling, login rate limiting, and a timing floor.
- Header injection and client-supplied identity-header stripping.
- A self-contained login page with a CSP nonce, replaceable by the host app.
- An in-memory `StaticDirectory` for tests and local development.

## Install

```bash
cargo add ldapgate
```

Until the first crates.io release, depend on the Rust release tag:

```toml
ldapgate = { git = "https://github.com/anudeepd/ldapgate", tag = "rust-v0.1.1" }
```

`main` is the Rust implementation. The Python implementation is archived on the
`python` branch.

## Platforms

LDAPGate runs on Linux, macOS, and Windows. TLS and LDAP behavior are
identical; session and policy files use the platform filesystem.

## Use

```rust,no_run
use axum::{Router, routing::get};
use ldapgate::{AuthState, middleware};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let auth = AuthState::from_path("/etc/ldapgate.yaml")?;
let app: Router = Router::new()
    .route("/", get(|| async { "hello" }))
    .layer(axum::middleware::from_fn_with_state(auth, middleware));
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

Read the authenticated identity with:

```rust
use axum::Extension;
use ldapgate::AuthUser;

async fn handler(Extension(user): Extension<AuthUser>) -> String {
    user.username
}
```

Mount the middleware outside the rest of the application so it can short-circuit
login, logout, and challenge requests before your handlers see them.

## Configuration

The file is compatible with the LDAPGate `ldap:` and `proxy:` sections. See
[`ldapgate.yaml.example`](crates/ldapgate/ldapgate.yaml.example) for every option.

```yaml
ldap:
  url: ldaps://dc.example.com:636
  bind_dn: CN=svc-app,CN=Users,DC=example,DC=com
  bind_password: "service-password"
  base_dn: DC=example,DC=com
  user_filter: "(sAMAccountName={username})"
  group_dn: CN=app-users,CN=Users,DC=example,DC=com

proxy:
  secret_key: "replace-with-a-random-32-character-secret"
  secure_cookies: true
  trusted_proxies: ["127.0.0.1/32"]
```

`secure_cookies: true` requires HTTPS, or `X-Forwarded-Proto: https` from a
trusted proxy. Set it to `false` only for plain-HTTP development.

Standalone-only fields (`backend_url`, `listen_host`, `listen_port`,
`max_body_size`, `max_response_size`) are accepted but ignored.

## Development

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo doc --no-deps
```

## License

MIT
