//! Embedded LDAP authentication for Rust applications.
//!
//! The default `axum` feature provides the ready-made Axum middleware. Disable
//! default features to use the config, directory, session, shared-state, and
//! login-rendering core from another framework.
//!
//! The crate is deliberately in-process: it never proxies file bytes and never
//! adds a network hop. An application mounts the `middleware` layer around its
//! router, reads the authenticated `AuthUser` extension, and keeps its own
//! authorization rules.

mod config;
mod directory;
mod login;
#[cfg(feature = "axum")]
mod middleware;
mod session;
mod shared;

pub use config::{
    Config, ConfigError, DEFAULT_COOKIE_NAME, DEFAULT_LOGIN_PATH, DEFAULT_LOGOUT_PATH,
    DEFAULT_USER_FILTER, LdapConfig, ProxyConfig, is_safe_host,
};
pub use directory::{
    AuthenticatedUser, Directory, DirectoryError, LdapDirectory, StaticDirectory, escape_filter,
};
pub use login::{escape, login_page, login_script, safe_redirect};
#[cfg(feature = "axum")]
pub use middleware::{AuthMethod, AuthState, AuthUser, LoginRender, LoginRenderer, middleware};
pub use session::{
    Claims, CsrfClaims, SessionError, SessionGrant, SessionManager, client_binding, now,
    parse_cookie,
};
pub use shared::{RateLimiter, RatePolicy, RevocationStore, now_unix};
