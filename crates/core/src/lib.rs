//! Framework-free Rust port of [`socialiteproviders/manager`](https://github.com/SocialiteProviders/Manager)
//! and BookStack's 10 social login drivers (OAuth 2.0 and OAuth 1.0a).
//!
//! Includes built-in drivers for Google, GitHub, Slack (and Slack OpenID Connect), Facebook,
//! Microsoft Azure / Entra ID, Okta, GitLab, Twitch, Discord, and Twitter (OAuth 1.0a RFC 5849),
//! plus an extensible [`SocialiteManager`] supporting custom OAuth 2.0 and OAuth 1.0a providers.
//!
//! Community package, not affiliated with Laravel.
//!
//! ```
//! use laravel_rust_socialite_providers_core::{DriverConfig, SocialiteManager};
//!
//! let manager = SocialiteManager::new().unwrap();
//! manager.configure(
//!     "google",
//!     DriverConfig::new(
//!         "google-client-id",
//!         "google-client-secret",
//!         "https://app.example.test/login/service/google/callback",
//!     )
//!     .with_option("select_account", "true"),
//! );
//! let auth = manager.oauth2("google").unwrap().authorization_request().unwrap();
//! assert!(auth.url.starts_with("https://accounts.google.com/o/oauth2/auth?"));
//! assert!(auth.state.is_some());
//! assert!(auth.pkce_verifier.is_some());
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod error;
pub mod http;
pub mod manager;
pub mod oauth1;
pub mod oauth2;
pub mod providers;
pub mod secret;
pub mod user;
mod validation;

pub use error::Error;
pub use http::{
    BoxFuture, DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_REQUEST_TIMEOUT, HttpMethod,
    HttpRequest, HttpResponse, HttpTransport, ReqwestTransport, ReqwestTransportBuilder,
};
pub use manager::{BUILTIN_DRIVERS, DriverFactory, SocialDriver, SocialiteManager};
pub use oauth1::{OAuth1Provider, OAuth1Spec};
pub use oauth2::{
    MappedProfile, OAuth2Provider, OAuth2Spec, RefreshStyle, ScopeStyle, UserFetcher, UserMapper,
    parse_approved_scopes,
};
pub use secret::{SecretString, constant_time_eq, hmac_sha256_hex, pkce_s256_challenge};
pub use user::{
    DriverConfig, OAuth1Authorization, OAuth1RequestToken, OAuth2Authorization, OAuth2Token,
    ProviderCredentials, SocialUser,
};

/// The version of `laravel-rust-socialite-providers-core`.
///
/// ```
/// assert!(!laravel_rust_socialite_providers_core::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
