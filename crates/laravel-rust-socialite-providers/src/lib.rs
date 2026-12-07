//! Rust port of [`socialiteproviders/manager`](https://github.com/SocialiteProviders/Manager)
//! and BookStack's 10 social login drivers (OAuth 2.0 and OAuth 1.0a) for
//! [Laravel for Rust](https://github.com/laravel/rust-framework).
//!
//! Ships built-in drivers for Google, GitHub, Slack (and Slack OpenID Connect), Facebook,
//! Microsoft Azure / Entra ID, Okta, GitLab, Twitch, Discord, and Twitter (OAuth 1.0a RFC 5849),
//! plus an extensible [`SocialiteManager`] with [`SocialiteManager::extend`] and
//! [`SocialiteServiceProvider::extend`] for custom providers.
//!
//! Community package, not affiliated with Laravel.
//!
//! # Framework setup
//!
//! ```
//! use laravel::Application;
//! use laravel_rust_socialite_providers::{DriverConfig, SocialiteConfig, SocialiteServiceProvider};
//!
//! let _builder = Application::configure()
//!     .with_providers(|providers| {
//!         providers.add(SocialiteServiceProvider::new());
//!     })
//!     .with_config(|config, _| {
//!         config.section_mut::<SocialiteConfig>().set_driver(
//!             "google",
//!             DriverConfig::new(
//!                 "google-client-id",
//!                 "google-client-secret",
//!                 "https://app.example.test/login/service/google/callback",
//!             )
//!             .with_option("select_account", "true"),
//!         );
//!     });
//! ```
//!
//! # Standalone usage
//!
//! `laravel-rust-socialite-providers-core` holds all framework-free OAuth logic and is
//! re-exported here as [`core`]:
//!
//! ```
//! use laravel_rust_socialite_providers::{DriverConfig, SocialiteManager};
//!
//! let manager = SocialiteManager::new().unwrap();
//! manager.configure(
//!     "github",
//!     DriverConfig::new(
//!         "gh-client-id",
//!         "gh-client-secret",
//!         "https://app.example.test/login/service/github/callback",
//!     ),
//! );
//! let auth = manager.oauth2("github").unwrap().authorization_request().unwrap();
//! assert!(auth.url.starts_with("https://github.com/login/oauth/authorize?"));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod config;
pub mod provider;

pub use config::SocialiteConfig;
pub use laravel_rust_socialite_providers_core as core;
pub use laravel_rust_socialite_providers_core::{
    BUILTIN_DRIVERS, BoxFuture, DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_REQUEST_TIMEOUT,
    DriverConfig, DriverFactory, Error, HttpMethod, HttpRequest, HttpResponse, HttpTransport, MappedProfile,
    OAuth1Authorization, OAuth1Provider, OAuth1RequestToken, OAuth1Spec, OAuth2Authorization, OAuth2Provider,
    OAuth2Spec, OAuth2Token, ProviderCredentials, RefreshStyle, ReqwestTransport, ReqwestTransportBuilder,
    ScopeStyle, SecretString, SocialDriver, SocialUser, SocialiteManager, UserFetcher, UserMapper,
    constant_time_eq, hmac_sha256_hex, oauth1, oauth2, parse_approved_scopes, pkce_s256_challenge, providers,
};
pub use provider::SocialiteServiceProvider;

/// The version of `laravel-rust-socialite-providers`.
///
/// ```
/// assert!(!laravel_rust_socialite_providers::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_set() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));
    }
}
