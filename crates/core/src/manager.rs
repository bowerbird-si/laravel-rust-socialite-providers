//! Extensible social driver registry (`Laravel\Socialite\SocialiteManager` and
//! `SocialiteProviders\Manager\SocialiteWasCalled`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use crate::http::{HttpTransport, default_transport};
use crate::oauth1::OAuth1Provider;
use crate::oauth2::OAuth2Provider;
use crate::providers::{
    AzureProvider, DiscordProvider, FacebookProvider, GithubProvider, GitlabProvider, GoogleProvider,
    OktaProvider, SlackOpenIdProvider, SlackProvider, TwitchProvider, TwitterProvider,
};
use crate::{DriverConfig, Error};

/// Canonical names of the 10 built-in BookStack social drivers (plus `slack-openid`).
pub const BUILTIN_DRIVERS: &[&str] = &[
    "azure",
    "discord",
    "facebook",
    "github",
    "gitlab",
    "google",
    "okta",
    "slack",
    "slack-openid",
    "twitch",
    "twitter",
];

/// A resolved OAuth 2.0 or OAuth 1.0a social driver returned by [`SocialiteManager::driver`].
#[derive(Clone, Debug)]
pub enum SocialDriver {
    /// An OAuth 2.0 driver (Google, GitHub, Slack, Facebook, Azure, Okta, GitLab, Twitch,
    /// Discord, Slack OpenID, or a custom OAuth 2.0 driver).
    OAuth2(OAuth2Provider),
    /// An OAuth 1.0a driver (Twitter or a custom OAuth 1.0a driver).
    OAuth1(OAuth1Provider),
}

impl SocialDriver {
    /// Return the driver's canonical name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::OAuth2(p) => p.name(),
            Self::OAuth1(p) => p.name(),
        }
    }

    /// Borrow the inner [`OAuth2Provider`], if this driver uses OAuth 2.0.
    #[must_use]
    pub fn as_oauth2(&self) -> Option<&OAuth2Provider> {
        match self {
            Self::OAuth2(p) => Some(p),
            Self::OAuth1(_) => None,
        }
    }

    /// Borrow the inner [`OAuth1Provider`], if this driver uses OAuth 1.0a.
    #[must_use]
    pub fn as_oauth1(&self) -> Option<&OAuth1Provider> {
        match self {
            Self::OAuth1(p) => Some(p),
            Self::OAuth2(_) => None,
        }
    }

    /// Unwrap into an [`OAuth2Provider`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::ProtocolMismatch`] when this driver is OAuth 1.0a.
    pub fn into_oauth2(self) -> Result<OAuth2Provider, Error> {
        match self {
            Self::OAuth2(p) => Ok(p),
            Self::OAuth1(p) => Err(Error::ProtocolMismatch {
                driver: p.name().to_owned(),
                expected: "OAuth 2.0",
                actual: "OAuth 1.0a",
            }),
        }
    }

    /// Unwrap into an [`OAuth1Provider`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::ProtocolMismatch`] when this driver is OAuth 2.0.
    pub fn into_oauth1(self) -> Result<OAuth1Provider, Error> {
        match self {
            Self::OAuth1(p) => Ok(p),
            Self::OAuth2(p) => Err(Error::ProtocolMismatch {
                driver: p.name().to_owned(),
                expected: "OAuth 1.0a",
                actual: "OAuth 2.0",
            }),
        }
    }
}

/// Factory closure used with [`SocialiteManager::extend`] to construct custom drivers.
pub type DriverFactory =
    Arc<dyn Fn(&DriverConfig, Arc<dyn HttpTransport>) -> Result<SocialDriver, Error> + Send + Sync>;

/// Extensible registry of OAuth 2.0 and OAuth 1.0a social authentication drivers.
///
/// PHP equivalents: `Laravel\Socialite\SocialiteManager` and
/// `SocialiteProviders\Manager\SocialiteWasCalled`.
///
/// Ships with all 10 BookStack drivers (`google`, `github`, `slack`, `facebook`, `azure`, `okta`,
/// `gitlab`, `twitch`, `discord`, `twitter`) plus `slack-openid`, and accepts user-defined
/// providers through [`Self::extend`].
///
/// ```
/// use laravel_rust_socialite_providers_core::{DriverConfig, SocialiteManager};
///
/// let manager = SocialiteManager::new().unwrap();
/// manager.configure(
///     "github",
///     DriverConfig::new(
///         "gh-client-id",
///         "gh-client-secret",
///         "https://app.example.test/login/service/github/callback",
///     ),
/// );
/// let github = manager.oauth2("github").unwrap();
/// assert_eq!(github.name(), "github");
/// assert_eq!(manager.active_drivers(), vec!["github"]);
/// ```
#[derive(Clone)]
pub struct SocialiteManager {
    inner: Arc<RwLock<ManagerState>>,
    transport: Arc<dyn HttpTransport>,
}

impl fmt::Debug for SocialiteManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocialiteManager")
            .field("active_drivers", &self.active_drivers())
            .finish()
    }
}

struct ManagerState {
    configs: BTreeMap<String, DriverConfig>,
    factories: BTreeMap<String, DriverFactory>,
}

impl SocialiteManager {
    /// Create a manager pre-populated with all built-in drivers and the hardened default
    /// [`crate::ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Transport`] if the default HTTP transport cannot be initialized.
    pub fn new() -> Result<Self, Error> {
        Ok(Self::with_transport(default_transport()?))
    }

    /// Create a manager pre-populated with all built-in drivers and a custom [`HttpTransport`].
    #[must_use]
    pub fn with_transport(transport: Arc<dyn HttpTransport>) -> Self {
        let mut factories: BTreeMap<String, DriverFactory> = BTreeMap::new();
        register_builtins(&mut factories);
        Self {
            inner: Arc::new(RwLock::new(ManagerState {
                configs: BTreeMap::new(),
                factories,
            })),
            transport,
        }
    }

    /// Store or replace configuration for a named driver (case-insensitive).
    pub fn configure(&self, driver: &str, config: DriverConfig) {
        let key = normalize_name(driver);
        if let Ok(mut guard) = self.inner.write() {
            guard.configs.insert(key, config);
        }
    }

    /// Register a custom driver factory or override a built-in driver (case-insensitive).
    ///
    /// PHP equivalents: `SocialiteManager::extend($driver, $callback)` and
    /// `SocialiteWasCalled::extendSocialite($providerName, $providerClass)`.
    pub fn extend<F>(&self, driver: impl Into<String>, factory: F)
    where
        F: Fn(&DriverConfig, Arc<dyn HttpTransport>) -> Result<SocialDriver, Error> + Send + Sync + 'static,
    {
        let key = normalize_name(&driver.into());
        if let Ok(mut guard) = self.inner.write() {
            guard.factories.insert(key, Arc::new(factory));
        }
    }

    /// Return `true` when a driver factory is registered under `driver`.
    #[must_use]
    pub fn has_driver(&self, driver: &str) -> bool {
        let key = normalize_name(driver);
        self.inner
            .read()
            .map(|guard| guard.factories.contains_key(&key))
            .unwrap_or(false)
    }

    /// Return `true` when `driver` is registered and has non-empty credentials configured.
    #[must_use]
    pub fn is_configured(&self, driver: &str) -> bool {
        let key = normalize_name(driver);
        self.inner
            .read()
            .map(|guard| {
                guard.factories.contains_key(&key)
                    && guard.configs.get(&key).is_some_and(|cfg| {
                        !cfg.client_id.trim().is_empty()
                            && !cfg.client_secret.is_empty()
                            && !cfg.redirect_uri.trim().is_empty()
                    })
            })
            .unwrap_or(false)
    }

    /// List all registered driver names that currently have credentials configured, sorted
    /// alphabetically.
    ///
    /// Matches BookStack's `SocialDriverManager::getActive()`.
    #[must_use]
    pub fn active_drivers(&self) -> Vec<String> {
        self.inner
            .read()
            .map(|guard| {
                guard
                    .factories
                    .keys()
                    .filter(|name| {
                        guard.configs.get(*name).is_some_and(|cfg| {
                            !cfg.client_id.trim().is_empty()
                                && !cfg.client_secret.is_empty()
                                && !cfg.redirect_uri.trim().is_empty()
                        })
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Resolve a configured [`SocialDriver`] by name (`Socialite::driver($name)` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownDriver`] if no factory is registered for `driver`,
    /// [`Error::DriverNotConfigured`] if credentials have not been configured, or any driver
    /// validation error.
    pub fn driver(&self, driver: &str) -> Result<SocialDriver, Error> {
        let key = normalize_name(driver);
        let (factory, config) = {
            let guard = self
                .inner
                .read()
                .map_err(|_| Error::Transport("SocialiteManager lock poisoned".to_owned()))?;
            let factory = guard
                .factories
                .get(&key)
                .cloned()
                .ok_or_else(|| Error::UnknownDriver(key.clone()))?;
            let config = guard
                .configs
                .get(&key)
                .cloned()
                .ok_or_else(|| Error::DriverNotConfigured(key.clone()))?;
            (factory, config)
        };
        (factory)(&config, Arc::clone(&self.transport))
    }

    /// Resolve a configured OAuth 2.0 driver by name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ProtocolMismatch`] if the driver is OAuth 1.0a, or any error from
    /// [`Self::driver`].
    pub fn oauth2(&self, driver: &str) -> Result<OAuth2Provider, Error> {
        self.driver(driver)?.into_oauth2()
    }

    /// Resolve a configured OAuth 1.0a driver by name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ProtocolMismatch`] if the driver is OAuth 2.0, or any error from
    /// [`Self::driver`].
    pub fn oauth1(&self, driver: &str) -> Result<OAuth1Provider, Error> {
        self.driver(driver)?.into_oauth1()
    }
}

fn normalize_name(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

fn register_builtins(factories: &mut BTreeMap<String, DriverFactory>) {
    factories.insert(
        "google".to_owned(),
        Arc::new(|cfg, t| GoogleProvider::from_config(cfg, t).map(SocialDriver::OAuth2)),
    );
    factories.insert(
        "github".to_owned(),
        Arc::new(|cfg, t| GithubProvider::from_config(cfg, t).map(SocialDriver::OAuth2)),
    );
    factories.insert(
        "slack".to_owned(),
        Arc::new(|cfg, t| SlackProvider::from_config(cfg, t).map(SocialDriver::OAuth2)),
    );
    factories.insert(
        "slack-openid".to_owned(),
        Arc::new(|cfg, t| SlackOpenIdProvider::from_config(cfg, t).map(SocialDriver::OAuth2)),
    );
    factories.insert(
        "facebook".to_owned(),
        Arc::new(|cfg, t| FacebookProvider::from_config(cfg, t).map(SocialDriver::OAuth2)),
    );
    factories.insert(
        "azure".to_owned(),
        Arc::new(|cfg, t| AzureProvider::from_config(cfg, t).map(SocialDriver::OAuth2)),
    );
    factories.insert(
        "okta".to_owned(),
        Arc::new(|cfg, t| OktaProvider::from_config(cfg, t).map(SocialDriver::OAuth2)),
    );
    factories.insert(
        "gitlab".to_owned(),
        Arc::new(|cfg, t| GitlabProvider::from_config(cfg, t).map(SocialDriver::OAuth2)),
    );
    factories.insert(
        "twitch".to_owned(),
        Arc::new(|cfg, t| TwitchProvider::from_config(cfg, t).map(SocialDriver::OAuth2)),
    );
    factories.insert(
        "discord".to_owned(),
        Arc::new(|cfg, t| DiscordProvider::from_config(cfg, t).map(SocialDriver::OAuth2)),
    );
    factories.insert(
        "twitter".to_owned(),
        Arc::new(|cfg, t| TwitterProvider::from_config(cfg, t).map(SocialDriver::OAuth1)),
    );
}
