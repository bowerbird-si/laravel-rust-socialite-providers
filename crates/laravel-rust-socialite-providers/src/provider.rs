//! Laravel for Rust `ServiceProvider` registering [`SocialiteConfig`] and
//! [`crate::SocialiteManager`].

use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel_rust_socialite_providers_core::{
    DriverConfig, DriverFactory, Error, HttpTransport, SocialDriver,
};

use crate::SocialiteConfig;

/// Service provider that registers [`SocialiteConfig`] and a container-managed
/// [`crate::SocialiteManager`] singleton in Laravel for Rust.
///
/// PHP equivalents: `Laravel\Socialite\SocialiteServiceProvider` and
/// `SocialiteProviders\Manager\ServiceProvider`.
///
/// Custom drivers can be attached before boot via [`Self::extend`] (the Rust equivalent of
/// listening to `SocialiteWasCalled` and calling `extendSocialite()`).
///
/// ```
/// use laravel::Application;
/// use laravel_rust_socialite_providers::SocialiteServiceProvider;
///
/// let _app = Application::configure().with_providers(|providers| {
///     providers.add(SocialiteServiceProvider::new());
/// });
/// ```
#[derive(Clone, Default)]
pub struct SocialiteServiceProvider {
    extensions: Vec<(String, DriverFactory)>,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl SocialiteServiceProvider {
    /// Create a new service provider with all 10 built-in BookStack social drivers (plus
    /// `slack-openid`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a custom OAuth 2.0 or OAuth 1.0a driver factory (or override a built-in driver).
    ///
    /// PHP equivalent: listening to `SocialiteWasCalled` and calling
    /// `$socialiteWasCalled->extendSocialite($name, $providerClass)`.
    #[must_use]
    pub fn extend<F>(mut self, driver: impl Into<String>, factory: F) -> Self
    where
        F: Fn(&DriverConfig, Arc<dyn HttpTransport>) -> Result<SocialDriver, Error> + Send + Sync + 'static,
    {
        self.extensions.push((driver.into(), Arc::new(factory)));
        self
    }

    /// Supply a custom [`HttpTransport`] for every driver resolved through the container's
    /// [`crate::SocialiteManager`] (for example, a mock transport in tests).
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = Some(transport);
        self
    }
}

impl ServiceProvider for SocialiteServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let extensions = self.extensions.clone();
        let transport = self.transport.clone();

        app.singleton(move |app: Container| {
            let extensions = extensions.clone();
            let transport = transport.clone();
            async move {
                let config = app.config().section::<SocialiteConfig>();
                let manager = match transport {
                    Some(t) => config.build_manager_with_transport(t),
                    None => config
                        .build_manager()
                        .map_err(|err| laravel::Error::msg(err.to_string()))?,
                };
                for (name, factory) in extensions {
                    manager.extend(name, move |cfg, t| (factory)(cfg, t));
                }
                Ok(manager)
            }
        });
    }
}
