//! Google OAuth 2.0 driver (`Laravel\Socialite\Two\GoogleProvider`).

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::http::{HttpRequest, HttpTransport};
use crate::oauth2::{
    MappedProfile, OAuth2Provider, OAuth2Spec, RefreshStyle, ScopeStyle, json_opt_bool, json_opt_str,
    json_string, parse_json_object,
};
use crate::{DriverConfig, Error, ProviderCredentials};

/// Google OAuth 2.0 authorization endpoint.
pub const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/auth";
/// Google OAuth 2.0 token endpoint.
pub const TOKEN_URL: &str = "https://www.googleapis.com/oauth2/v4/token";
/// Google OAuth 2.0 userinfo endpoint.
pub const USER_URL: &str = "https://www.googleapis.com/oauth2/v3/userinfo?prettyPrint=false";

/// Builder for the Google OAuth 2.0 driver.
///
/// PHP equivalent: `Laravel\Socialite\Two\GoogleProvider`.
///
/// ```
/// use laravel_rust_socialite_providers_core::ProviderCredentials;
/// use laravel_rust_socialite_providers_core::providers::GoogleProvider;
///
/// let creds = ProviderCredentials::new(
///     "google-id",
///     "google-secret",
///     "https://app.example.test/login/service/google/callback",
/// )
/// .unwrap();
/// let provider = GoogleProvider::new(creds).select_account(true).build().unwrap();
/// assert_eq!(provider.get_scopes(), &["openid", "profile", "email"]);
/// ```
#[derive(Clone)]
pub struct GoogleProvider {
    credentials: ProviderCredentials,
    select_account: bool,
    hosted_domain: Option<String>,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl GoogleProvider {
    /// Start configuring a Google OAuth 2.0 driver.
    #[must_use]
    pub fn new(credentials: ProviderCredentials) -> Self {
        Self {
            credentials,
            select_account: false,
            hosted_domain: None,
            transport: None,
        }
    }

    /// Force Google's account chooser (`prompt=select_account`).
    ///
    /// Matches BookStack's `GOOGLE_SELECT_ACCOUNT` configuration option.
    #[must_use]
    pub const fn select_account(mut self, enabled: bool) -> Self {
        self.select_account = enabled;
        self
    }

    /// Restrict Google sign-in UI to a specific Google Workspace domain (`hd` query parameter).
    #[must_use]
    pub fn hosted_domain(mut self, domain: impl Into<String>) -> Self {
        self.hosted_domain = Some(domain.into());
        self
    }

    /// Attach a custom [`HttpTransport`].
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Build from a [`DriverConfig`] and shared transport.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] or [`Error::InvalidUrl`] on invalid configuration.
    pub fn from_config(
        config: &DriverConfig,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<OAuth2Provider, Error> {
        let creds = config.credentials("google")?;
        let mut builder = Self::new(creds).with_transport(transport);
        if config.option_bool("select_account").unwrap_or(false) {
            builder = builder.select_account(true);
        }
        if let Some(hd) = config.option("hd") {
            builder = builder.hosted_domain(hd);
        }
        let mut provider = builder.build()?;
        if !config.scopes.is_empty() {
            provider = provider.scopes(config.scopes.clone());
        }
        Ok(provider)
    }

    /// Finalize into a runnable [`OAuth2Provider`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Transport`] or [`Error::ReservedParameter`] on failure.
    pub fn build(self) -> Result<OAuth2Provider, Error> {
        let spec = OAuth2Spec {
            name: "google".to_owned(),
            auth_url: AUTH_URL.to_owned(),
            token_url: TOKEN_URL.to_owned(),
            user_url: USER_URL.to_owned(),
            default_scopes: vec!["openid".to_owned(), "profile".to_owned(), "email".to_owned()],
            scope_separator: " ".to_owned(),
            default_pkce: true,
            scope_style: ScopeStyle::Standard,
            fixed_auth_params: Vec::new(),
            refresh_style: RefreshStyle::FormPreserveRefreshToken,
            user_fetcher: Some(Arc::new(|transport, _creds, _scopes, token| {
                Box::pin(async move {
                    let token = zeroize::Zeroizing::new(token);
                    let req = HttpRequest::get(USER_URL)
                        .header("Accept", "application/json")
                        .header("Authorization", format!("Bearer {}", token.as_str()));
                    let resp = transport.send(req).await?;
                    resp.ensure_success()?;
                    parse_json_object(&resp.body).map_err(Error::InvalidUserResponse)
                })
            })),
            user_mapper: Arc::new(map_google_user),
        };

        let mut provider = match self.transport {
            Some(t) => OAuth2Provider::with_transport_inner(self.credentials, spec, t),
            None => OAuth2Provider::new(self.credentials, spec)?,
        };

        if self.select_account {
            provider = provider.with_param("prompt", "select_account")?;
        }
        if let Some(hd) = self.hosted_domain {
            provider = provider.with_param("hd", hd)?;
        }

        Ok(provider)
    }
}

pub(crate) fn map_google_user(raw: Map<String, Value>) -> Result<MappedProfile, Error> {
    // PHP maps `id` from `sub` only; there is no fallback to another identifier.
    let id = json_string(&raw, "sub")
        .ok_or_else(|| Error::InvalidUserResponse("Google user missing `sub`".to_owned()))?;
    let nickname = json_opt_str(&raw, "nickname");
    let name = json_opt_str(&raw, "name");
    let email = json_opt_str(&raw, "email");
    let email_verified = email.as_ref().and_then(|_| json_opt_bool(&raw, "email_verified"));
    let avatar = json_opt_str(&raw, "picture");

    Ok(MappedProfile {
        id,
        nickname,
        name,
        email,
        email_verified,
        avatar,
        raw,
    })
}
