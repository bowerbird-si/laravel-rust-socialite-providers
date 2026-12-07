//! Microsoft Azure / Entra ID OAuth 2.0 driver (`SocialiteProviders\Azure\Provider` from
//! `socialiteproviders/microsoft-azure`).

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::http::{HttpTransport, encode_form_body};
use crate::oauth2::{
    MappedProfile, OAuth2Provider, OAuth2Spec, RefreshStyle, ScopeStyle, json_opt_str, json_string,
};
use crate::validation::{validate_base_url, validate_path_segment, validate_redirect_uri};
use crate::{DriverConfig, Error, ProviderCredentials};

/// Default Microsoft Entra ID tenant segment.
pub const DEFAULT_TENANT: &str = "common";
/// Default Microsoft Graph userinfo URL.
pub const DEFAULT_GRAPH_URL: &str = "https://graph.microsoft.com/v1.0/me";

/// Builder for the Microsoft Azure / Entra ID OAuth 2.0 driver.
///
/// PHP equivalent: `SocialiteProviders\Azure\Provider`.
///
/// Validates `tenant` as a single safe URL path segment (rejecting `/`, `..`, `?`, `#`, `%`, and
/// control characters) and validates custom `graph_url` values as HTTPS URLs.
///
/// ```
/// use laravel_rust_socialite_providers_core::ProviderCredentials;
/// use laravel_rust_socialite_providers_core::providers::AzureProvider;
///
/// let creds = ProviderCredentials::new(
///     "azure-id",
///     "azure-secret",
///     "https://app.example.test/login/service/azure/callback",
/// )
/// .unwrap();
/// let provider = AzureProvider::new(creds)
///     .tenant("contoso.onmicrosoft.com")
///     .build()
///     .unwrap();
/// assert_eq!(
///     provider.token_url(),
///     "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token"
/// );
/// ```
#[derive(Clone)]
pub struct AzureProvider {
    credentials: ProviderCredentials,
    tenant: String,
    graph_url: String,
    allow_http_graph_url: bool,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl AzureProvider {
    /// Start configuring a Microsoft Azure OAuth 2.0 driver (defaults to `tenant = "common"`).
    #[must_use]
    pub fn new(credentials: ProviderCredentials) -> Self {
        Self {
            credentials,
            tenant: DEFAULT_TENANT.to_owned(),
            graph_url: DEFAULT_GRAPH_URL.to_owned(),
            allow_http_graph_url: false,
            transport: None,
        }
    }

    /// Set the Azure tenant ID or domain (`AZURE_TENANT`).
    #[must_use]
    pub fn tenant(mut self, tenant: impl Into<String>) -> Self {
        self.tenant = tenant.into();
        self
    }

    /// Override the Microsoft Graph userinfo endpoint (`graph_url`).
    #[must_use]
    pub fn graph_url(mut self, url: impl Into<String>) -> Self {
        self.graph_url = url.into();
        self
    }

    /// Permit `http://` for `graph_url`. **Testing only**; the default transport still refuses
    /// plain HTTP unless it was also built with the matching opt-in.
    #[must_use]
    pub const fn allow_insecure_http_for_testing(mut self, allow: bool) -> Self {
        self.allow_http_graph_url = allow;
        self
    }

    /// Attach a custom [`HttpTransport`].
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Compute the Microsoft Entra ID logout URL for this tenant.
    ///
    /// PHP equivalent: `SocialiteProviders\Azure\Provider::getLogoutUrl(?string $redirectUri)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidUrl`] when `tenant` or `post_logout_redirect_uri` is invalid.
    pub fn logout_url(&self, post_logout_redirect_uri: Option<&str>) -> Result<String, Error> {
        let tenant = validate_path_segment(&self.tenant, "tenant")?;
        let base = format!("https://login.microsoftonline.com/{tenant}/oauth2/logout");
        match post_logout_redirect_uri {
            None => Ok(base),
            Some(uri) => {
                validate_redirect_uri(uri)?;
                let q = encode_form_body(&[("post_logout_redirect_uri".to_owned(), uri.to_owned())]);
                Ok(format!("{base}?{q}"))
            }
        }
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
        let creds = config.credentials("azure")?;
        let mut builder = Self::new(creds).with_transport(transport);
        if let Some(tenant) = config.option("tenant") {
            builder = builder.tenant(tenant);
        }
        if let Some(graph_url) = config.option("graph_url") {
            builder = builder.graph_url(graph_url);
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
    /// Returns [`Error::InvalidUrl`] if `tenant` fails path-segment validation or `graph_url`
    /// fails HTTPS URL validation.
    pub fn build(self) -> Result<OAuth2Provider, Error> {
        let tenant = validate_path_segment(&self.tenant, "tenant")?.to_owned();
        let graph_url = validate_base_url(&self.graph_url, "graph_url", self.allow_http_graph_url)?;

        let base = format!("https://login.microsoftonline.com/{tenant}");
        let spec = OAuth2Spec {
            name: "azure".to_owned(),
            auth_url: format!("{base}/oauth2/v2.0/authorize"),
            token_url: format!("{base}/oauth2/v2.0/token"),
            user_url: graph_url.to_string(),
            default_scopes: vec!["User.Read".to_owned()],
            scope_separator: " ".to_owned(),
            default_pkce: true,
            scope_style: ScopeStyle::Standard,
            fixed_auth_params: Vec::new(),
            refresh_style: RefreshStyle::FormCredentials,
            user_fetcher: None,
            user_mapper: Arc::new(map_azure_user),
        };

        match self.transport {
            Some(t) => Ok(OAuth2Provider::with_transport_inner(self.credentials, spec, t)),
            None => OAuth2Provider::new(self.credentials, spec),
        }
    }
}

pub(crate) fn map_azure_user(raw: Map<String, Value>) -> Result<MappedProfile, Error> {
    let id = json_string(&raw, "id")
        .ok_or_else(|| Error::InvalidUserResponse("Azure user missing `id`".to_owned()))?;
    let name = json_opt_str(&raw, "displayName");
    // PHP maps `email` from `userPrincipalName` only (`mail` stays in `raw`). Neither value is a
    // verified mailbox: tenant administrators set both, so `email_verified` is always `None`.
    let email = json_opt_str(&raw, "userPrincipalName");

    Ok(MappedProfile {
        id,
        nickname: None,
        name,
        email,
        email_verified: None,
        avatar: None,
        raw,
    })
}
