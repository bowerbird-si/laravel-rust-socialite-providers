//! Okta OAuth 2.0 / OIDC driver (`SocialiteProviders\Okta\Provider` from
//! `socialiteproviders/okta`).

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::http::{HttpTransport, encode_form_body};
use crate::oauth2::{
    MappedProfile, OAuth2Provider, OAuth2Spec, RefreshStyle, ScopeStyle, json_opt_bool, json_opt_str,
    json_string,
};
use crate::validation::{validate_base_url, validate_path_segment, validate_redirect_uri};
use crate::{DriverConfig, Error, ProviderCredentials};

/// Builder for the Okta OAuth 2.0 / OIDC driver.
///
/// PHP equivalent: `SocialiteProviders\Okta\Provider`.
///
/// Validates `base_url` as a strict `https://` URL (no userinfo, query, fragment, or path
/// traversal) and validates optional `auth_server_id` as a safe single path segment.
///
/// ```
/// use laravel_rust_socialite_providers_core::ProviderCredentials;
/// use laravel_rust_socialite_providers_core::providers::OktaProvider;
///
/// let creds = ProviderCredentials::new(
///     "okta-id",
///     "okta-secret",
///     "https://app.example.test/login/service/okta/callback",
/// )
/// .unwrap();
/// let provider = OktaProvider::new(creds, "https://dev-123456.okta.com")
///     .auth_server_id("default")
///     .build()
///     .unwrap();
/// assert_eq!(
///     provider.token_url(),
///     "https://dev-123456.okta.com/oauth2/default/v1/token"
/// );
/// ```
#[derive(Clone)]
pub struct OktaProvider {
    credentials: ProviderCredentials,
    base_url: String,
    auth_server_id: Option<String>,
    allow_http: bool,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl OktaProvider {
    /// Start configuring an Okta driver with the required tenant `base_url` (`OKTA_BASE_URL`).
    #[must_use]
    pub fn new(credentials: ProviderCredentials, base_url: impl Into<String>) -> Self {
        Self {
            credentials,
            base_url: base_url.into(),
            auth_server_id: None,
            allow_http: false,
            transport: None,
        }
    }

    /// Use a custom Okta Authorization Server ID (e.g. `"default"`).
    #[must_use]
    pub fn auth_server_id(mut self, id: impl Into<String>) -> Self {
        let id = id.into();
        if !id.is_empty() {
            self.auth_server_id = Some(id);
        }
        self
    }

    /// Permit `http://` for `base_url`. **Testing only**; the default transport still refuses
    /// plain HTTP unless it was also built with the matching opt-in.
    #[must_use]
    pub const fn allow_insecure_http_for_testing(mut self, allow: bool) -> Self {
        self.allow_http = allow;
        self
    }

    /// Attach a custom [`HttpTransport`].
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    fn server_url(&self) -> Result<String, Error> {
        let parsed = validate_base_url(&self.base_url, "base_url", self.allow_http)?;
        let base = parsed.as_str().trim_end_matches('/');
        match &self.auth_server_id {
            Some(id) if !id.is_empty() => {
                let seg = validate_path_segment(id, "auth_server_id")?;
                Ok(format!("{base}/oauth2/{seg}/"))
            }
            _ => Ok(format!("{base}/oauth2/")),
        }
    }

    /// Build the Okta RP-initiated logout URL.
    ///
    /// PHP equivalent: `SocialiteProviders\Okta\Provider::getLogoutUrl()`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidUrl`] when `base_url`, `auth_server_id`, or
    /// `post_logout_redirect_uri` fails validation.
    pub fn logout_url(
        &self,
        id_token: &str,
        post_logout_redirect_uri: Option<&str>,
        state: Option<&str>,
    ) -> Result<String, Error> {
        let server = self.server_url()?;
        let mut params = vec![("id_token_hint".to_owned(), id_token.to_owned())];
        if let Some(uri) = post_logout_redirect_uri {
            validate_redirect_uri(uri)?;
            params.push(("post_logout_redirect_uri".to_owned(), uri.to_owned()));
        }
        if let Some(st) = state {
            params.push(("state".to_owned(), st.to_owned()));
        }
        Ok(format!("{server}v1/logout?{}", encode_form_body(&params)))
    }

    /// Build from a [`DriverConfig`] and shared transport.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] when `base_url` is absent, or [`Error::InvalidUrl`] when
    /// URL/segment validation fails.
    pub fn from_config(
        config: &DriverConfig,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<OAuth2Provider, Error> {
        let creds = config.credentials("okta")?;
        let base_url = config.option("base_url").ok_or_else(|| Error::InvalidConfig {
            driver: "okta".to_owned(),
            message: "missing required `base_url` configuration option".to_owned(),
        })?;
        let mut builder = Self::new(creds, base_url).with_transport(transport);
        if let Some(auth_server_id) = config.option("auth_server_id") {
            builder = builder.auth_server_id(auth_server_id);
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
    /// Returns [`Error::InvalidUrl`] when `base_url` or `auth_server_id` fails validation.
    pub fn build(self) -> Result<OAuth2Provider, Error> {
        let server = self.server_url()?;
        let spec = OAuth2Spec {
            name: "okta".to_owned(),
            auth_url: format!("{server}v1/authorize"),
            token_url: format!("{server}v1/token"),
            user_url: format!("{server}v1/userinfo"),
            default_scopes: vec!["openid".to_owned(), "profile".to_owned(), "email".to_owned()],
            scope_separator: " ".to_owned(),
            default_pkce: true,
            scope_style: ScopeStyle::Standard,
            fixed_auth_params: Vec::new(),
            refresh_style: RefreshStyle::BasicAuthWithScopes,
            user_fetcher: None,
            user_mapper: Arc::new(map_okta_user),
        };

        match self.transport {
            Some(t) => Ok(OAuth2Provider::with_transport_inner(self.credentials, spec, t)),
            None => OAuth2Provider::new(self.credentials, spec),
        }
    }
}

pub(crate) fn map_okta_user(raw: Map<String, Value>) -> Result<MappedProfile, Error> {
    let id = json_string(&raw, "sub")
        .ok_or_else(|| Error::InvalidUserResponse("Okta user missing `sub`".to_owned()))?;
    let nickname = json_opt_str(&raw, "nickname");
    let name = json_opt_str(&raw, "name");
    let email = json_opt_str(&raw, "email");
    let email_verified = email.as_ref().and_then(|_| json_opt_bool(&raw, "email_verified"));

    Ok(MappedProfile {
        id,
        nickname,
        name,
        email,
        email_verified,
        avatar: None,
        raw,
    })
}
