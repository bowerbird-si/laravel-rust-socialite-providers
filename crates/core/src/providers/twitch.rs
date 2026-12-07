//! Twitch OAuth 2.0 driver (`SocialiteProviders\Twitch\Provider` from
//! `socialiteproviders/twitch`).

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::http::{HttpRequest, HttpTransport};
use crate::oauth2::{
    MappedProfile, OAuth2Provider, OAuth2Spec, RefreshStyle, ScopeStyle, json_opt_str, json_string,
    parse_json_object,
};
use crate::{DriverConfig, Error, ProviderCredentials};

/// Twitch OAuth 2.0 authorization endpoint.
pub const AUTH_URL: &str = "https://id.twitch.tv/oauth2/authorize";
/// Twitch OAuth 2.0 token endpoint.
pub const TOKEN_URL: &str = "https://id.twitch.tv/oauth2/token";
/// Twitch Helix users endpoint.
pub const USER_URL: &str = "https://api.twitch.tv/helix/users";

/// Builder for the Twitch OAuth 2.0 driver.
///
/// PHP equivalent: `SocialiteProviders\Twitch\Provider`.
///
/// Sends the required `Client-Id` header alongside `Authorization: Bearer` on Helix
/// `/helix/users` requests and extracts `data[0]`.
///
/// ```
/// use laravel_rust_socialite_providers_core::ProviderCredentials;
/// use laravel_rust_socialite_providers_core::providers::TwitchProvider;
///
/// let creds = ProviderCredentials::new(
///     "twitch-id",
///     "twitch-secret",
///     "https://app.example.test/login/service/twitch/callback",
/// )
/// .unwrap();
/// let provider = TwitchProvider::new(creds).build().unwrap();
/// assert_eq!(provider.get_scopes(), &["user:read:email"]);
/// ```
#[derive(Clone)]
pub struct TwitchProvider {
    credentials: ProviderCredentials,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl TwitchProvider {
    /// Start configuring a Twitch OAuth 2.0 driver.
    #[must_use]
    pub fn new(credentials: ProviderCredentials) -> Self {
        Self {
            credentials,
            transport: None,
        }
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
        let creds = config.credentials("twitch")?;
        let mut provider = Self::new(creds).with_transport(transport).build()?;
        if !config.scopes.is_empty() {
            provider = provider.scopes(config.scopes.clone());
        }
        Ok(provider)
    }

    /// Finalize into a runnable [`OAuth2Provider`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Transport`] if the default HTTP transport cannot be initialized.
    pub fn build(self) -> Result<OAuth2Provider, Error> {
        let spec = OAuth2Spec {
            name: "twitch".to_owned(),
            auth_url: AUTH_URL.to_owned(),
            token_url: TOKEN_URL.to_owned(),
            user_url: USER_URL.to_owned(),
            default_scopes: vec!["user:read:email".to_owned()],
            scope_separator: " ".to_owned(),
            default_pkce: false,
            scope_style: ScopeStyle::Standard,
            fixed_auth_params: Vec::new(),
            refresh_style: RefreshStyle::FormCredentials,
            user_fetcher: Some(Arc::new(|transport, creds, _scopes, token| {
                Box::pin(async move {
                    let token = zeroize::Zeroizing::new(token);
                    let req = HttpRequest::get(USER_URL)
                        .header("Accept", "application/json")
                        .header("Authorization", format!("Bearer {}", token.as_str()))
                        .header("Client-Id", creds.client_id());
                    let resp = transport.send(req).await?;
                    resp.ensure_success()?;
                    parse_json_object(&resp.body).map_err(Error::InvalidUserResponse)
                })
            })),
            user_mapper: Arc::new(map_twitch_user),
        };

        match self.transport {
            Some(t) => Ok(OAuth2Provider::with_transport_inner(self.credentials, spec, t)),
            None => OAuth2Provider::new(self.credentials, spec),
        }
    }
}

pub(crate) fn map_twitch_user(raw: Map<String, Value>) -> Result<MappedProfile, Error> {
    let first = raw
        .get("data")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| Error::InvalidUserResponse("Twitch response missing `data[0]` object".to_owned()))?;

    let id = json_string(&first, "id")
        .ok_or_else(|| Error::InvalidUserResponse("Twitch user missing `id`".to_owned()))?;
    let display_name = json_opt_str(&first, "display_name");
    let email = json_opt_str(&first, "email");
    let avatar = json_opt_str(&first, "profile_image_url");

    Ok(MappedProfile {
        id,
        nickname: display_name.clone(),
        name: display_name,
        email,
        email_verified: None,
        avatar,
        raw: first,
    })
}
