//! Twitter OAuth 1.0a driver (`Laravel\Socialite\One\TwitterProvider` +
//! `League\OAuth1\Client\Server\Twitter`).

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::http::{HttpTransport, encode_form_body};
use crate::oauth1::{OAuth1Provider, OAuth1Spec};
use crate::oauth2::{MappedProfile, json_opt_str, json_string};
use crate::{DriverConfig, Error, ProviderCredentials};

/// Twitter OAuth 1.0a temporary credentials (request token) endpoint.
pub const REQUEST_TOKEN_URL: &str = "https://api.twitter.com/oauth/request_token";
/// Twitter OAuth 1.0a authorization redirect endpoint.
pub const AUTHORIZE_URL: &str = "https://api.twitter.com/oauth/authenticate";
/// Twitter OAuth 1.0a access token exchange endpoint.
pub const ACCESS_TOKEN_URL: &str = "https://api.twitter.com/oauth/access_token";
/// Twitter v1.1 account verification endpoint (includes user email when permitted).
pub const USER_DETAILS_URL: &str =
    "https://api.twitter.com/1.1/account/verify_credentials.json?include_email=true";

/// Builder for the Twitter OAuth 1.0a driver (RFC 5849).
///
/// PHP equivalent: `Laravel\Socialite\One\TwitterProvider` backed by
/// `League\OAuth1\Client\Server\Twitter`.
///
/// ```
/// use laravel_rust_socialite_providers_core::ProviderCredentials;
/// use laravel_rust_socialite_providers_core::providers::TwitterProvider;
///
/// let creds = ProviderCredentials::new(
///     "twitter-key",
///     "twitter-secret",
///     "https://app.example.test/login/service/twitter/callback",
/// )
/// .unwrap();
/// let provider = TwitterProvider::new(creds).build().unwrap();
/// assert_eq!(
///     provider.authorization_url("req-tok-123"),
///     "https://api.twitter.com/oauth/authenticate?oauth_token=req-tok-123"
/// );
/// ```
#[derive(Clone)]
pub struct TwitterProvider {
    credentials: ProviderCredentials,
    scope: Option<String>,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl TwitterProvider {
    /// Start configuring a Twitter OAuth 1.0a driver.
    #[must_use]
    pub fn new(credentials: ProviderCredentials) -> Self {
        Self {
            credentials,
            scope: None,
            transport: None,
        }
    }

    /// Set Twitter's `x_auth_access_type` (`"read"` or `"write"`).
    ///
    /// PHP equivalent: `Laravel\Socialite\One\TwitterProvider::scope(string $scope)`.
    #[must_use]
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        let scope = scope.into();
        if !scope.is_empty() {
            self.scope = Some(scope);
        }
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
    ) -> Result<OAuth1Provider, Error> {
        let creds = config.credentials("twitter")?;
        let mut builder = Self::new(creds).with_transport(transport);
        if let Some(scope) = config.option("scope") {
            builder = builder.scope(scope);
        }
        builder.build()
    }

    /// Finalize into a runnable [`OAuth1Provider`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Transport`] if the default HTTP transport cannot be initialized.
    pub fn build(self) -> Result<OAuth1Provider, Error> {
        let request_token_url = match self.scope {
            Some(scope) => {
                let q = encode_form_body(&[("x_auth_access_type".to_owned(), scope)]);
                format!("{REQUEST_TOKEN_URL}?{q}")
            }
            None => REQUEST_TOKEN_URL.to_owned(),
        };

        let spec = OAuth1Spec {
            name: "twitter".to_owned(),
            request_token_url,
            authorize_url: AUTHORIZE_URL.to_owned(),
            access_token_url: ACCESS_TOKEN_URL.to_owned(),
            user_details_url: USER_DETAILS_URL.to_owned(),
            user_mapper: Arc::new(map_twitter_user),
        };

        match self.transport {
            Some(t) => Ok(OAuth1Provider::with_transport_inner(self.credentials, spec, t)),
            None => OAuth1Provider::new(self.credentials, spec),
        }
    }
}

pub(crate) fn map_twitter_user(raw: Map<String, Value>) -> Result<MappedProfile, Error> {
    let id = json_opt_str(&raw, "id_str")
        .or_else(|| json_string(&raw, "id"))
        .ok_or_else(|| Error::InvalidUserResponse("Twitter user missing `id_str` and `id`".to_owned()))?;
    let nickname = json_opt_str(&raw, "screen_name");
    let name = json_opt_str(&raw, "name");
    let email = json_opt_str(&raw, "email");
    let avatar =
        json_opt_str(&raw, "profile_image_url").or_else(|| json_opt_str(&raw, "profile_image_url_https"));

    Ok(MappedProfile {
        id,
        nickname,
        name,
        email,
        email_verified: None,
        avatar,
        raw,
    })
}
