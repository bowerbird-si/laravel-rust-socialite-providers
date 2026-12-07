//! Slack OAuth 2.0 and OpenID Connect drivers (`Laravel\Socialite\Two\SlackProvider` and
//! `Laravel\Socialite\Two\SlackOpenIdProvider`).

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::http::HttpTransport;
use crate::oauth2::{
    MappedProfile, OAuth2Provider, OAuth2Spec, RefreshStyle, ScopeStyle, json_opt_bool, json_opt_str,
    json_string,
};
use crate::{DriverConfig, Error, ProviderCredentials};

/// Slack OAuth v2 authorization endpoint.
pub const AUTH_URL: &str = "https://slack.com/oauth/v2/authorize";
/// Slack OAuth v2 token endpoint.
pub const TOKEN_URL: &str = "https://slack.com/api/oauth.v2.access";
/// Slack identity endpoint.
pub const USER_URL: &str = "https://slack.com/api/users.identity";

/// Slack OpenID Connect authorization endpoint.
pub const OPENID_AUTH_URL: &str = "https://slack.com/openid/connect/authorize";
/// Slack OpenID Connect token endpoint.
pub const OPENID_TOKEN_URL: &str = "https://slack.com/api/openid.connect.token";
/// Slack OpenID Connect userinfo endpoint.
pub const OPENID_USER_URL: &str = "https://slack.com/api/openid.connect.userInfo";

/// Builder for the Slack OAuth 2.0 driver.
///
/// PHP equivalent: `Laravel\Socialite\Two\SlackProvider`.
///
/// Uses `user_scope` (with empty `scope=""`) and unwraps `authed_user` from the token response by
/// default; call [`Self::as_bot_user`] to request bot scopes in `scope`.
///
/// ```
/// use laravel_rust_socialite_providers_core::ProviderCredentials;
/// use laravel_rust_socialite_providers_core::providers::SlackProvider;
///
/// let creds = ProviderCredentials::new(
///     "slack-id",
///     "slack-secret",
///     "https://app.example.test/login/service/slack/callback",
/// )
/// .unwrap();
/// let provider = SlackProvider::new(creds).build().unwrap();
/// assert_eq!(
///     provider.get_scopes(),
///     &["identity.basic", "identity.email", "identity.team", "identity.avatar"]
/// );
/// ```
#[derive(Clone)]
pub struct SlackProvider {
    credentials: ProviderCredentials,
    as_bot_user: bool,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl SlackProvider {
    /// Start configuring a Slack OAuth 2.0 driver.
    #[must_use]
    pub fn new(credentials: ProviderCredentials) -> Self {
        Self {
            credentials,
            as_bot_user: false,
            transport: None,
        }
    }

    /// Request a bot token using `scope` instead of `user_scope` (PHP: `asBotUser()`).
    #[must_use]
    pub const fn as_bot_user(mut self) -> Self {
        self.as_bot_user = true;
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
        let creds = config.credentials("slack")?;
        let mut builder = Self::new(creds).with_transport(transport);
        if config.option_bool("as_bot_user").unwrap_or(false) {
            builder = builder.as_bot_user();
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
    /// Returns [`Error::Transport`] if the default HTTP transport cannot be initialized.
    pub fn build(self) -> Result<OAuth2Provider, Error> {
        let scope_style = if self.as_bot_user {
            ScopeStyle::Standard
        } else {
            ScopeStyle::SlackUserScope
        };

        let spec = OAuth2Spec {
            name: "slack".to_owned(),
            auth_url: AUTH_URL.to_owned(),
            token_url: TOKEN_URL.to_owned(),
            user_url: USER_URL.to_owned(),
            default_scopes: vec![
                "identity.basic".to_owned(),
                "identity.email".to_owned(),
                "identity.team".to_owned(),
                "identity.avatar".to_owned(),
            ],
            scope_separator: ",".to_owned(),
            default_pkce: false,
            scope_style,
            fixed_auth_params: Vec::new(),
            refresh_style: RefreshStyle::FormCredentials,
            user_fetcher: None,
            user_mapper: Arc::new(map_slack_user),
        };

        match self.transport {
            Some(t) => Ok(OAuth2Provider::with_transport_inner(self.credentials, spec, t)),
            None => OAuth2Provider::new(self.credentials, spec),
        }
    }
}

/// Builder for the Slack OpenID Connect driver (`slack-openid`).
///
/// PHP equivalent: `Laravel\Socialite\Two\SlackOpenIdProvider`.
#[derive(Clone)]
pub struct SlackOpenIdProvider {
    credentials: ProviderCredentials,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl SlackOpenIdProvider {
    /// Start configuring a Slack OpenID Connect driver.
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
        let creds = config.credentials("slack-openid")?;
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
            name: "slack-openid".to_owned(),
            auth_url: OPENID_AUTH_URL.to_owned(),
            token_url: OPENID_TOKEN_URL.to_owned(),
            user_url: OPENID_USER_URL.to_owned(),
            default_scopes: vec!["openid".to_owned(), "email".to_owned(), "profile".to_owned()],
            scope_separator: " ".to_owned(),
            default_pkce: true,
            scope_style: ScopeStyle::Standard,
            fixed_auth_params: Vec::new(),
            refresh_style: RefreshStyle::FormCredentials,
            user_fetcher: None,
            user_mapper: Arc::new(map_slack_openid_user),
        };

        match self.transport {
            Some(t) => Ok(OAuth2Provider::with_transport_inner(self.credentials, spec, t)),
            None => OAuth2Provider::new(self.credentials, spec),
        }
    }
}

pub(crate) fn map_slack_user(raw: Map<String, Value>) -> Result<MappedProfile, Error> {
    let user_obj = raw
        .get("user")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::InvalidUserResponse("Slack user response missing `user`".to_owned()))?;
    let id = json_string(user_obj, "id")
        .ok_or_else(|| Error::InvalidUserResponse("Slack user missing `user.id`".to_owned()))?;
    let name = json_opt_str(user_obj, "name");
    let email = json_opt_str(user_obj, "email");
    let avatar = json_opt_str(user_obj, "image_512");

    Ok(MappedProfile {
        id,
        nickname: None,
        name,
        email,
        email_verified: None,
        avatar,
        raw,
    })
}

pub(crate) fn map_slack_openid_user(raw: Map<String, Value>) -> Result<MappedProfile, Error> {
    let id = json_string(&raw, "sub")
        .ok_or_else(|| Error::InvalidUserResponse("Slack OIDC user missing `sub`".to_owned()))?;
    let name = json_opt_str(&raw, "name");
    let email = json_opt_str(&raw, "email");
    let email_verified = email.as_ref().and_then(|_| json_opt_bool(&raw, "email_verified"));
    let avatar = json_opt_str(&raw, "picture");

    Ok(MappedProfile {
        id,
        nickname: None,
        name,
        email,
        email_verified,
        avatar,
        raw,
    })
}
