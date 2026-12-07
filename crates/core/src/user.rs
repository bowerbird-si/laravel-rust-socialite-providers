//! Normalized social user, credentials, authorization hand-off, and driver configuration types.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{Map, Value};

use crate::http::redact_url_query;
use crate::{Error, SecretString, validation::validate_redirect_uri};

/// Normalized user profile and credentials returned by every OAuth 2.0 and OAuth 1.0a driver.
///
/// PHP equivalents: `Laravel\Socialite\Two\User`, `Laravel\Socialite\One\User`, and
/// `SocialiteProviders\Manager\OAuth2\User`.
///
/// Secret fields (`token`, `token_secret`, `refresh_token`) are redacted in `Debug` output and
/// zeroized on drop.
///
/// ```
/// use laravel_rust_socialite_providers_core::{SecretString, SocialUser};
///
/// let user = SocialUser {
///     id: "42".to_owned(),
///     nickname: Some("octocat".to_owned()),
///     name: Some("The Octocat".to_owned()),
///     email: Some("octocat@example.test".to_owned()),
///     email_verified: Some(true),
///     avatar: None,
///     token: SecretString::new("access-token-secret"),
///     token_secret: None,
///     refresh_token: Some(SecretString::new("refresh-token-secret")),
///     expires_in: Some(3600),
///     approved_scopes: vec!["user:email".to_owned()],
///     raw: serde_json::Map::new(),
/// };
/// let debug = format!("{user:?}");
/// assert!(!debug.contains("access-token-secret"));
/// assert!(!debug.contains("refresh-token-secret"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SocialUser {
    /// Provider-unique user identifier (`getId()` in PHP).
    pub id: String,
    /// Username or handle (`getNickname()` in PHP).
    pub nickname: Option<String>,
    /// Display name (`getName()` in PHP).
    pub name: Option<String>,
    /// Primary email address, when available (`getEmail()` in PHP).
    ///
    /// Not every provider verifies this address. Check [`Self::email_verified`] before trusting
    /// it for account linking.
    pub email: Option<String>,
    /// Whether the provider explicitly asserted that `email` is verified.
    ///
    /// - `Some(true)`: the provider marked this address as verified (Google, Okta, and Slack
    ///   OpenID `email_verified`; Discord `verified`; GitHub's primary verified `/user/emails`
    ///   entry).
    /// - `Some(false)`: the provider reported the address as unverified.
    /// - `None`: the provider gave no verification signal (Azure, Facebook, GitLab, Slack,
    ///   Twitch, Twitter, and custom drivers without an `email_verified` claim). Treat it as
    ///   unverified.
    ///
    /// Not in PHP's `User` object (only Okta's `email_verified` attribute and the raw payloads
    /// carry it); added so applications never have to guess.
    pub email_verified: Option<bool>,
    /// Avatar image URL, when available (`getAvatar()` in PHP).
    pub avatar: Option<String>,
    /// OAuth 2.0 access token or OAuth 1.0a token (`$user->token` in PHP).
    pub token: SecretString,
    /// OAuth 1.0a token secret (`$user->tokenSecret` in PHP; `None` for OAuth 2.0).
    pub token_secret: Option<SecretString>,
    /// OAuth 2.0 refresh token, when returned (`$user->refreshToken` in PHP).
    pub refresh_token: Option<SecretString>,
    /// Access token lifetime in seconds, when returned (`$user->expiresIn` in PHP).
    pub expires_in: Option<u64>,
    /// Scopes granted by the user (`$user->approvedScopes` in PHP).
    pub approved_scopes: Vec<String>,
    /// Raw JSON attributes returned by the provider's userinfo endpoint (`getRaw()` in PHP).
    pub raw: Map<String, Value>,
}

impl SocialUser {
    /// Expose the access token string.
    #[must_use]
    pub fn token(&self) -> &str {
        self.token.expose()
    }

    /// Expose the OAuth 1.0a token secret, when present.
    #[must_use]
    pub fn token_secret(&self) -> Option<&str> {
        self.token_secret.as_ref().map(SecretString::expose)
    }

    /// Expose the OAuth 2.0 refresh token, when present.
    #[must_use]
    pub fn refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_ref().map(SecretString::expose)
    }
}

impl fmt::Debug for SocialUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let raw_keys: Vec<&str> = self.raw.keys().map(String::as_str).collect();
        f.debug_struct("SocialUser")
            .field("id", &self.id)
            .field("nickname", &self.nickname)
            .field("name", &self.name)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("avatar", &self.avatar)
            .field("token", &self.token)
            .field("token_secret", &self.token_secret)
            .field("refresh_token", &self.refresh_token)
            .field("expires_in", &self.expires_in)
            .field("approved_scopes", &self.approved_scopes)
            .field("raw_keys", &raw_keys)
            .finish()
    }
}

/// OAuth client credentials and callback redirect URI for a provider.
///
/// PHP equivalent: `SocialiteProviders\Manager\Config` (`client_id`, `client_secret`, `redirect`).
///
/// ```
/// use laravel_rust_socialite_providers_core::ProviderCredentials;
///
/// let creds = ProviderCredentials::new(
///     "client-id",
///     "client-secret",
///     "https://app.example.test/login/service/github/callback",
/// )
/// .unwrap();
/// assert_eq!(creds.client_id(), "client-id");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderCredentials {
    client_id: String,
    client_secret: SecretString,
    redirect_uri: String,
}

impl ProviderCredentials {
    /// Create validated OAuth client credentials.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] when `client_id` is empty, or [`Error::InvalidUrl`] when
    /// `redirect_uri` is not a valid `http://` or `https://` URI without userinfo/fragment.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, Error> {
        let client_id = client_id.into();
        if client_id.trim().is_empty() {
            return Err(Error::InvalidConfig {
                driver: "oauth".to_owned(),
                message: "client_id must not be empty".to_owned(),
            });
        }
        let redirect_uri = redirect_uri.into();
        validate_redirect_uri(&redirect_uri)?;
        Ok(Self {
            client_id,
            client_secret: SecretString::new(client_secret),
            redirect_uri,
        })
    }

    /// Return the OAuth client identifier.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Expose the OAuth client secret.
    #[must_use]
    pub fn client_secret(&self) -> &str {
        self.client_secret.expose()
    }

    /// Return the OAuth callback redirect URI.
    #[must_use]
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Replace the redirect URI after validating it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidUrl`] if the new URI is invalid.
    pub fn with_redirect_uri(mut self, redirect_uri: impl Into<String>) -> Result<Self, Error> {
        let redirect_uri = redirect_uri.into();
        validate_redirect_uri(&redirect_uri)?;
        self.redirect_uri = redirect_uri;
        Ok(self)
    }
}

impl fmt::Debug for ProviderCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderCredentials")
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret)
            .field("redirect_uri", &self.redirect_uri)
            .finish()
    }
}

/// Output of starting an OAuth 2.0 authorization redirect.
///
/// Store `state` and `pkce_verifier` in the user's session before redirecting the browser to `url`,
/// then pass both back into `OAuth2Provider::exchange_code`.
///
/// ```
/// use laravel_rust_socialite_providers_core::{OAuth2Authorization, SecretString};
///
/// let auth = OAuth2Authorization {
///     url: "https://example.test/authorize".to_owned(),
///     state: Some(SecretString::new("csrf-state")),
///     pkce_verifier: None,
/// };
/// assert!(!format!("{auth:?}").contains("csrf-state"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct OAuth2Authorization {
    /// Full authorization URL to redirect the browser to.
    pub url: String,
    /// CSPRNG CSRF `state` token (`None` only when `.stateless()` was explicitly opted into).
    pub state: Option<SecretString>,
    /// CSPRNG PKCE `code_verifier` (`Some` when PKCE is enabled).
    pub pkce_verifier: Option<SecretString>,
}

impl fmt::Debug for OAuth2Authorization {
    /// Redacts `state`, `pkce_verifier`, and every query value of `url` (which repeats `state`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2Authorization")
            .field("url", &redact_url_query(&self.url))
            .field("state", &self.state)
            .field("pkce_verifier", &self.pkce_verifier)
            .finish()
    }
}

/// Token bundle returned when refreshing an OAuth 2.0 access token.
///
/// PHP equivalent: `Laravel\Socialite\Two\Token`.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuth2Token {
    /// New OAuth 2.0 access token.
    pub access_token: SecretString,
    /// Replacement (or preserved) refresh token, if available.
    pub refresh_token: Option<SecretString>,
    /// Lifetime in seconds, if returned by the provider.
    pub expires_in: Option<u64>,
    /// Approved scopes parsed from the refresh response.
    pub approved_scopes: Vec<String>,
}

impl fmt::Debug for OAuth2Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2Token")
            .field("access_token", &self.access_token)
            .field("refresh_token", &self.refresh_token)
            .field("expires_in", &self.expires_in)
            .field("approved_scopes", &self.approved_scopes)
            .finish()
    }
}

/// Temporary OAuth 1.0a request token stored in the user's session between redirect and callback.
///
/// PHP equivalent: `League\OAuth1\Client\Credentials\TemporaryCredentials` stored under
/// `oauth.temp` in `Laravel\Socialite\One\AbstractProvider`.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuth1RequestToken {
    /// Temporary `oauth_token` identifier.
    pub token: String,
    /// Temporary `oauth_token_secret`, redacted in `Debug` and zeroized on drop.
    pub token_secret: SecretString,
}

impl fmt::Debug for OAuth1RequestToken {
    /// Redacts both values: `token` is the OAuth 1.0a equivalent of the OAuth 2.0 `state` binding.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth1RequestToken")
            .field("token", &"[REDACTED]")
            .field("token_secret", &self.token_secret)
            .finish()
    }
}

/// Output of starting an OAuth 1.0a authorization redirect (`oauth/request_token`).
///
/// ```
/// use laravel_rust_socialite_providers_core::{OAuth1Authorization, OAuth1RequestToken, SecretString};
///
/// let auth = OAuth1Authorization {
///     url: "https://api.twitter.com/oauth/authenticate?oauth_token=temp-token".to_owned(),
///     request_token: OAuth1RequestToken {
///         token: "temp-token".to_owned(),
///         token_secret: SecretString::new("temp-secret"),
///     },
/// };
/// let debug = format!("{auth:?}");
/// assert!(!debug.contains("temp-token"));
/// assert!(!debug.contains("temp-secret"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct OAuth1Authorization {
    /// Full authorization URL (`https://api.twitter.com/oauth/authenticate?oauth_token=...`).
    pub url: String,
    /// Temporary credentials to store in the session and pass to `user_from_callback`.
    pub request_token: OAuth1RequestToken,
}

impl fmt::Debug for OAuth1Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth1Authorization")
            .field("url", &redact_url_query(&self.url))
            .field("request_token", &self.request_token)
            .finish()
    }
}

/// Generic driver configuration stored in [`crate::SocialiteManager`].
///
/// PHP equivalent: `SocialiteProviders\Manager\Config` and `config/services.php` entries.
///
/// ```
/// use laravel_rust_socialite_providers_core::DriverConfig;
///
/// let cfg = DriverConfig::new(
///     "okta-id",
///     "okta-secret",
///     "https://app.example.test/login/service/okta/callback",
/// )
/// .with_option("base_url", "https://dev-123456.okta.com");
/// assert_eq!(cfg.option("base_url"), Some("https://dev-123456.okta.com"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct DriverConfig {
    /// OAuth client identifier (`client_id`).
    pub client_id: String,
    /// OAuth client secret (`client_secret`).
    pub client_secret: SecretString,
    /// Callback redirect URI (`redirect`).
    pub redirect_uri: String,
    /// Additional driver-specific configuration keys (`tenant`, `base_url`, `instance_uri`,
    /// `select_account`, `auth_server_id`, `allow_gif_avatars`, `avatar_default_extension`, etc.).
    pub options: BTreeMap<String, String>,
    /// Optional explicit scopes overriding or extending driver defaults.
    pub scopes: Vec<String>,
}

impl DriverConfig {
    /// Build a driver configuration from credentials and callback redirect URI.
    #[must_use]
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: SecretString::new(client_secret),
            redirect_uri: redirect_uri.into(),
            options: BTreeMap::new(),
            scopes: Vec::new(),
        }
    }

    /// Attach an additional driver-specific configuration option (e.g. `tenant`, `base_url`).
    #[must_use]
    pub fn with_option(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.options.insert(key.into(), value.into());
        self
    }

    /// Attach additional scopes to merge into the driver's default scopes.
    #[must_use]
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes.extend(scopes.into_iter().map(Into::into));
        self
    }

    /// Read an additional configuration option if present and non-empty.
    #[must_use]
    pub fn option(&self, key: &str) -> Option<&str> {
        self.options
            .get(key)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Parse a boolean additional configuration option (`true`/`1`/`yes`/`on` vs `false`/`0`/`no`/`off`).
    #[must_use]
    pub fn option_bool(&self, key: &str) -> Option<bool> {
        let raw = self.options.get(key)?.trim();
        if raw.eq_ignore_ascii_case("true")
            || raw == "1"
            || raw.eq_ignore_ascii_case("yes")
            || raw.eq_ignore_ascii_case("on")
        {
            Some(true)
        } else if raw.eq_ignore_ascii_case("false")
            || raw == "0"
            || raw.eq_ignore_ascii_case("no")
            || raw.eq_ignore_ascii_case("off")
        {
            Some(false)
        } else {
            None
        }
    }

    /// Validate and convert into [`ProviderCredentials`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] or [`Error::InvalidUrl`] when credentials are invalid.
    pub fn credentials(&self, driver: &str) -> Result<ProviderCredentials, Error> {
        if self.client_id.trim().is_empty() {
            return Err(Error::InvalidConfig {
                driver: driver.to_owned(),
                message: "client_id must not be empty".to_owned(),
            });
        }
        if self.client_secret.is_empty() {
            return Err(Error::InvalidConfig {
                driver: driver.to_owned(),
                message: "client_secret must not be empty".to_owned(),
            });
        }
        ProviderCredentials::new(
            self.client_id.clone(),
            self.client_secret.expose().to_owned(),
            self.redirect_uri.clone(),
        )
    }
}

impl fmt::Debug for DriverConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let option_keys: Vec<&str> = self.options.keys().map(String::as_str).collect();
        f.debug_struct("DriverConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret)
            .field("redirect_uri", &self.redirect_uri)
            .field("option_keys", &option_keys)
            .field("scopes", &self.scopes)
            .finish()
    }
}
