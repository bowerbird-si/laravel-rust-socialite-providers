//! OAuth 2.0 (RFC 6749 + RFC 7636 PKCE `S256`) provider engine.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::http::{BoxFuture, HttpRequest, HttpTransport, default_transport, encode_form_body};
use crate::secret::{constant_time_eq, pkce_s256_challenge, random_urlsafe_token};
use crate::validation::{check_not_reserved_param, is_valid_pkce_verifier, json_error_message};
use crate::{Error, OAuth2Authorization, OAuth2Token, ProviderCredentials, SecretString, SocialUser};

/// Normalized profile fields extracted from a provider's raw userinfo JSON object.
#[derive(Clone, PartialEq, Eq)]
pub struct MappedProfile {
    /// Provider-unique user identifier.
    pub id: String,
    /// Optional nickname/username.
    pub nickname: Option<String>,
    /// Optional display name.
    pub name: Option<String>,
    /// Optional email address.
    pub email: Option<String>,
    /// Explicit provider verification signal for `email` (see [`SocialUser::email_verified`]).
    /// `None` when the provider gives no signal.
    pub email_verified: Option<bool>,
    /// Optional avatar URL.
    pub avatar: Option<String>,
    /// Normalized raw object (usually the provider's JSON object, or `data[0]` for Twitch).
    pub raw: Map<String, Value>,
}

impl fmt::Debug for MappedProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let raw_keys: Vec<&str> = self.raw.keys().map(String::as_str).collect();
        f.debug_struct("MappedProfile")
            .field("id", &self.id)
            .field("nickname", &self.nickname)
            .field("name", &self.name)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("avatar", &self.avatar)
            .field("raw_keys", &raw_keys)
            .finish()
    }
}

/// Callback type that fetches raw userinfo JSON using an access token.
pub type UserFetcher = Arc<
    dyn Fn(
            Arc<dyn HttpTransport>,
            ProviderCredentials,
            Vec<String>,
            String,
        ) -> BoxFuture<'static, Result<Map<String, Value>, Error>>
        + Send
        + Sync,
>;

/// Callback type that maps a raw JSON object to [`MappedProfile`].
pub type UserMapper = Arc<dyn Fn(Map<String, Value>) -> Result<MappedProfile, Error> + Send + Sync>;

/// How an OAuth 2.0 provider encodes scopes and token responses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopeStyle {
    /// Standard OAuth 2.0 `scope` query parameter.
    Standard,
    /// Slack OAuth v2 user-token style: sets `scope=""` and `user_scope=...` on authorize and
    /// unwraps `authed_user` from the token response.
    SlackUserScope,
}

/// How an OAuth 2.0 provider authenticates token refresh requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshStyle {
    /// Send `client_id` and `client_secret` in the form body (Laravel Socialite default).
    FormCredentials,
    /// Same as `FormCredentials`, preserving the previous `refresh_token` if omitted in the
    /// response (Google).
    FormPreserveRefreshToken,
    /// Send HTTP Basic Auth (`client_id:client_secret`) and `scope` in the form body (Okta).
    BasicAuthWithScopes,
}

/// Specification describing an OAuth 2.0 provider's endpoints, scopes, and hooks.
///
/// Used both by all 9 built-in OAuth 2.0 drivers and by custom drivers registered via
/// [`crate::SocialiteManager::extend`].
#[derive(Clone)]
pub struct OAuth2Spec {
    /// Canonical lowercase driver identifier (e.g. `"google"`, `"custom"`).
    pub name: String,
    /// Authorization endpoint base URL (without query string).
    pub auth_url: String,
    /// Token endpoint URL.
    pub token_url: String,
    /// Userinfo endpoint URL.
    pub user_url: String,
    /// Default scopes requested if not replaced.
    pub default_scopes: Vec<String>,
    /// Separator joining scopes in the `scope` parameter (`" "` or `","`).
    pub scope_separator: String,
    /// Whether PKCE `S256` is enabled by default for this driver.
    pub default_pkce: bool,
    /// Scope parameter & token-unwrap style (`Standard` or `SlackUserScope`).
    pub scope_style: ScopeStyle,
    /// Fixed provider-level authorization query parameters (e.g. Discord `prompt=none`, Facebook
    /// `display=popup`).
    pub fixed_auth_params: Vec<(String, String)>,
    /// Refresh token request style.
    pub refresh_style: RefreshStyle,
    /// Optional custom userinfo fetcher (overrides default `GET user_url` with `Authorization: Bearer`).
    pub user_fetcher: Option<UserFetcher>,
    /// User profile mapper.
    pub user_mapper: UserMapper,
}

impl OAuth2Spec {
    /// Create a standard OAuth 2.0 specification with default Bearer userinfo fetching and a
    /// standard OIDC-like user mapper (`sub`/`id`, `nickname`/`login`/`username`, `name`, `email`,
    /// `picture`/`avatar_url`/`avatar`).
    ///
    /// Useful when registering custom OAuth 2.0 providers with [`crate::SocialiteManager::extend`].
    ///
    /// ```
    /// use laravel_rust_socialite_providers_core::OAuth2Spec;
    ///
    /// let spec = OAuth2Spec::standard(
    ///     "acme",
    ///     "https://idp.acme.test/oauth/authorize",
    ///     "https://idp.acme.test/oauth/token",
    ///     "https://idp.acme.test/oauth/userinfo",
    /// );
    /// assert_eq!(spec.name, "acme");
    /// assert!(spec.default_pkce);
    /// ```
    #[must_use]
    pub fn standard(
        name: impl Into<String>,
        auth_url: impl Into<String>,
        token_url: impl Into<String>,
        user_url: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            auth_url: auth_url.into(),
            token_url: token_url.into(),
            user_url: user_url.into(),
            default_scopes: Vec::new(),
            scope_separator: " ".to_owned(),
            default_pkce: true,
            scope_style: ScopeStyle::Standard,
            fixed_auth_params: Vec::new(),
            refresh_style: RefreshStyle::FormCredentials,
            user_fetcher: None,
            user_mapper: Arc::new(default_oidc_user_mapper),
        }
    }
}

/// Configured OAuth 2.0 provider ready to build authorization URLs, exchange codes, fetch users,
/// and refresh tokens.
///
/// PHP equivalent: `Laravel\Socialite\Two\AbstractProvider` and
/// `SocialiteProviders\Manager\OAuth2\AbstractProvider`.
///
/// ```
/// use laravel_rust_socialite_providers_core::{OAuth2Provider, OAuth2Spec, ProviderCredentials};
///
/// let creds = ProviderCredentials::new(
///     "client-id",
///     "client-secret",
///     "https://app.example.test/callback",
/// )
/// .unwrap();
/// let spec = OAuth2Spec::standard(
///     "acme",
///     "https://idp.acme.test/authorize",
///     "https://idp.acme.test/token",
///     "https://idp.acme.test/userinfo",
/// );
/// let provider = OAuth2Provider::new(creds, spec).unwrap();
/// let auth = provider.authorization_request().unwrap();
/// assert!(auth.url.starts_with("https://idp.acme.test/authorize?"));
/// assert!(auth.state.is_some());
/// assert!(auth.pkce_verifier.is_some());
/// ```
#[derive(Clone)]
pub struct OAuth2Provider {
    credentials: ProviderCredentials,
    spec: OAuth2Spec,
    scopes: Vec<String>,
    parameters: BTreeMap<String, String>,
    use_pkce: bool,
    stateless: bool,
    transport: Arc<dyn HttpTransport>,
}

impl fmt::Debug for OAuth2Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2Provider")
            .field("name", &self.spec.name)
            .field("credentials", &self.credentials)
            .field("auth_url", &self.spec.auth_url)
            .field("token_url", &self.spec.token_url)
            .field("user_url", &self.spec.user_url)
            .field("scopes", &self.scopes)
            .field("use_pkce", &self.use_pkce)
            .field("stateless", &self.stateless)
            .finish()
    }
}

impl OAuth2Provider {
    /// Construct an OAuth 2.0 provider using the hardened default [`crate::ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Transport`] if the default HTTP transport cannot be initialized.
    pub fn new(credentials: ProviderCredentials, spec: OAuth2Spec) -> Result<Self, Error> {
        let transport = default_transport()?;
        Ok(Self::with_transport_inner(credentials, spec, transport))
    }

    /// Construct an OAuth 2.0 provider with an explicit [`HttpTransport`].
    #[must_use]
    pub fn with_transport_inner(
        credentials: ProviderCredentials,
        spec: OAuth2Spec,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        let scopes = dedup_scopes(spec.default_scopes.clone());
        let use_pkce = spec.default_pkce;
        Self {
            credentials,
            spec,
            scopes,
            parameters: BTreeMap::new(),
            use_pkce,
            stateless: false,
            transport,
        }
    }

    /// Replace the HTTP transport (PHP: `setHttpClient()`).
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = transport;
        self
    }

    /// Return the driver's canonical name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.spec.name
    }

    /// Return the configured token endpoint URL (PHP: `getTokenUrl()`).
    #[must_use]
    pub fn token_url(&self) -> &str {
        &self.spec.token_url
    }

    /// Return the configured authorization endpoint base URL.
    #[must_use]
    pub fn auth_base_url(&self) -> &str {
        &self.spec.auth_url
    }

    /// Return the configured userinfo endpoint URL.
    #[must_use]
    pub fn user_url(&self) -> &str {
        &self.spec.user_url
    }

    /// Return the currently configured scopes (PHP: `getScopes()`).
    #[must_use]
    pub fn get_scopes(&self) -> &[String] {
        &self.scopes
    }

    /// Merge additional scopes, preserving insertion order and removing duplicates
    /// (PHP: `scopes($scopes)`).
    #[must_use]
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for scope in scopes {
            let scope = scope.into();
            if !self.scopes.contains(&scope) {
                self.scopes.push(scope);
            }
        }
        self
    }

    /// Replace all scopes with the provided list, deduplicated in order
    /// (PHP: `setScopes($scopes)`).
    #[must_use]
    pub fn set_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = dedup_scopes(scopes.into_iter().map(Into::into).collect());
        self
    }

    /// Override the callback redirect URL after validation (PHP: `redirectUrl($url)`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidUrl`] when `url` is not a valid `http://` or `https://` URI.
    pub fn redirect_url(mut self, url: impl Into<String>) -> Result<Self, Error> {
        self.credentials = self.credentials.with_redirect_uri(url)?;
        Ok(self)
    }

    /// Enable or disable PKCE `S256` on this provider (PHP: `enablePKCE()`).
    #[must_use]
    pub const fn pkce(mut self, enabled: bool) -> Self {
        self.use_pkce = enabled;
        self
    }

    /// Enable PKCE `S256` (PHP: `enablePKCE()`).
    #[must_use]
    pub const fn enable_pkce(self) -> Self {
        self.pkce(true)
    }

    /// Return whether PKCE `S256` is currently enabled.
    #[must_use]
    pub const fn uses_pkce(&self) -> bool {
        self.use_pkce
    }

    /// Opt out of CSRF `state` generation and verification (PHP: `stateless()`).
    ///
    /// Only use this for non-browser flows where CSRF cannot apply.
    #[must_use]
    pub const fn stateless(mut self) -> Self {
        self.stateless = true;
        self
    }

    /// Return whether stateless mode is enabled.
    #[must_use]
    pub const fn is_stateless(&self) -> bool {
        self.stateless
    }

    /// Add a single custom authorization parameter (PHP: `with([$k => $v])`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReservedParameter`] if `key` is a reserved OAuth protocol parameter
    /// (`client_id`, `client_secret`, `redirect_uri`, `response_type`, `state`,
    /// `code_challenge`, `code_challenge_method`, `code`, `code_verifier`, `grant_type`).
    pub fn with_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Result<Self, Error> {
        let key = key.into();
        check_not_reserved_param(&key)?;
        self.parameters.insert(key, value.into());
        Ok(self)
    }

    /// Add multiple custom authorization parameters (PHP: `with($parameters)`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReservedParameter`] if any key is a reserved OAuth protocol parameter.
    pub fn with_params<I, K, V>(mut self, params: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        for (k, v) in params {
            let key = k.into();
            check_not_reserved_param(&key)?;
            self.parameters.insert(key, v.into());
        }
        Ok(self)
    }

    /// Build a fresh authorization redirect with CSPRNG `state` (unless `.stateless()`) and
    /// CSPRNG PKCE `S256` verifier (when PKCE is enabled).
    ///
    /// PHP equivalent: `AbstractProvider::redirect()`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RandomFailed`] if the OS CSPRNG fails, or [`Error::ReservedParameter`] if
    /// an invalid parameter was configured.
    pub fn authorization_request(&self) -> Result<OAuth2Authorization, Error> {
        let state = if self.stateless {
            None
        } else {
            Some(random_urlsafe_token(32)?)
        };

        let pkce_verifier = if self.use_pkce {
            Some(random_urlsafe_token(64)?)
        } else {
            None
        };

        let url = self.build_auth_url(
            state.as_ref().map(SecretString::expose),
            pkce_verifier.as_ref().map(SecretString::expose),
        )?;

        Ok(OAuth2Authorization {
            url,
            state,
            pkce_verifier,
        })
    }

    /// Build an authorization URL using caller-supplied `state` and optional `pkce_verifier`.
    ///
    /// Intended for deterministic testing and conformance verification against PHP fixtures.
    /// Production callers should use [`Self::authorization_request`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReservedParameter`] if a custom parameter collides with protocol fields,
    /// or [`Error::InvalidPkceVerifier`] if `pkce_verifier` is not an RFC 7636 `code_verifier`
    /// (43 to 128 characters from `[A-Za-z0-9-._~]`).
    pub fn authorization_url_with_state(
        &self,
        state: Option<&str>,
        pkce_verifier: Option<&str>,
    ) -> Result<String, Error> {
        if self.use_pkce
            && let Some(verifier) = pkce_verifier
            && !is_valid_pkce_verifier(verifier)
        {
            return Err(Error::InvalidPkceVerifier);
        }
        self.build_auth_url(state, pkce_verifier)
    }

    fn build_auth_url(&self, state: Option<&str>, pkce_verifier: Option<&str>) -> Result<String, Error> {
        // Mirrors PHP's `AbstractProvider::getCodeFields()`: protocol fields first, then
        // `array_merge($fields, $this->parameters)` (custom parameters replace a non-reserved
        // field in place or are appended), then provider-specific overrides (Slack `user_scope`,
        // Facebook `display`/`auth_type`, Discord `prompt`). Every key appears once.
        let mut fields: Vec<(String, String)> = vec![
            ("client_id".to_owned(), self.credentials.client_id().to_owned()),
            (
                "redirect_uri".to_owned(),
                self.credentials.redirect_uri().to_owned(),
            ),
            ("scope".to_owned(), self.scopes.join(&self.spec.scope_separator)),
            ("response_type".to_owned(), "code".to_owned()),
        ];

        if !self.stateless
            && let Some(st) = state
        {
            fields.push(("state".to_owned(), st.to_owned()));
        }

        if self.use_pkce
            && let Some(verifier) = pkce_verifier
        {
            fields.push(("code_challenge".to_owned(), pkce_s256_challenge(verifier)));
            fields.push(("code_challenge_method".to_owned(), "S256".to_owned()));
        }

        for (k, v) in &self.parameters {
            check_not_reserved_param(k)?;
            set_field(&mut fields, k, v.clone());
        }

        if matches!(self.spec.scope_style, ScopeStyle::SlackUserScope) {
            set_field(&mut fields, "scope", String::new());
            set_field(
                &mut fields,
                "user_scope",
                self.scopes.join(&self.spec.scope_separator),
            );
        }

        for (k, v) in &self.spec.fixed_auth_params {
            check_not_reserved_param(k)?;
            set_field(&mut fields, k, v.clone());
        }

        let parsed_auth = Url::parse(&self.spec.auth_url).map_err(|err| Error::InvalidUrl {
            field: "auth_url".to_owned(),
            message: err.to_string(),
        })?;
        if parsed_auth.fragment().is_some() {
            return Err(Error::InvalidUrl {
                field: "auth_url".to_owned(),
                message: "authorization URL must not contain a fragment".to_owned(),
            });
        }
        let mut existing_keys = HashSet::new();
        for (existing_key, _) in parsed_auth.query_pairs() {
            check_not_reserved_param(&existing_key)?;
            if !existing_keys.insert(existing_key.into_owned()) {
                return Err(Error::InvalidUrl {
                    field: "auth_url".to_owned(),
                    message: "authorization URL contains duplicate query parameter".to_owned(),
                });
            }
        }
        for (generated_key, _) in &fields {
            if existing_keys.contains(generated_key.as_str()) {
                return Err(Error::InvalidUrl {
                    field: "auth_url".to_owned(),
                    message: format!("authorization URL query already defines parameter `{generated_key}`"),
                });
            }
        }

        let query = encode_form_body(&fields);
        let sep = if self.spec.auth_url.contains('?') {
            '&'
        } else {
            '?'
        };
        Ok(format!("{}{sep}{query}", self.spec.auth_url))
    }

    /// Exchange an authorization `code` from the callback request for an access token and fetch
    /// the normalized [`SocialUser`].
    ///
    /// Verifies `state` in constant time unless `.stateless()` was opted into, and sends
    /// `code_verifier` when PKCE is enabled.
    ///
    /// `expected_state` and `pkce_verifier` are one-time values: **remove them from the session
    /// before calling this method**, whatever the outcome, so a callback URL can never be replayed
    /// against the same stored values.
    ///
    /// PHP equivalent: `AbstractProvider::user()`.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`Error::StateMismatch`] when CSRF `state` is missing, empty, or does not match
    ///   `expected_state`.
    /// - [`Error::MissingPkceVerifier`] when PKCE is enabled and `pkce_verifier` is `None` or empty.
    /// - [`Error::InvalidPkceVerifier`] when `pkce_verifier` is not an RFC 7636 `code_verifier`.
    /// - [`Error::InvalidTokenResponse`] / [`Error::InvalidUserResponse`] / [`Error::HttpStatus`] /
    ///   [`Error::Transport`] / [`Error::ResponseTooLarge`] on provider failures.
    pub async fn exchange_code(
        &self,
        code: &str,
        callback_state: Option<&str>,
        expected_state: Option<&str>,
        pkce_verifier: Option<&str>,
    ) -> Result<SocialUser, Error> {
        if !self.stateless {
            match (expected_state, callback_state) {
                (Some(expected), Some(received))
                    if !expected.is_empty() && constant_time_eq(expected, received) => {}
                _ => return Err(Error::StateMismatch),
            }
        }

        if code.trim().is_empty() {
            return Err(Error::InvalidTokenResponse(
                "authorization code must not be empty".to_owned(),
            ));
        }

        let verifier = if self.use_pkce {
            match pkce_verifier {
                Some(v) if !v.is_empty() => {
                    if !is_valid_pkce_verifier(v) {
                        return Err(Error::InvalidPkceVerifier);
                    }
                    Some(v)
                }
                _ => return Err(Error::MissingPkceVerifier),
            }
        } else {
            None
        };

        let mut token_body = self.request_access_token(code, verifier).await?;
        let access_token = take_secret_field(&mut token_body, "access_token");
        let refresh_token = take_secret_field(&mut token_body, "refresh_token");
        scrub_token_body(&mut token_body);
        let access_token = access_token
            .ok_or_else(|| Error::InvalidTokenResponse("token response missing `access_token`".to_owned()))?;

        let expires_in = parse_expires_in(&token_body);
        let approved_scopes = parse_approved_scopes(&token_body, &self.spec.scope_separator);

        let raw_user = self.fetch_raw_user(access_token.expose()).await?;
        let profile = map_checked(&self.spec.user_mapper, raw_user)?;

        Ok(SocialUser {
            id: profile.id,
            nickname: profile.nickname,
            name: profile.name,
            email: profile.email,
            email_verified: profile.email_verified,
            avatar: profile.avatar,
            token: access_token,
            token_secret: None,
            refresh_token,
            expires_in,
            approved_scopes,
            raw: profile.raw,
        })
    }

    /// Fetch a normalized [`SocialUser`] from an already-known OAuth 2.0 access token.
    ///
    /// PHP equivalent: `AbstractProvider::userFromToken($token)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidTokenResponse`] if `token` is empty, or transport/parsing errors.
    pub async fn user_from_token(&self, token: &str) -> Result<SocialUser, Error> {
        if token.trim().is_empty() {
            return Err(Error::InvalidTokenResponse(
                "access token must not be empty".to_owned(),
            ));
        }
        let raw_user = self.fetch_raw_user(token).await?;
        let profile = map_checked(&self.spec.user_mapper, raw_user)?;
        Ok(SocialUser {
            id: profile.id,
            nickname: profile.nickname,
            name: profile.name,
            email: profile.email,
            email_verified: profile.email_verified,
            avatar: profile.avatar,
            token: SecretString::new(token),
            token_secret: None,
            refresh_token: None,
            expires_in: None,
            approved_scopes: Vec::new(),
            raw: profile.raw,
        })
    }

    /// Refresh an access token using a refresh token.
    ///
    /// PHP equivalent: `AbstractProvider::refreshToken($refreshToken)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidTokenResponse`] or transport errors on failure.
    pub async fn refresh_token(&self, refresh_token: &str) -> Result<OAuth2Token, Error> {
        if refresh_token.trim().is_empty() {
            return Err(Error::InvalidTokenResponse(
                "refresh token must not be empty".to_owned(),
            ));
        }

        let mut req = HttpRequest::post(&self.spec.token_url).header("Accept", "application/json");
        let mut form = vec![
            ("grant_type".to_owned(), "refresh_token".to_owned()),
            ("refresh_token".to_owned(), refresh_token.to_owned()),
        ];

        match self.spec.refresh_style {
            RefreshStyle::FormCredentials | RefreshStyle::FormPreserveRefreshToken => {
                form.push(("client_id".to_owned(), self.credentials.client_id().to_owned()));
                form.push((
                    "client_secret".to_owned(),
                    self.credentials.client_secret().to_owned(),
                ));
            }
            RefreshStyle::BasicAuthWithScopes => {
                let creds = Zeroizing::new(format!(
                    "{}:{}",
                    self.credentials.client_id(),
                    self.credentials.client_secret()
                ));
                let basic = Zeroizing::new(STANDARD.encode(creds.as_bytes()));
                req = req
                    .header("Authorization", format!("Basic {}", basic.as_str()))
                    .header("Cache-Control", "no-cache");
                form.push(("scope".to_owned(), self.scopes.join(&self.spec.scope_separator)));
            }
        }

        let resp = self.transport.send(req.form(form)).await?;
        resp.ensure_success()?;
        let mut body = parse_json_object(&resp.body).map_err(Error::InvalidTokenResponse)?;

        let access_token = take_secret_field(&mut body, "access_token");
        let new_refresh = take_secret_field(&mut body, "refresh_token").or_else(|| {
            matches!(self.spec.refresh_style, RefreshStyle::FormPreserveRefreshToken)
                .then(|| SecretString::new(refresh_token))
        });
        scrub_token_body(&mut body);
        let access_token = access_token.ok_or_else(|| {
            Error::InvalidTokenResponse("refresh response missing `access_token`".to_owned())
        })?;

        Ok(OAuth2Token {
            access_token,
            refresh_token: new_refresh,
            expires_in: parse_expires_in(&body),
            approved_scopes: parse_approved_scopes(&body, &self.spec.scope_separator),
        })
    }

    /// Map a raw userinfo JSON object into a [`MappedProfile`] without network I/O.
    ///
    /// PHP equivalent: `AbstractProvider::mapUserToObject(array $user)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidUserResponse`] if required fields (such as `id` or Twitch's
    /// `data[0]`) are missing.
    pub fn map_raw_user(&self, raw: Map<String, Value>) -> Result<MappedProfile, Error> {
        map_checked(&self.spec.user_mapper, raw)
    }

    async fn request_access_token(
        &self,
        code: &str,
        pkce_verifier: Option<&str>,
    ) -> Result<Map<String, Value>, Error> {
        let mut fields = vec![
            ("grant_type".to_owned(), "authorization_code".to_owned()),
            ("client_id".to_owned(), self.credentials.client_id().to_owned()),
            (
                "client_secret".to_owned(),
                self.credentials.client_secret().to_owned(),
            ),
            ("code".to_owned(), code.to_owned()),
            (
                "redirect_uri".to_owned(),
                self.credentials.redirect_uri().to_owned(),
            ),
        ];

        if let Some(verifier) = pkce_verifier {
            fields.push(("code_verifier".to_owned(), verifier.to_owned()));
        }

        // Mirror PHP `AbstractProvider::getTokenFields`: merge non-reserved custom parameters.
        for (k, v) in &self.parameters {
            check_not_reserved_param(k)?;
            set_field(&mut fields, k, v.clone());
        }

        let req = HttpRequest::post(&self.spec.token_url)
            .header("Accept", "application/json")
            .form(fields);

        let resp = self.transport.send(req).await?;
        resp.ensure_success()?;

        let mut body = parse_json_object(&resp.body).map_err(Error::InvalidTokenResponse)?;

        if matches!(self.spec.scope_style, ScopeStyle::SlackUserScope) {
            let authed_user = match body.remove("authed_user") {
                Some(Value::Object(user)) => Ok(user),
                _ => Err(Error::InvalidTokenResponse(
                    "Slack token response missing `authed_user` object".to_owned(),
                )),
            };
            // The bot-level `access_token` sits beside `authed_user`; wipe it too.
            scrub_token_body(&mut body);
            return authed_user;
        }

        Ok(body)
    }

    async fn fetch_raw_user(&self, access_token: &str) -> Result<Map<String, Value>, Error> {
        if let Some(fetcher) = &self.spec.user_fetcher {
            return (fetcher)(
                Arc::clone(&self.transport),
                self.credentials.clone(),
                self.scopes.clone(),
                access_token.to_owned(),
            )
            .await;
        }

        let req = HttpRequest::get(&self.spec.user_url)
            .header("Accept", "application/json")
            .header("Authorization", format!("Bearer {access_token}"));
        let resp = self.transport.send(req).await?;
        resp.ensure_success()?;
        parse_json_object(&resp.body).map_err(Error::InvalidUserResponse)
    }
}

/// Run a [`UserMapper`] and reject an empty or whitespace-only `id`.
///
/// Applications key accounts on `(driver, id)`; an empty identifier would make every such
/// response map to the same account.
pub(crate) fn map_checked(mapper: &UserMapper, raw: Map<String, Value>) -> Result<MappedProfile, Error> {
    let profile = mapper(raw)?;
    if profile.id.trim().is_empty() {
        return Err(Error::InvalidUserResponse(
            "user response has an empty identifier".to_owned(),
        ));
    }
    Ok(profile)
}

/// Insert or replace `key` in an ordered field list (PHP `array_merge` semantics for string keys).
fn set_field(fields: &mut Vec<(String, String)>, key: &str, value: String) {
    if let Some(slot) = fields.iter_mut().find(|(k, _)| k == key) {
        slot.1 = value;
    } else {
        fields.push((key.to_owned(), value));
    }
}

/// Parse a JSON object from an untrusted provider body.
///
/// The error string never quotes the input (see [`json_error_message`]), so tokens in a
/// malformed body cannot leak into errors or logs.
///
/// # Errors
///
/// Returns a sanitized description of the parse failure, or of a non-object top-level value.
pub(crate) fn parse_json_object(body: &[u8]) -> Result<Map<String, Value>, String> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err("expected a JSON object".to_owned()),
        Err(err) => Err(json_error_message(&err)),
    }
}

/// Remove a non-empty string field from a token response and wrap it as a [`SecretString`].
///
/// The removed `String` moves into the `SecretString`, so it is zeroized when dropped.
fn take_secret_field(body: &mut Map<String, Value>, key: &str) -> Option<SecretString> {
    match body.remove(key) {
        Some(Value::String(value)) if !value.is_empty() => Some(SecretString::new(value)),
        Some(Value::String(mut value)) => {
            value.zeroize();
            None
        }
        _ => None,
    }
}

/// Zeroize credential-bearing string fields left in a parsed token response (best effort).
fn scrub_token_body(body: &mut Map<String, Value>) {
    for key in ["access_token", "refresh_token", "id_token"] {
        if let Some(Value::String(value)) = body.get_mut(key) {
            value.zeroize();
        }
        body.remove(key);
    }
}

/// Parse an optional boolean verification claim (`true`/`false`, or the strings `"true"`/`"false"`
/// that some providers emit).
pub(crate) fn json_opt_bool(map: &Map<String, Value>, key: &str) -> Option<bool> {
    match map.get(key)? {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s == "true" => Some(true),
        Value::String(s) if s == "false" => Some(false),
        _ => None,
    }
}

/// Parse approved scopes from a token response body (`scope` string or array).
///
/// PHP equivalent: `SocialiteProviders\Manager\OAuth2\AbstractProvider::parseApprovedScopes()`.
///
/// ```
/// use laravel_rust_socialite_providers_core::parse_approved_scopes;
/// use serde_json::json;
///
/// let body = json!({"scope": "openid profile email"}).as_object().unwrap().clone();
/// assert_eq!(parse_approved_scopes(&body, " "), vec!["openid", "profile", "email"]);
/// ```
#[must_use]
pub fn parse_approved_scopes(body: &Map<String, Value>, scope_separator: &str) -> Vec<String> {
    match body.get("scope") {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        Some(Value::String(s)) if !s.is_empty() => s
            .split(scope_separator)
            .filter(|part| !part.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_expires_in(body: &Map<String, Value>) -> Option<u64> {
    let val = body.get("expires_in").or_else(|| body.get("expires"))?;
    if let Some(n) = val.as_u64() {
        Some(n)
    } else if let Some(s) = val.as_str() {
        s.parse::<u64>().ok()
    } else {
        None
    }
}

pub(crate) fn json_string(map: &Map<String, Value>, key: &str) -> Option<String> {
    match map.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub(crate) fn json_opt_str(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(Value::as_str).map(ToOwned::to_owned)
}

fn dedup_scopes(scopes: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(scopes.len());
    for scope in scopes {
        if !out.contains(&scope) {
            out.push(scope);
        }
    }
    out
}

fn default_oidc_user_mapper(raw: Map<String, Value>) -> Result<MappedProfile, Error> {
    let id = json_string(&raw, "sub")
        .or_else(|| json_string(&raw, "id"))
        .ok_or_else(|| Error::InvalidUserResponse("user response missing `sub` or `id`".to_owned()))?;
    let nickname = json_opt_str(&raw, "nickname")
        .or_else(|| json_opt_str(&raw, "preferred_username"))
        .or_else(|| json_opt_str(&raw, "login"))
        .or_else(|| json_opt_str(&raw, "username"));
    let name = json_opt_str(&raw, "name");
    let email = json_opt_str(&raw, "email");
    let email_verified = email.as_ref().and_then(|_| json_opt_bool(&raw, "email_verified"));
    let avatar = json_opt_str(&raw, "picture")
        .or_else(|| json_opt_str(&raw, "avatar_url"))
        .or_else(|| json_opt_str(&raw, "avatar"));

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
