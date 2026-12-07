//! GitLab OAuth 2.0 driver (`SocialiteProviders\GitLab\Provider` from
//! `socialiteproviders/gitlab`).

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::http::HttpTransport;
use crate::oauth2::{
    MappedProfile, OAuth2Provider, OAuth2Spec, RefreshStyle, ScopeStyle, json_opt_str, json_string,
};
use crate::validation::validate_base_url;
use crate::{DriverConfig, Error, ProviderCredentials};

/// Default GitLab instance URI.
pub const DEFAULT_INSTANCE_URI: &str = "https://gitlab.com/";

/// Builder for the GitLab OAuth 2.0 driver (cloud or self-hosted).
///
/// PHP equivalent: `SocialiteProviders\GitLab\Provider`.
///
/// Validates `instance_uri` (`GITLAB_BASE_URI`) as a strict `https://` URL without userinfo,
/// query, fragment, or path traversal, and normalizes trailing slashes.
///
/// ```
/// use laravel_rust_socialite_providers_core::ProviderCredentials;
/// use laravel_rust_socialite_providers_core::providers::GitlabProvider;
///
/// let creds = ProviderCredentials::new(
///     "gl-id",
///     "gl-secret",
///     "https://app.example.test/login/service/gitlab/callback",
/// )
/// .unwrap();
/// let provider = GitlabProvider::new(creds)
///     .instance_uri("https://git.internal.example.test")
///     .build()
///     .unwrap();
/// assert_eq!(
///     provider.token_url(),
///     "https://git.internal.example.test/oauth/token"
/// );
/// ```
#[derive(Clone)]
pub struct GitlabProvider {
    credentials: ProviderCredentials,
    instance_uri: String,
    allow_http: bool,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl GitlabProvider {
    /// Start configuring a GitLab OAuth 2.0 driver (defaults to `https://gitlab.com/`).
    #[must_use]
    pub fn new(credentials: ProviderCredentials) -> Self {
        Self {
            credentials,
            instance_uri: DEFAULT_INSTANCE_URI.to_owned(),
            allow_http: false,
            transport: None,
        }
    }

    /// Set a self-hosted GitLab instance base URI (`instance_uri` / `GITLAB_BASE_URI`).
    #[must_use]
    pub fn instance_uri(mut self, uri: impl Into<String>) -> Self {
        self.instance_uri = uri.into();
        self
    }

    /// Permit `http://` for `instance_uri`. **Testing only**; the default transport still refuses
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

    /// Build from a [`DriverConfig`] and shared transport.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] or [`Error::InvalidUrl`] on invalid configuration.
    pub fn from_config(
        config: &DriverConfig,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<OAuth2Provider, Error> {
        let creds = config.credentials("gitlab")?;
        let mut builder = Self::new(creds).with_transport(transport);
        if let Some(uri) = config.option("instance_uri").or_else(|| config.option("host")) {
            builder = builder.instance_uri(uri);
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
    /// Returns [`Error::InvalidUrl`] if `instance_uri` fails HTTPS validation.
    pub fn build(self) -> Result<OAuth2Provider, Error> {
        let parsed = validate_base_url(&self.instance_uri, "instance_uri", self.allow_http)?;
        let base = format!("{}/", parsed.as_str().trim_end_matches('/'));

        let spec = OAuth2Spec {
            name: "gitlab".to_owned(),
            auth_url: format!("{base}oauth/authorize"),
            token_url: format!("{base}oauth/token"),
            user_url: format!("{base}api/v4/user"),
            default_scopes: vec!["read_user".to_owned()],
            scope_separator: " ".to_owned(),
            default_pkce: true,
            scope_style: ScopeStyle::Standard,
            fixed_auth_params: Vec::new(),
            refresh_style: RefreshStyle::FormCredentials,
            user_fetcher: None,
            user_mapper: Arc::new(map_gitlab_user),
        };

        match self.transport {
            Some(t) => Ok(OAuth2Provider::with_transport_inner(self.credentials, spec, t)),
            None => OAuth2Provider::new(self.credentials, spec),
        }
    }
}

pub(crate) fn map_gitlab_user(raw: Map<String, Value>) -> Result<MappedProfile, Error> {
    let id = json_string(&raw, "id")
        .ok_or_else(|| Error::InvalidUserResponse("GitLab user missing `id`".to_owned()))?;
    let nickname = json_opt_str(&raw, "username");
    let name = json_opt_str(&raw, "name");
    let email = json_opt_str(&raw, "email");
    let avatar = json_opt_str(&raw, "avatar_url");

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
