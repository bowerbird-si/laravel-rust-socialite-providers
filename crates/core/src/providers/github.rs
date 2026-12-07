//! GitHub OAuth 2.0 driver (`Laravel\Socialite\Two\GithubProvider`).

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::http::{HttpRequest, HttpTransport};
use crate::oauth2::{
    MappedProfile, OAuth2Provider, OAuth2Spec, RefreshStyle, ScopeStyle, json_opt_str, json_string,
};
use crate::{DriverConfig, Error, ProviderCredentials};

/// GitHub OAuth 2.0 authorization endpoint.
pub const AUTH_URL: &str = "https://github.com/login/oauth/authorize";
/// GitHub OAuth 2.0 token endpoint.
pub const TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
/// GitHub REST user endpoint.
pub const USER_URL: &str = "https://api.github.com/user";
/// GitHub REST user emails fallback endpoint.
pub const USER_EMAILS_URL: &str = "https://api.github.com/user/emails";

/// Builder for the GitHub OAuth 2.0 driver.
///
/// PHP equivalent: `Laravel\Socialite\Two\GithubProvider`.
///
/// When `user:email` is included in the requested scopes and `/user` returns a null/missing
/// `email`, the driver queries `/user/emails` and selects the primary verified email address.
///
/// ```
/// use laravel_rust_socialite_providers_core::ProviderCredentials;
/// use laravel_rust_socialite_providers_core::providers::GithubProvider;
///
/// let creds = ProviderCredentials::new(
///     "gh-id",
///     "gh-secret",
///     "https://app.example.test/login/service/github/callback",
/// )
/// .unwrap();
/// let provider = GithubProvider::new(creds).build().unwrap();
/// assert_eq!(provider.get_scopes(), &["user:email"]);
/// ```
#[derive(Clone)]
pub struct GithubProvider {
    credentials: ProviderCredentials,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl GithubProvider {
    /// Start configuring a GitHub OAuth 2.0 driver.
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
        let creds = config.credentials("github")?;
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
            name: "github".to_owned(),
            auth_url: AUTH_URL.to_owned(),
            token_url: TOKEN_URL.to_owned(),
            user_url: USER_URL.to_owned(),
            default_scopes: vec!["user:email".to_owned()],
            scope_separator: ",".to_owned(),
            default_pkce: true,
            scope_style: ScopeStyle::Standard,
            fixed_auth_params: Vec::new(),
            refresh_style: RefreshStyle::FormCredentials,
            user_fetcher: Some(Arc::new(|transport, _creds, scopes, token| {
                Box::pin(async move {
                    let req = github_get(USER_URL, &token);
                    let resp = transport.send(req).await?;
                    resp.ensure_success()?;
                    let mut user: Map<String, Value> = serde_json::from_slice(&resp.body)
                        .map_err(|err| Error::InvalidUserResponse(err.to_string()))?;

                    let has_email = user
                        .get("email")
                        .and_then(Value::as_str)
                        .is_some_and(|e| !e.is_empty());

                    if !has_email
                        && scopes.iter().any(|s| s == "user:email")
                        && let Some(primary) = fetch_primary_verified_email(&transport, &token).await
                    {
                        user.insert("email".to_owned(), Value::String(primary));
                    }

                    Ok(user)
                })
            })),
            user_mapper: Arc::new(map_github_user),
        };

        match self.transport {
            Some(t) => Ok(OAuth2Provider::with_transport_inner(self.credentials, spec, t)),
            None => OAuth2Provider::new(self.credentials, spec),
        }
    }
}

fn github_get(url: &str, token: &str) -> HttpRequest {
    HttpRequest::get(url)
        .header("Accept", "application/vnd.github.v3+json")
        .header("Authorization", format!("token {token}"))
        .header(
            "User-Agent",
            concat!("laravel-rust-socialite-providers/", env!("CARGO_PKG_VERSION")),
        )
}

async fn fetch_primary_verified_email(transport: &Arc<dyn HttpTransport>, token: &str) -> Option<String> {
    let resp = transport.send(github_get(USER_EMAILS_URL, token)).await.ok()?;
    if resp.ensure_success().is_err() {
        return None;
    }
    let emails: Vec<Value> = serde_json::from_slice(&resp.body).ok()?;
    for entry in emails {
        let primary = entry.get("primary").and_then(Value::as_bool).unwrap_or(false);
        let verified = entry.get("verified").and_then(Value::as_bool).unwrap_or(false);
        if primary
            && verified
            && let Some(email) = entry.get("email").and_then(Value::as_str)
            && !email.is_empty()
        {
            return Some(email.to_owned());
        }
    }
    None
}

pub(crate) fn map_github_user(raw: Map<String, Value>) -> Result<MappedProfile, Error> {
    let id = json_string(&raw, "id")
        .ok_or_else(|| Error::InvalidUserResponse("GitHub user missing `id`".to_owned()))?;
    let nickname = json_opt_str(&raw, "login");
    let name = json_opt_str(&raw, "name");
    let email = json_opt_str(&raw, "email");
    let avatar = json_opt_str(&raw, "avatar_url");

    Ok(MappedProfile {
        id,
        nickname,
        name,
        email,
        avatar,
        raw,
    })
}
