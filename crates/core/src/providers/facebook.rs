//! Facebook OAuth 2.0 driver (`Laravel\Socialite\Two\FacebookProvider`).

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::http::{HttpRequest, HttpTransport, encode_form_body};
use crate::oauth2::{
    MappedProfile, OAuth2Provider, OAuth2Spec, RefreshStyle, ScopeStyle, json_opt_str, json_string,
    parse_json_object,
};
use crate::secret::hmac_sha256_hex;
use crate::validation::validate_path_segment;
use crate::{DriverConfig, Error, ProviderCredentials};

/// Default Facebook Graph API version matching `laravel/socialite` `v5.33.0`.
pub const DEFAULT_GRAPH_VERSION: &str = "v23.0";

/// Default user fields requested from Facebook's `/me` endpoint.
pub const DEFAULT_FIELDS: &[&str] = &[
    "name",
    "email",
    "gender",
    "verified",
    "link",
    "picture.width(1920)",
];

/// Builder for the Facebook OAuth 2.0 driver.
///
/// PHP equivalent: `Laravel\Socialite\Two\FacebookProvider`.
///
/// Automatically computes and sends `appsecret_proof` (`HMAC-SHA256(client_secret, access_token)`)
/// on Graph API `/me` requests whenever `client_secret` is non-empty.
///
/// ```
/// use laravel_rust_socialite_providers_core::ProviderCredentials;
/// use laravel_rust_socialite_providers_core::providers::FacebookProvider;
///
/// let creds = ProviderCredentials::new(
///     "fb-id",
///     "fb-secret",
///     "https://app.example.test/login/service/facebook/callback",
/// )
/// .unwrap();
/// let provider = FacebookProvider::new(creds).as_popup().build().unwrap();
/// assert_eq!(provider.get_scopes(), &["email"]);
/// ```
#[derive(Clone)]
pub struct FacebookProvider {
    credentials: ProviderCredentials,
    graph_version: String,
    fields: Vec<String>,
    popup: bool,
    re_request: bool,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl FacebookProvider {
    /// Start configuring a Facebook OAuth 2.0 driver.
    #[must_use]
    pub fn new(credentials: ProviderCredentials) -> Self {
        Self {
            credentials,
            graph_version: DEFAULT_GRAPH_VERSION.to_owned(),
            fields: DEFAULT_FIELDS.iter().map(|s| (*s).to_owned()).collect(),
            popup: false,
            re_request: false,
            transport: None,
        }
    }

    /// Override the Graph API version (PHP: `usingGraphVersion($version)`).
    #[must_use]
    pub fn graph_version(mut self, version: impl Into<String>) -> Self {
        self.graph_version = version.into();
        self
    }

    /// Override the user fields requested from `/me` (PHP: `fields(array $fields)`).
    #[must_use]
    pub fn fields<I, S>(mut self, fields: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.fields = fields.into_iter().map(Into::into).collect();
        self
    }

    /// Display the login dialog in a popup window (`display=popup`, PHP: `asPopup()`).
    #[must_use]
    pub const fn as_popup(mut self) -> Self {
        self.popup = true;
        self
    }

    /// Re-request previously declined permissions (`auth_type=rerequest`, PHP: `reRequest()`).
    #[must_use]
    pub const fn re_request(mut self) -> Self {
        self.re_request = true;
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
        let creds = config.credentials("facebook")?;
        let mut builder = Self::new(creds).with_transport(transport);
        if let Some(version) = config.option("graph_version") {
            builder = builder.graph_version(version);
        }
        if config.option_bool("as_popup").unwrap_or(false) {
            builder = builder.as_popup();
        }
        if config.option_bool("re_request").unwrap_or(false) {
            builder = builder.re_request();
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
    /// Returns [`Error::InvalidUrl`] if `graph_version` is not a safe URL path segment.
    pub fn build(self) -> Result<OAuth2Provider, Error> {
        let version = validate_path_segment(&self.graph_version, "graph_version")?.to_owned();
        let auth_url = format!("https://www.facebook.com/{version}/dialog/oauth");
        let token_url = format!("https://graph.facebook.com/{version}/oauth/access_token");
        let user_base = format!("https://graph.facebook.com/{version}/me");

        let mut fixed_auth_params = Vec::new();
        if self.popup {
            fixed_auth_params.push(("display".to_owned(), "popup".to_owned()));
        }
        if self.re_request {
            fixed_auth_params.push(("auth_type".to_owned(), "rerequest".to_owned()));
        }

        let fields_joined = self.fields.join(",");
        let fetcher_base = user_base.clone();

        let spec = OAuth2Spec {
            name: "facebook".to_owned(),
            auth_url,
            token_url,
            user_url: user_base,
            default_scopes: vec!["email".to_owned()],
            scope_separator: ",".to_owned(),
            default_pkce: false,
            scope_style: ScopeStyle::Standard,
            fixed_auth_params,
            refresh_style: RefreshStyle::FormCredentials,
            user_fetcher: Some(Arc::new(move |transport, creds, _scopes, token| {
                let fetcher_base = fetcher_base.clone();
                let fields_joined = fields_joined.clone();
                Box::pin(async move {
                    let token = zeroize::Zeroizing::new(token);
                    let mut params = vec![
                        ("access_token".to_owned(), token.as_str().to_owned()),
                        ("fields".to_owned(), fields_joined),
                    ];
                    if !creds.client_secret().is_empty() {
                        params.push((
                            "appsecret_proof".to_owned(),
                            hmac_sha256_hex(creds.client_secret(), token.as_str()),
                        ));
                    }
                    let url = format!("{fetcher_base}?{}", encode_form_body(&params));
                    let req = HttpRequest::get(url).header("Accept", "application/json");
                    let resp = transport.send(req).await?;
                    resp.ensure_success()?;
                    parse_json_object(&resp.body).map_err(Error::InvalidUserResponse)
                })
            })),
            user_mapper: Arc::new(map_facebook_user),
        };

        match self.transport {
            Some(t) => Ok(OAuth2Provider::with_transport_inner(self.credentials, spec, t)),
            None => OAuth2Provider::new(self.credentials, spec),
        }
    }
}

pub(crate) fn map_facebook_user(raw: Map<String, Value>) -> Result<MappedProfile, Error> {
    let id = json_string(&raw, "id")
        .ok_or_else(|| Error::InvalidUserResponse("Facebook user missing `id`".to_owned()))?;
    let name = json_opt_str(&raw, "name");
    let email = json_opt_str(&raw, "email");
    let avatar = raw
        .get("picture")
        .and_then(Value::as_object)
        .and_then(|p| p.get("data"))
        .and_then(Value::as_object)
        .and_then(|d| json_opt_str(d, "url"));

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
