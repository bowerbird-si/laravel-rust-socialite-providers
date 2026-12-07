//! Discord OAuth 2.0 driver (`SocialiteProviders\Discord\Provider` from
//! `socialiteproviders/discord`).

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::http::HttpTransport;
use crate::oauth2::{
    MappedProfile, OAuth2Provider, OAuth2Spec, RefreshStyle, ScopeStyle, json_opt_bool, json_opt_str,
    json_string,
};
use crate::validation::{validate_extension, validate_path_segment};
use crate::{DriverConfig, Error, ProviderCredentials};

/// Discord OAuth 2.0 authorization endpoint.
pub const AUTH_URL: &str = "https://discord.com/api/oauth2/authorize";
/// Discord OAuth 2.0 token endpoint.
pub const TOKEN_URL: &str = "https://discord.com/api/oauth2/token";
/// Discord current user endpoint.
pub const USER_URL: &str = "https://discord.com/api/users/@me";
/// Default avatar extension matching `socialiteproviders/discord` 4.2.0.
pub const DEFAULT_AVATAR_EXTENSION: &str = "jpg";

/// Builder for the Discord OAuth 2.0 driver.
///
/// PHP equivalent: `SocialiteProviders\Discord\Provider`.
///
/// Sends `prompt=none` by default unless [`Self::with_consent`] is called, formats CDN avatar URLs
/// with animated `gif` detection when `allow_gif_avatars` is enabled, and validates avatar hash
/// and user ID path segments before URL construction.
///
/// ```
/// use laravel_rust_socialite_providers_core::ProviderCredentials;
/// use laravel_rust_socialite_providers_core::providers::DiscordProvider;
///
/// let creds = ProviderCredentials::new(
///     "discord-id",
///     "discord-secret",
///     "https://app.example.test/login/service/discord/callback",
/// )
/// .unwrap();
/// let provider = DiscordProvider::new(creds).with_consent().build().unwrap();
/// assert_eq!(provider.get_scopes(), &["identify", "email"]);
/// ```
#[derive(Clone)]
pub struct DiscordProvider {
    credentials: ProviderCredentials,
    consent: bool,
    allow_gif_avatars: bool,
    avatar_default_extension: String,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl DiscordProvider {
    /// Start configuring a Discord OAuth 2.0 driver.
    #[must_use]
    pub fn new(credentials: ProviderCredentials) -> Self {
        Self {
            credentials,
            consent: false,
            allow_gif_avatars: true,
            avatar_default_extension: DEFAULT_AVATAR_EXTENSION.to_owned(),
            transport: None,
        }
    }

    /// Always prompt the user for consent (omits `prompt=none`, PHP: `withConsent()`).
    #[must_use]
    pub const fn with_consent(mut self) -> Self {
        self.consent = true;
        self
    }

    /// Enable or disable `.gif` extension for animated (`a_*`) Discord avatars.
    #[must_use]
    pub const fn allow_gif_avatars(mut self, allow: bool) -> Self {
        self.allow_gif_avatars = allow;
        self
    }

    /// Set the default image extension for static Discord avatars (defaults to `"jpg"`).
    #[must_use]
    pub fn avatar_default_extension(mut self, ext: impl Into<String>) -> Self {
        self.avatar_default_extension = ext.into();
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
        let creds = config.credentials("discord")?;
        let mut builder = Self::new(creds).with_transport(transport);
        if config.option_bool("with_consent").unwrap_or(false) {
            builder = builder.with_consent();
        }
        if let Some(allow_gif) = config.option_bool("allow_gif_avatars") {
            builder = builder.allow_gif_avatars(allow_gif);
        }
        if let Some(ext) = config.option("avatar_default_extension") {
            builder = builder.avatar_default_extension(ext);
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
    /// Returns [`Error::InvalidConfig`] if `avatar_default_extension` is not safe ASCII
    /// alphanumeric.
    pub fn build(self) -> Result<OAuth2Provider, Error> {
        let default_ext =
            validate_extension(&self.avatar_default_extension, "avatar_default_extension")?.to_owned();
        let allow_gif = self.allow_gif_avatars;

        let mut fixed_auth_params = Vec::new();
        if !self.consent {
            fixed_auth_params.push(("prompt".to_owned(), "none".to_owned()));
        }

        let spec = OAuth2Spec {
            name: "discord".to_owned(),
            auth_url: AUTH_URL.to_owned(),
            token_url: TOKEN_URL.to_owned(),
            user_url: USER_URL.to_owned(),
            default_scopes: vec!["identify".to_owned(), "email".to_owned()],
            scope_separator: " ".to_owned(),
            default_pkce: true,
            scope_style: ScopeStyle::Standard,
            fixed_auth_params,
            refresh_style: RefreshStyle::FormCredentials,
            user_fetcher: None,
            user_mapper: Arc::new(move |raw| map_discord_user(raw, allow_gif, &default_ext)),
        };

        match self.transport {
            Some(t) => Ok(OAuth2Provider::with_transport_inner(self.credentials, spec, t)),
            None => OAuth2Provider::new(self.credentials, spec),
        }
    }
}

pub(crate) fn map_discord_user(
    raw: Map<String, Value>,
    allow_gif_avatars: bool,
    default_ext: &str,
) -> Result<MappedProfile, Error> {
    let id = json_string(&raw, "id")
        .ok_or_else(|| Error::InvalidUserResponse("Discord user missing `id`".to_owned()))?;
    let username = json_opt_str(&raw, "username");
    let discriminator = json_opt_str(&raw, "discriminator");

    let nickname = username.as_ref().map(|u| match discriminator.as_deref() {
        Some(disc) if !disc.is_empty() && disc != "0" => format!("{u}#{disc}"),
        _ => u.clone(),
    });

    let email = json_opt_str(&raw, "email");
    // Discord reports whether the account's email is verified in the `verified` field.
    let email_verified = email.as_ref().and_then(|_| json_opt_bool(&raw, "verified"));
    let avatar = format_discord_avatar(
        &id,
        json_opt_str(&raw, "avatar").as_deref(),
        allow_gif_avatars,
        default_ext,
    )?;

    Ok(MappedProfile {
        id,
        nickname,
        name: username,
        email,
        email_verified,
        avatar,
        raw,
    })
}

fn format_discord_avatar(
    id: &str,
    avatar_hash: Option<&str>,
    allow_gif_avatars: bool,
    default_ext: &str,
) -> Result<Option<String>, Error> {
    let Some(hash) = avatar_hash.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let safe_id = validate_path_segment(id, "discord.id")?;
    let safe_hash = validate_path_segment(hash, "discord.avatar")?;
    let is_gif = safe_hash.find("a_").is_some_and(|idx| safe_hash.len() > idx + 2);
    let ext = if allow_gif_avatars && is_gif {
        "gif"
    } else {
        default_ext
    };
    Ok(Some(format!(
        "https://cdn.discordapp.com/avatars/{safe_id}/{safe_hash}.{ext}"
    )))
}
