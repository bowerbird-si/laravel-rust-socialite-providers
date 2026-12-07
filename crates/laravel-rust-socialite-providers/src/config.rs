//! Laravel for Rust `Section` configuration for social login drivers.
//!
//! Reads BookStack-compatible and standard Laravel environment variables (`APP_URL`,
//! `<DRIVER>_APP_ID` / `<DRIVER>_CLIENT_ID`, `<DRIVER>_APP_SECRET` / `<DRIVER>_CLIENT_SECRET`,
//! `<DRIVER>_REDIRECT_URI`, plus driver-specific keys such as `GOOGLE_SELECT_ACCOUNT`,
//! `AZURE_TENANT`, `OKTA_BASE_URL`, `OKTA_AUTH_SERVER_ID`, and `GITLAB_BASE_URI`).

use std::collections::BTreeMap;

use laravel::config::{Env, Section};
use laravel_rust_socialite_providers_core::{DriverConfig, Error, HttpTransport, SocialiteManager};
use zeroize::Zeroizing;

/// Application configuration for social authentication drivers.
///
/// PHP equivalent: social driver entries under `config/services.php` (including BookStack's
/// `app/Config/services.php`).
///
/// ```
/// use laravel::config::Env;
/// use laravel_rust_socialite_providers::{DriverConfig, SocialiteConfig};
///
/// let mut config = SocialiteConfig::from_env(&Env::default());
/// config.set_driver(
///     "github",
///     DriverConfig::new(
///         "gh-id",
///         "gh-secret",
///         "https://app.example.test/login/service/github/callback",
///     ),
/// );
/// assert!(config.driver("github").is_some());
/// ```
#[derive(Clone, Debug, Section)]
#[non_exhaustive]
pub struct SocialiteConfig {
    /// Base application URL (`APP_URL`) used to derive default callback URLs
    /// (`{callback_base_url}/login/service/{driver}/callback`) when a driver does not set an
    /// explicit `*_REDIRECT_URI`.
    #[env("APP_URL", default = "")]
    pub callback_base_url: String,

    /// Configured drivers keyed by lowercase driver name (`google`, `github`, `slack`,
    /// `slack-openid`, `facebook`, `twitter`, `azure`, `okta`, `gitlab`, `twitch`, `discord`, or
    /// any custom driver).
    #[env(with = drivers_from_env, default = BTreeMap::new())]
    pub drivers: BTreeMap<String, DriverConfig>,
}

impl SocialiteConfig {
    /// Insert or replace a driver's [`DriverConfig`] (name normalized to lowercase).
    pub fn set_driver(&mut self, name: impl AsRef<str>, config: DriverConfig) -> &mut Self {
        let key = name.as_ref().trim().to_ascii_lowercase();
        self.drivers.insert(key, config);
        self
    }

    /// Look up a configured driver by name (case-insensitive).
    #[must_use]
    pub fn driver(&self, name: &str) -> Option<&DriverConfig> {
        let key = name.trim().to_ascii_lowercase();
        self.drivers.get(&key)
    }

    /// Build a [`SocialiteManager`] populated with every driver in this configuration.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Transport`] if the default HTTP transport cannot be initialized.
    pub fn build_manager(&self) -> Result<SocialiteManager, Error> {
        let manager = SocialiteManager::new()?;
        self.apply_to(&manager);
        Ok(manager)
    }

    /// Build a [`SocialiteManager`] with an explicit [`HttpTransport`].
    #[must_use]
    pub fn build_manager_with_transport(
        &self,
        transport: std::sync::Arc<dyn HttpTransport>,
    ) -> SocialiteManager {
        let manager = SocialiteManager::with_transport(transport);
        self.apply_to(&manager);
        manager
    }

    /// Apply every configured driver entry in `self` to an existing [`SocialiteManager`].
    pub fn apply_to(&self, manager: &SocialiteManager) {
        for (name, cfg) in &self.drivers {
            manager.configure(name, cfg.clone());
        }
    }
}

struct EnvDriverSpec<'a> {
    name: &'a str,
    prefix: &'a str,
    extra: &'a [(&'a str, &'a str)],
}

const ENV_DRIVERS: &[EnvDriverSpec<'static>] = &[
    EnvDriverSpec {
        name: "google",
        prefix: "GOOGLE",
        extra: &[("select_account", "GOOGLE_SELECT_ACCOUNT"), ("hd", "GOOGLE_HD")],
    },
    EnvDriverSpec {
        name: "github",
        prefix: "GITHUB",
        extra: &[],
    },
    EnvDriverSpec {
        name: "slack",
        prefix: "SLACK",
        extra: &[("as_bot_user", "SLACK_AS_BOT_USER")],
    },
    EnvDriverSpec {
        name: "slack-openid",
        prefix: "SLACK_OPENID",
        extra: &[],
    },
    EnvDriverSpec {
        name: "facebook",
        prefix: "FACEBOOK",
        extra: &[
            ("graph_version", "FACEBOOK_GRAPH_VERSION"),
            ("as_popup", "FACEBOOK_AS_POPUP"),
            ("re_request", "FACEBOOK_RE_REQUEST"),
        ],
    },
    EnvDriverSpec {
        name: "twitter",
        prefix: "TWITTER",
        extra: &[("scope", "TWITTER_SCOPE")],
    },
    EnvDriverSpec {
        name: "azure",
        prefix: "AZURE",
        extra: &[("tenant", "AZURE_TENANT"), ("graph_url", "AZURE_GRAPH_URL")],
    },
    EnvDriverSpec {
        name: "okta",
        prefix: "OKTA",
        extra: &[
            ("base_url", "OKTA_BASE_URL"),
            ("auth_server_id", "OKTA_AUTH_SERVER_ID"),
        ],
    },
    EnvDriverSpec {
        name: "gitlab",
        prefix: "GITLAB",
        extra: &[("instance_uri", "GITLAB_BASE_URI")],
    },
    EnvDriverSpec {
        name: "twitch",
        prefix: "TWITCH",
        extra: &[],
    },
    EnvDriverSpec {
        name: "discord",
        prefix: "DISCORD",
        extra: &[
            ("with_consent", "DISCORD_WITH_CONSENT"),
            ("allow_gif_avatars", "DISCORD_ALLOW_GIF_AVATARS"),
            ("avatar_default_extension", "DISCORD_AVATAR_DEFAULT_EXTENSION"),
        ],
    },
];

fn env_non_empty(env: &Env, key: &str) -> Option<String> {
    // The raw value may be a client secret; wipe this intermediate copy when it goes out of scope.
    let val = Zeroizing::new(env.get::<String>(key)?);
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("false") {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn env_raw_non_empty(env: &Env, key: &str) -> Option<String> {
    let val = env.get::<String>(key)?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn drivers_from_env(env: &Env) -> Option<BTreeMap<String, DriverConfig>> {
    let app_url = env_non_empty(env, "APP_URL");
    let mut drivers = BTreeMap::new();

    for spec in ENV_DRIVERS {
        let id = env_non_empty(env, &format!("{}_APP_ID", spec.prefix))
            .or_else(|| env_non_empty(env, &format!("{}_CLIENT_ID", spec.prefix)));
        let secret = env_non_empty(env, &format!("{}_APP_SECRET", spec.prefix))
            .or_else(|| env_non_empty(env, &format!("{}_CLIENT_SECRET", spec.prefix)));

        let (Some(client_id), Some(client_secret)) = (id, secret) else {
            continue;
        };

        let redirect_uri = env_non_empty(env, &format!("{}_REDIRECT_URI", spec.prefix)).or_else(|| {
            app_url.as_ref().map(|base| {
                format!(
                    "{}/login/service/{}/callback",
                    base.trim_end_matches('/'),
                    spec.name
                )
            })
        });

        let Some(redirect_uri) = redirect_uri else {
            continue;
        };

        let mut cfg = DriverConfig::new(client_id, client_secret, redirect_uri);
        for &(opt_key, env_key) in spec.extra {
            if let Some(val) = env_raw_non_empty(env, env_key) {
                // Skip BookStack's `false` sentinel for non-boolean string options like AZURE_TENANT.
                let is_bool_key = matches!(
                    opt_key,
                    "select_account"
                        | "as_bot_user"
                        | "as_popup"
                        | "re_request"
                        | "with_consent"
                        | "allow_gif_avatars"
                );
                if is_bool_key || !val.eq_ignore_ascii_case("false") {
                    cfg = cfg.with_option(opt_key, val);
                }
            }
        }
        drivers.insert(spec.name.to_owned(), cfg);
    }

    Some(drivers)
}
