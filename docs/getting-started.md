# Getting started

Install `laravel-rust-socialite-providers`, register the service provider or build a standalone `SocialiteManager`, and start an OAuth 2.0 or OAuth 1.0a login flow.

## Installation

Add the crate to your `Cargo.toml`:

```toml
[dependencies]
laravel-rust-socialite-providers = "0.1"
```

If you do not use Laravel for Rust, depend on the framework-free core crate instead:

```toml
[dependencies]
laravel-rust-socialite-providers-core = "0.1"
```

## Laravel for Rust setup

Register `SocialiteServiceProvider` in your application builder and configure drivers through environment variables or `with_config`:

```rust
use laravel::Application;
use laravel_rust_socialite_providers::{DriverConfig, SocialiteConfig, SocialiteServiceProvider};

let _app = Application::configure()
    .with_providers(|providers| {
        providers.add(SocialiteServiceProvider::new());
    })
    .with_config(|config, _| {
        config.section_mut::<SocialiteConfig>().set_driver(
            "google",
            DriverConfig::new(
                "google-client-id",
                "google-client-secret",
                "https://app.example.test/login/service/google/callback",
            )
            .with_option("select_account", "true"),
        );
    });
```

Inject `SocialiteManager` in a route handler with `laravel::container::Inject<SocialiteManager>`.

## Environment variables

`SocialiteConfig` reads BookStack-compatible (`<DRIVER>_APP_ID` / `<DRIVER>_APP_SECRET`) and standard (`<DRIVER>_CLIENT_ID` / `<DRIVER>_CLIENT_SECRET`) environment variables. When `<DRIVER>_REDIRECT_URI` is unset and `APP_URL` is present, the callback defaults to `{APP_URL}/login/service/{driver}/callback`.

| Driver | Credentials | Driver-specific variables |
| --- | --- | --- |
| `google` | `GOOGLE_APP_ID`, `GOOGLE_APP_SECRET` | `GOOGLE_SELECT_ACCOUNT`, `GOOGLE_HD` |
| `github` | `GITHUB_APP_ID`, `GITHUB_APP_SECRET` | — |
| `slack` | `SLACK_APP_ID`, `SLACK_APP_SECRET` | `SLACK_AS_BOT_USER` |
| `slack-openid` | `SLACK_OPENID_APP_ID`, `SLACK_OPENID_APP_SECRET` | — |
| `facebook` | `FACEBOOK_APP_ID`, `FACEBOOK_APP_SECRET` | `FACEBOOK_GRAPH_VERSION`, `FACEBOOK_AS_POPUP`, `FACEBOOK_RE_REQUEST` |
| `azure` | `AZURE_APP_ID`, `AZURE_APP_SECRET` | `AZURE_TENANT`, `AZURE_GRAPH_URL` |
| `okta` | `OKTA_APP_ID`, `OKTA_APP_SECRET` | `OKTA_BASE_URL`, `OKTA_AUTH_SERVER_ID` |
| `gitlab` | `GITLAB_APP_ID`, `GITLAB_APP_SECRET` | `GITLAB_BASE_URI` |
| `twitch` | `TWITCH_APP_ID`, `TWITCH_APP_SECRET` | — |
| `discord` | `DISCORD_APP_ID`, `DISCORD_APP_SECRET` | `DISCORD_WITH_CONSENT`, `DISCORD_ALLOW_GIF_AVATARS`, `DISCORD_AVATAR_DEFAULT_EXTENSION` |
| `twitter` | `TWITTER_APP_ID`, `TWITTER_APP_SECRET` | `TWITTER_SCOPE` |

## Minimal standalone example

```rust
use laravel_rust_socialite_providers::{
    DriverConfig, Error, OAuth2Provider, OAuth2Spec, SocialDriver, SocialiteManager,
};

fn main() -> Result<(), Error> {
    let manager = SocialiteManager::new()?;
    manager.configure(
        "google",
        DriverConfig::new(
            "google-client-id",
            "google-client-secret",
            "https://app.example.test/login/service/google/callback",
        )
        .with_option("select_account", "true"),
    );

    let google = manager.oauth2("google")?;
    let auth = google.authorization_request()?;
    println!("Redirect user to: {}", auth.url);
    // Store auth.state and auth.pkce_verifier in the session before redirecting.
    // On callback, remove both from the session, then call
    // google.exchange_code(code, callback_state, stored_state, stored_verifier).await.
    // The quick start example runs the whole flow.
    Ok(())
}
```

## Registering custom drivers

Register custom OAuth 2.0 or OAuth 1.0a drivers with `SocialiteManager::extend` (or `SocialiteServiceProvider::extend` before boot):

```rust
use laravel_rust_socialite_providers::{
    DriverConfig, OAuth2Provider, OAuth2Spec, SocialDriver, SocialiteManager,
};

let manager = SocialiteManager::new()?;
manager.extend("acme", |cfg, transport| {
    let creds = cfg.credentials("acme")?;
    let spec = OAuth2Spec::standard(
        "acme",
        "https://idp.acme.test/oauth/authorize",
        "https://idp.acme.test/oauth/token",
        "https://idp.acme.test/oauth/userinfo",
    );
    Ok(SocialDriver::OAuth2(OAuth2Provider::with_transport_inner(
        creds, spec, transport,
    )))
});
```

## Error handling

Every fallible operation returns `laravel_rust_socialite_providers::Error`:

- `Error::UnknownDriver` / `Error::DriverNotConfigured`: driver name is unregistered or missing credentials.
- `Error::InvalidConfig` / `Error::InvalidUrl`: malformed credentials, non-HTTPS custom base URL, or unsafe tenant/segment.
- `Error::ReservedParameter`: caller tried to pass a protocol parameter such as `state` or `redirect_uri` through `with_params`.
- `Error::StateMismatch` / `Error::MissingPkceVerifier` / `Error::InvalidPkceVerifier` / `Error::MissingOAuth1Verifier` / `Error::CallbackNotConfirmed`: callback validation failed; abort the login and prompt the user to retry.
- `Error::HttpStatus` / `Error::Transport` / `Error::ResponseTooLarge` / `Error::InvalidTokenResponse` / `Error::InvalidUserResponse`: upstream provider failure.

## Next

- [Migrating from PHP](migrating-from-php.md) for side-by-side PHP equivalents and intentional differences.
- [Security](security.md) for trust boundaries, transport limits, and caller obligations.
