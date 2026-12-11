# Getting started

Install `laravel-rust-socialite-providers`, configure drivers via env vars or `SocialiteConfig`, and start an OAuth 2.0 or OAuth 1.0a login flow.

## Choose a crate

| Crate | Framework dependency | Use when |
| --- | --- | --- |
| `laravel-rust-socialite-providers` | `laravel-rust` 0.3 | Wiring social login into a Laravel for Rust app with `SocialiteServiceProvider` and `SocialiteConfig`. |
| `laravel-rust-socialite-providers-core` | none | Embedding OAuth 2.0 / OAuth 1.0a drivers and `SocialiteManager` in a standalone Rust service. |

Both crates enforce `#![forbid(unsafe_code)]`, use pure-Rust `rustls` + `ring` (no OpenSSL), and match PHP 8.4 fixtures across 50 conformance cases.

## Installation

Add the Laravel adapter from crates.io:

```sh
cargo add laravel-rust-socialite-providers
```

Or add it to `Cargo.toml`:

```toml
[dependencies]
laravel-rust-socialite-providers = "0.2"
```

If you do not use Laravel for Rust, depend on the framework-free core crate instead:

```toml
[dependencies]
laravel-rust-socialite-providers-core = "0.2"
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

Inject `SocialiteManager` in a route handler with `laravel::container::Inject<SocialiteManager>` or resolve it via `laravel::resolve::<SocialiteManager>().await`.

## Environment variables

`SocialiteConfig` reads BookStack-compatible (`<DRIVER>_APP_ID` / `<DRIVER>_APP_SECRET`) and standard (`<DRIVER>_CLIENT_ID` / `<DRIVER>_CLIENT_SECRET`) environment variables (ignoring `"false"` sentinels). When `<DRIVER>_REDIRECT_URI` is unset and `APP_URL` is present, the callback defaults to `{APP_URL}/login/service/{driver}/callback`.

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

See [Built-in drivers](drivers.md) for each driver's default scopes, PKCE defaults, and `email_verified` behavior.

## Minimal standalone example

```rust
use laravel_rust_socialite_providers::{DriverConfig, Error, SocialiteManager};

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
    // Store auth.state and auth.pkce_verifier in a server-side session before redirecting.
    // On callback, remove both from the session first, then call
    // google.exchange_code(code, callback_state, stored_state, stored_verifier).await.
    Ok(())
}
```

Run the included offline quickstart example (using an in-memory stub transport covering redirect, callback exchange, user mapping, and replay rejection with zero network traffic):

```sh
cargo run --example quickstart
```

## Registering custom drivers

Register custom OAuth 2.0 or OAuth 1.0a drivers with `SocialiteManager::extend` (or `SocialiteServiceProvider::extend` before boot):

```rust
use laravel_rust_socialite_providers::{
    OAuth2Provider, OAuth2Spec, SocialDriver, SocialiteManager,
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

- `Error::UnknownDriver` / `Error::DriverNotConfigured` / `Error::ProtocolMismatch`: driver name is unregistered, missing credentials, or called with the wrong OAuth version.
- `Error::InvalidConfig` / `Error::InvalidUrl`: malformed credentials, non-HTTPS custom base URL, or unsafe tenant/segment.
- `Error::ReservedParameter`: caller tried to pass a protocol parameter such as `state` or `redirect_uri` through `with_param` / `with_params`.
- `Error::StateMismatch` / `Error::MissingPkceVerifier` / `Error::InvalidPkceVerifier` / `Error::MissingOAuth1Verifier` / `Error::CallbackNotConfirmed`: callback validation failed; abort the login and prompt the user to retry.
- `Error::HttpStatus` / `Error::Transport` / `Error::ResponseTooLarge` / `Error::InvalidTokenResponse` / `Error::InvalidUserResponse`: upstream provider failure.

## Next steps

- Review all 11 built-in drivers, scopes, and PKCE defaults in [Built-in drivers](drivers.md).
- Copy tested OAuth 2.0, OAuth 1.0a, enterprise, and offline test recipes from the [Cookbook](cookbook.md).
- Review trust boundaries, transport limits, and caller obligations in [Security](security.md).
- Diagnose error variants and callback pitfalls in [Troubleshooting](troubleshooting.md).
- Map PHP Socialite calls and deliberate differences in [Migrating from PHP](migrating-from-php.md).
