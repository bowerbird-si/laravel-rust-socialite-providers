# 0001: Rust API shape and two-crate split

## Context

`socialiteproviders/manager` in PHP couples directly to Laravel's `Illuminate\Http\Request`,
`Illuminate\Contracts\Events\Dispatcher`, and `Laravel\Socialite\SocialiteManager` through event
listeners (`SocialiteWasCalled`) and mutable session state inside each provider instance.

In Rust, applications need both:

1. A framework-free library usable from standalone services, background jobs, CLI tools, and custom
   web servers without pulling in `laravel-rust`.
2. Idiomatic integration with Laravel for Rust `0.2` (`Section`, `ServiceProvider`, container
   singletons) that accepts BookStack's environment variables and supports custom driver
   registration via `SocialiteManager::extend()`.

Additionally, OAuth providers are security-sensitive: mutable per-request state on a shared
provider instance risks cross-request leakage, Guzzle's default redirect-following can leak
credentials, and PHP's `array_merge($fields, $this->parameters)` allows `with()` to overwrite
`state`, `redirect_uri`, or `code_challenge`.

## Decision

1. **Split the workspace into two crates:**
   - `crates/core` (`laravel-rust-socialite-providers-core`): pure Rust, zero framework dependency,
     pure-Rust TLS via `reqwest` (`rustls-no-provider`) + `rustls` (`ring`) + `webpki-roots`.
   - `crates/laravel-rust-socialite-providers` (`laravel-rust-socialite-providers`): depends on
     `laravel-rust` `0.2` and `laravel-rust-socialite-providers-core`, re-exporting the core crate
     and providing `SocialiteConfig`, `SocialiteServiceProvider`, and container-registered
     `SocialiteManager`.
2. **Explicit state hand-off instead of hidden request/session coupling:**
   - OAuth 2.0 `authorization_request()` returns an `OAuth2Authorization` containing the redirect
     `url`, CSPRNG `state`, and optional `pkce_verifier`. The caller stores `state` and
     `pkce_verifier` in its session and passes them back into `exchange_code(...)`.
   - OAuth 1.0a `request_token()` returns an `OAuth1Authorization` containing the redirect `url` and
     `OAuth1RequestToken` (`token` + `token_secret`). The caller stores the request token in its
     session and passes it back into `user_from_callback(...)`.
3. **Unified `SocialDriver` enum and `SocialiteManager::extend()` registry:**
   - Built-in drivers (`google`, `github`, `slack`, `slack-openid`, `facebook`, `azure`, `okta`,
     `gitlab`, `twitch`, `discord`, `twitter`) are registered by name on `SocialiteManager`.
   - Custom OAuth 2.0 and OAuth 1.0a drivers register via `SocialiteManager::extend(name, factory)`
     (equivalent to PHP's `SocialiteWasCalled::extendSocialite()`).
4. **Hardened defaults over PHP:**
   - PKCE `S256` enabled by default on providers that support it (overridable via `.pkce(bool)`).
   - Reserved OAuth protocol parameters rejected in `with_params(...)`.
   - Custom base URLs (`okta`, `gitlab`, `azure.graph_url`) and path segments (`azure.tenant`,
     `okta.auth_server_id`) strictly validated.
   - `SecretString` redacts tokens/secrets in `Debug` and zeroizes on drop.
   - HTTP transport enforces HTTPS, disables redirects, enforces timeouts, and caps responses at
     1 MiB.

## Consequences

- Callers outside Laravel for Rust can depend directly on `laravel-rust-socialite-providers-core`
  without pulling in framework dependencies.
- Providers are immutable-friendly and `Send + Sync`, eliminating cross-request state contamination.
- Every intentional security divergence from PHP is recorded in `parity.toml`, `README.md`, and
  `docs/migrating-from-php.md`.
- Conformance tests still verify exact PHP parity on authorization URL construction (with fixed
  test `state` and PKCE toggled off for comparison), scope formatting, custom base URLs, and
  `mapUserToObject` normalization across all 10 BookStack drivers.
