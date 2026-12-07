# Migrating from PHP

Side-by-side equivalents for `socialiteproviders/manager`, `laravel/socialite`, and BookStack social login drivers, plus every deliberate difference from PHP.

## API mapping

| PHP (`socialiteproviders/manager` & `laravel/socialite`) | Rust (`laravel-rust-socialite-providers`) |
| --- | --- |
| `Socialite::driver('google')` | `manager.driver("google")?` or `manager.oauth2("google")?` |
| `Socialite::driver('twitter')` | `manager.oauth1("twitter")?` |
| `Event::listen(SocialiteWasCalled::class, ...)` + `extendSocialite(...)` | `SocialiteServiceProvider::new().extend("name", factory)` or `manager.extend("name", factory)` |
| `$driver->scopes(['a'])->setScopes(['b'])` | `provider.scopes(["a"]).set_scopes(["b"])` |
| `$driver->with(['prompt' => 'select_account'])` | `provider.with_param("prompt", "select_account")?` |
| `$driver->stateless()` | `provider.stateless()` |
| `$driver->enablePKCE()` | `provider.enable_pkce()` or `provider.pkce(bool)` |
| `$driver->redirect()` | `provider.authorization_request()?` (OAuth 2.0) or `provider.request_token().await?` (OAuth 1.0a) |
| `$driver->user()` | `provider.exchange_code(code, cb_state, stored_state, stored_verifier).await?` (OAuth 2.0) or `provider.user_from_callback(tok, ver, &stored).await?` (OAuth 1.0a) |
| `$driver->userFromToken($token)` | `provider.user_from_token(token).await?` |
| `$driver->userFromTokenAndSecret($tok, $sec)` | `provider.user_from_token_and_secret(tok, sec).await?` |
| `$driver->refreshToken($refresh)` | `provider.refresh_token(refresh).await?` |
| `$user->getId()`, `getNickname()`, `getName()`, `getEmail()`, `getAvatar()` | `user.id`, `user.nickname`, `user.name`, `user.email`, `user.avatar` |
| `$user->token`, `$user->tokenSecret`, `$user->refreshToken` | `user.token()`, `user.token_secret()`, `user.refresh_token()` (`SecretString`) |
| `$user->getRaw()` | `user.raw` (`serde_json::Map<String, Value>`) |
| `SocialDriverManager::getActive()` | `manager.active_drivers()` |
| `$driver->setHttpClient($guzzle)` | `provider.with_transport(transport)` or `SocialiteServiceProvider::new().with_transport(transport)` |

## Before and after (OAuth 2.0)

In PHP:

```php
// Start login
return Socialite::driver('google')
    ->with(['prompt' => 'select_account'])
    ->redirect();

// Callback
$user = Socialite::driver('google')->user();
```

In Rust:

```rust
// Start login
let google = manager.oauth2("google")?;
let auth = google.authorization_request()?;
// Save auth.state and auth.pkce_verifier in the user's session, then redirect to auth.url.

// Callback
let user = google
    .exchange_code(code, callback_state, stored_state, stored_verifier)
    .await?;
```

## Deliberate differences from PHP

Every row marked `diverged` in [`parity.toml`](../parity.toml) is listed here:

1. **Explicit state hand-off and default PKCE `S256` (`explicit-state-and-pkce-defaults`):**
   PHP mutates session state inside `redirect()` and `user()`, and leaves PKCE off unless the caller invokes `enablePKCE()`. Rust returns explicit `OAuth2Authorization` and `OAuth1Authorization` values containing the redirect URL, CSPRNG `state`, and optional PKCE `code_verifier` (or OAuth 1.0a `OAuth1RequestToken`), and turns PKCE `S256` on by default for providers that support it (`google`, `github`, `slack-openid`, `azure`, `okta`, `gitlab`, `discord`). Call `.pkce(false)` if an identity provider requires plain OAuth 2.0 without PKCE.
2. **Reserved protocol parameters rejected in `with_params` (`reserved-oauth-parameters`):**
   PHP's `AbstractProvider::getCodeFields()` runs `array_merge($fields, $this->parameters)`, letting `with()` silently overwrite `state`, `redirect_uri`, or `code_challenge`. Rust returns `Error::ReservedParameter` for any reserved protocol key (case-insensitively).
3. **Strict custom URL/segment validation and transport hardening (`strict-url-and-transport-hardening`):**
   PHP concatenates `AZURE_TENANT`, `OKTA_BASE_URL`, `OKTA_AUTH_SERVER_ID`, `GITLAB_BASE_URI`, and Discord avatar hashes without traversal checks and relies on Guzzle's default redirect-following and unbounded response reads. Rust validates every custom URL and path segment, enforces HTTPS by default, disables HTTP redirects, enforces connect/request timeouts, caps response bodies at 1 MiB, strips control characters and truncates error bodies, and redacts/zeroizes secrets via `SecretString`.
4. **Discord `allow_gif_avatars = false` respected (`discord-boolean-allow-gif-config`):**
   PHP's `ConfigTrait::getConfig()` uses `empty($this->config[$key])`, which evaluates `empty(false)` as `true` and falls back to `true`. Rust honours `allow_gif_avatars = false` accurately.
