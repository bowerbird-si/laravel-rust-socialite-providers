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
| `$driver->user()` | `provider.exchange_code(code, cb_state, stored_state, stored_verifier).await?` (OAuth 2.0) or `provider.user_from_callback(tok, ver, stored).await?` (OAuth 1.0a; consumes `stored`) |
| `$driver->userFromToken($token)` | `provider.user_from_token(token).await?` |
| `$driver->userFromTokenAndSecret($tok, $sec)` | `provider.user_from_token_and_secret(tok, sec).await?` |
| `$driver->refreshToken($refresh)` | `provider.refresh_token(refresh).await?` |
| `$user->getId()`, `getNickname()`, `getName()`, `getEmail()`, `getAvatar()` | `user.id`, `user.nickname`, `user.name`, `user.email`, `user.avatar` |
| `$user->token`, `$user->tokenSecret`, `$user->refreshToken` | Fields `user.token` (`SecretString`), `user.token_secret` and `user.refresh_token` (`Option<SecretString>`); plaintext accessors `user.token()` (`&str`), `user.token_secret()` and `user.refresh_token()` (`Option<&str>`) — safe `Debug` formatting applies to the `SecretString` fields, not the `&str` accessors |
| `$user->getRaw()` | `user.raw` (`serde_json::Map<String, Value>`, original provider JSON without PHP Google 4.0 compatibility fields) |
| `$user->email_verified` (Okta only) | `user.email_verified` (`Option<bool>`, every driver) |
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

// Callback: take both values out of the session first, so they are used at most once.
let stored_state = session.remove("oauth_state");
let stored_verifier = session.remove("oauth_verifier");
let user = google
    .exchange_code(
        code,
        callback_state,
        stored_state.as_deref(),
        stored_verifier.as_deref(),
    )
    .await?;
```

## Deliberate differences from PHP

Every row marked `diverged` in [`parity.toml`](../parity.toml) is listed here:

1. **Explicit state hand-off and default PKCE `S256` (`explicit-state-and-pkce-defaults`):**
   PHP mutates session state inside `redirect()` and `user()`, and leaves PKCE off unless the caller invokes `enablePKCE()`. Rust returns explicit `OAuth2Authorization` and `OAuth1Authorization` values containing the redirect URL, CSPRNG `state`, and optional PKCE `code_verifier` (or OAuth 1.0a `OAuth1RequestToken`), and turns PKCE `S256` on by default for providers that support it (`google`, `github`, `slack-openid`, `azure`, `okta`, `gitlab`, `discord`). Call `.pkce(false)` if an identity provider requires plain OAuth 2.0 without PKCE. A PKCE verifier passed back in must be 43 to 128 characters of `[A-Za-z0-9-._~]` (`Error::InvalidPkceVerifier`), and `user_from_callback` takes the stored `OAuth1RequestToken` by value.
2. **Reserved protocol parameters rejected in `with_params` (`reserved-oauth-parameters`):**
   PHP's `AbstractProvider::getCodeFields()` runs `array_merge($fields, $this->parameters)`, letting `with()` silently overwrite `state`, `redirect_uri`, or `code_challenge`. Rust returns `Error::ReservedParameter` for any reserved protocol key (case-insensitively). Other keys, such as `scope`, still replace the generated value, and provider overrides (Slack `user_scope`, Discord `prompt`, Facebook `display`) apply last, as in PHP.
3. **Strict custom URL/segment validation and transport hardening (`strict-url-and-transport-hardening`):**
   PHP concatenates `AZURE_TENANT`, `OKTA_BASE_URL`, `OKTA_AUTH_SERVER_ID`, `GITLAB_BASE_URI`, and Discord avatar hashes without traversal checks and relies on Guzzle's default redirect-following and unbounded response reads. Rust validates every custom URL and path segment, enforces HTTPS by default, disables HTTP redirects, enforces connect/request timeouts, caps response bodies at 1 MiB, strips control characters and truncates error bodies, and redacts/zeroizes secrets via `SecretString`.
4. **Discord `allow_gif_avatars = false` respected (`discord-boolean-allow-gif-config`):**
   PHP's `ConfigTrait::getConfig()` uses `empty($this->config[$key])`, which evaluates `empty(false)` as `true` and falls back to `true`. Rust honours `allow_gif_avatars = false` accurately.
5. **Secret-free errors (`secret-free-errors`):**
   Guzzle's exception messages include the request URL (Facebook's carries `access_token` and `appsecret_proof`) and a response excerpt. Rust error strings never include the URL, JSON input, or provider-controlled HTTP error bodies: `Error::HttpStatus` carries only the numeric status code and a locally defined category in both `Display` and `Debug`.
6. **Strict OAuth 1.0a token responses (`oauth1-strict-token-responses`):**
   `league/oauth1-client` parses token responses with `parse_str`, where a repeated key keeps the last value. Rust rejects repeated parameters, malformed percent-encoding, non-UTF-8 raw or decoded bytes, and excessive parameter counts (> 64) with `Error::InvalidTokenResponse`.
7. **`email_verified`, non-empty ids, and raw Google payloads (`user-email-verified`, `google-raw-compat-fields`):**
   PHP's `User` has no verification flag except Okta's `email_verified` attribute. `SocialUser::email_verified` is `Some(..)` only when the provider sent an explicit claim (Google, Okta, Slack OpenID `email_verified`; Discord `verified`) and `None` otherwise. A response whose user id is empty fails with `Error::InvalidUserResponse` instead of producing an empty id. Unlike PHP's `GoogleProvider` (which injects deprecated Socialite 4.0 `id`, `verified_email`, and `link` keys into `getRaw()`), Rust preserves the provider's original JSON object in `user.raw`.
8. **ID tokens in `user_from_token` (`id-token-user-from-token`):**
   PHP's Google and Facebook drivers detect an ID token JWT passed to `userFromToken()` and verify it against the provider's keys. That path is not ported: `user_from_token` always calls the userinfo endpoint with the value as an access token. Verify ID tokens with an OpenID Connect library such as [`laravel-rust-oidc`](https://oss.bowerbird.si/oidc/).

## Next steps

- Review all 11 built-in drivers and provider options in [Built-in drivers](drivers.md).
- Copy tested OAuth 2.0, OAuth 1.0a, and stub-transport recipes from the [Cookbook](cookbook.md).
- Diagnose error variants and callback issues in [Troubleshooting](troubleshooting.md).
