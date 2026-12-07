# Troubleshooting

Diagnose `Error` variants, `"false"` env sentinels, OAuth protocol mismatches, PKCE callback failures, URL validation rejections, and `email_verified`.

## `Error` reference

| Variant | Trigger | Typical fix |
| --- | --- | --- |
| `Error::UnknownDriver(name)` | Requested driver is neither one of the 11 built-ins nor registered via `.extend(...)`. | Check spelling (for example `slack-openid`, not `slack_openid`) or register the custom driver first. |
| `Error::DriverNotConfigured(name)` | Known driver lacks credentials (or env vars were set to `"false"`). | Set `<DRIVER>_APP_ID` / `_APP_SECRET` (or `_CLIENT_ID` / `_CLIENT_SECRET`) and `APP_URL` or `_REDIRECT_URI`. |
| `Error::ProtocolMismatch` | Called `oauth2("twitter")` or `oauth1("google")`. | Use `manager.oauth1("twitter")` for Twitter and `manager.oauth2(...)` for the 10 OAuth 2.0 drivers. |
| `Error::InvalidConfig` | Missing `client_id`, `client_secret`, `redirect_uri`, or required driver option (such as `OKTA_BASE_URL`). | Fill in the missing credential or driver option; see [Built-in drivers](drivers.md). |
| `Error::InvalidUrl` | Non-HTTPS custom base URL, embedded userinfo, query/fragment, `..` traversal, or invalid segment characters. | Supply a clean `https://` origin and `[A-Za-z0-9._-]` tenant/server/version segments. |
| `Error::ReservedParameter` | Passed a protocol key (`state`, `redirect_uri`, `code_challenge`, etc.) to `with_param` / `with_params`. | Remove reserved OAuth keys from custom params; use `.redirect_url(...)`, `.pkce(...)`, or `.scopes(...)`. |
| `Error::StateMismatch` | Callback `state` (OAuth 2.0) or `oauth_token` (OAuth 1.0a) missing or did not match the stored session value. | Store state in a `SameSite=Lax` server-side session and consume it once on callback. |
| `Error::MissingPkceVerifier` | PKCE is enabled on the driver, but `None` was passed for `stored_verifier` in `exchange_code`. | Save `auth.pkce_verifier` alongside `auth.state`, or call `.pkce(false)` if the IdP does not support PKCE. |
| `Error::InvalidPkceVerifier` | Supplied `code_verifier` is outside 43–128 chars or contains characters outside `[A-Za-z0-9-._~]`. | Persist `auth.pkce_verifier.expose()` verbatim without trimming or re-encoding. |
| `Error::MissingOAuth1Verifier` | OAuth 1.0a callback omitted `oauth_token` or `oauth_verifier`. | Verify the user approved the app and the callback route reads both query parameters. |
| `Error::CallbackNotConfirmed` | OAuth 1.0a request-token response did not include `oauth_callback_confirmed=true`. | Check the registered callback URL in the Twitter app settings. |
| `Error::HttpStatus` | Upstream provider returned a non-2xx HTTP status (shows status + category only, never provider body). | Inspect credentials, redirect URI exact match, expired auth code, or provider rate limits. |
| `Error::Transport(msg)` | DNS, TLS, timeout (10 s connect / 30 s request), redirect attempt, or non-HTTPS request rejected by `ReqwestTransport`. | Ensure canonical `https://` endpoints with no 3xx redirects; use a stub `HttpTransport` in tests. |
| `Error::ResponseTooLarge` | Provider response exceeded the 1 MiB streaming cap. | Check upstream proxy or unexpected HTML error page from a misconfigured endpoint URL. |
| `Error::InvalidTokenResponse` | Malformed token JSON/form payload, missing `access_token`, or repeated/excessive OAuth 1.0a parameters (`> 64`). | Verify the token endpoint URL and provider response format. |
| `Error::InvalidUserResponse` | Malformed userinfo JSON or empty user `id`. | Verify requested scopes include identity access (for example `openid`/`identify`/`read_user`). |

## Common symptoms and fixes

### `DriverNotConfigured` even though environment variables exist

- **Cause:** Two common reasons:
  1. Matching BookStack's `.env` convention (`env('GITHUB_APP_ID', false)`), `SocialiteConfig::from_env` treats `"false"` (case-insensitive) or empty strings as unconfigured.
  2. Neither `<DRIVER>_REDIRECT_URI` nor `APP_URL` was set, so no callback URL could be derived.
- **Fix:** Provide non-empty `<DRIVER>_APP_ID` and `<DRIVER>_APP_SECRET` (or `_CLIENT_ID` / `_CLIENT_SECRET`) and either `APP_URL` (deriving `{APP_URL}/login/service/{driver}/callback`) or `<DRIVER>_REDIRECT_URI`. Check `manager.active_drivers()` to see which drivers loaded.

### `ProtocolMismatch` when resolving Twitter

- **Cause:** Twitter uses OAuth 1.0a (`SocialDriver::OAuth1`), while the other 10 built-in drivers use OAuth 2.0 (`SocialDriver::OAuth2`).
- **Fix:** Call `manager.oauth1("twitter")?` instead of `manager.oauth2("twitter")?`, or match on `manager.driver(name)?`:

```rust
use laravel_rust_socialite_providers::{SocialDriver, SocialiteManager};

fn inspect(manager: &SocialiteManager, name: &str) -> laravel_rust_socialite_providers::Error {
    match manager.driver(name) {
        Ok(SocialDriver::OAuth2(_p)) => { /* OAuth 2.0 flow */ }
        Ok(SocialDriver::OAuth1(_p)) => { /* OAuth 1.0a flow */ }
        Err(err) => return err,
    }
    laravel_rust_socialite_providers::Error::UnknownDriver(name.to_owned())
}
```

### `MissingPkceVerifier` or `StateMismatch` on OAuth 2.0 callback

- **Cause:** Seven built-in OAuth 2.0 drivers (`google`, `github`, `slack-openid`, `azure`, `okta`, `gitlab`, `discord`) enable PKCE `S256` by default. If your handler saves only `auth.state` and forgets `auth.pkce_verifier`, `exchange_code` fails with `Error::MissingPkceVerifier`. If your session cookie uses `SameSite=Strict`, browsers drop it on the cross-site redirect back, triggering `Error::StateMismatch`.
- **Fix:** Store both `auth.state` and `auth.pkce_verifier` in a server-side session backed by an `HttpOnly`, `Secure`, `SameSite=Lax` cookie, and remove both before calling `exchange_code`. If an older custom OAuth 2.0 server rejects PKCE parameters, opt out explicitly with `.pkce(false)`.

### `InvalidUrl` when configuring Okta, GitLab, Azure, or Facebook

- **Cause:** Custom URLs (`OKTA_BASE_URL`, `GITLAB_BASE_URI`, `AZURE_GRAPH_URL`) require an explicit `https://` scheme delimiter and forbid embedded credentials, query strings, fragments, backslashes, control characters, and `.`/`..` path traversal. Path segments (`AZURE_TENANT`, `OKTA_AUTH_SERVER_ID`, `FACEBOOK_GRAPH_VERSION`) allow only `[A-Za-z0-9._-]`.
- **Fix:** Pass a bare HTTPS origin without query strings or trailing traversal segments (for example `OKTA_BASE_URL=https://dev-123.okta.com` and `OKTA_AUTH_SERVER_ID=default`).

### `user.email_verified` is `None` for GitHub, Azure, GitLab, Facebook, Twitch, or Twitter

- **Cause:** `SocialUser::email_verified` is populated only when the provider returns an explicit verification boolean (`google`, `okta`, `slack-openid` `email_verified`; `discord` `verified`). For Azure, `userPrincipalName` is tenant-controlled and never marked verified.
- **Fix:** Key social accounts primarily on `(driver, user.id)`. Only auto-link to an existing local account by email when `user.email_verified == Some(true)`; otherwise require the user to sign in locally first or confirm ownership via an email verification step.

### `user_from_token` fails with `Error::HttpStatus` when given a Google or Facebook ID token JWT

- **Cause:** Unlike PHP Socialite, `user_from_token` does not parse or verify JWT ID tokens—it always calls the provider's userinfo endpoint with the string as an access token.
- **Fix:** Pass an OAuth 2.0 access token to `user_from_token`, or use [`laravel-rust-oidc`](https://oss.bowerbird.si/oidc/) for cryptographic OpenID Connect ID token verification.

### `Error::HttpStatus` hides the upstream provider's error JSON

- **Cause:** By design, `Error::HttpStatus { status, category }` omits request URLs and provider-controlled response text in both `Display` and `Debug` so echoed tokens, `appsecret_proof`, or Basic auth headers never leak into application logs.
- **Fix:** Check `status` (`400` bad/expired code or mismatched `redirect_uri`, `401` wrong client credentials, `403` missing scopes, `429` rate limited) and inspect the provider's developer console audit logs when debugging credentials.

## Next steps

- Review all 11 built-in drivers and options in [Built-in drivers](drivers.md).
- Copy tested OAuth 2.0, OAuth 1.0a, and stub-transport recipes from the [Cookbook](cookbook.md).
- Check cryptographic defaults and app obligations in [Security](security.md).
