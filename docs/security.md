# Security

Trust boundaries, cryptographic defaults, HTTP transport hardening, and application-side obligations when using `laravel-rust-socialite-providers`.

## What the package enforces

- **CSRF `state` protection:** `OAuth2Provider::authorization_request()` generates a 256-bit OS CSPRNG `state` token unless `.stateless()` is explicitly called. `exchange_code()` checks it before anything else, compares `callback_state` and `expected_state` in constant time (`subtle::ConstantTimeEq`), and rejects empty, missing, or mismatched values with `Error::StateMismatch`.
- **PKCE `S256`:** Enabled by default on `google`, `github`, `slack-openid`, `azure`, `okta`, `gitlab`, and `discord` (configurable on every OAuth 2.0 driver via `.pkce(bool)`). Generates a 64-byte CSPRNG verifier and sends `code_challenge_method=S256`. A verifier passed back in must be 43 to 128 characters of `[A-Za-z0-9-._~]` (`Error::InvalidPkceVerifier`).
- **OAuth 1.0a RFC 5849 hardening (`twitter`):** Generates a CSPRNG `oauth_nonce`, requires exactly `oauth_callback_confirmed=true` (`Error::CallbackNotConfirmed`), rejects token responses with repeated parameters, malformed percent-encoding, non-UTF-8 decoded bytes, or > 64 parameters in O(n) time, excludes `oauth_signature` from both explicit and URI query parameters when signing, binds the callback `oauth_token` to the stored `OAuth1RequestToken` in constant time (`Error::StateMismatch`), and signs requests with HMAC-SHA1. `user_from_callback` takes the stored request token by value and drops it, secret zeroized, when it returns.
- **Reserved protocol parameters:** `with_param`, `with_params`, and existing queries on custom authorization URLs reject `client_id`, `client_secret`, `redirect_uri`, `response_type`, `state`, `code_challenge`, `code_challenge_method`, `code`, `code_verifier`, and `grant_type` (case-insensitively) with `Error::ReservedParameter`. Custom authorization URLs also reject duplicate or colliding query keys so every query parameter appears once.
- **Strict URL and path-segment validation:** Requires an explicit `://` scheme delimiter and rejects non-HTTPS schemes, embedded userinfo (`user:pass@host`), query strings, fragments, backslashes, ASCII control characters, and `.` / `..` / percent-encoded traversal sequences across the complete raw path on `okta.base_url`, `gitlab.instance_uri`, and `azure.graph_url`; accepts only `[A-Za-z0-9._-]` for `azure.tenant`, `okta.auth_server_id`, `facebook.graph_version`, and Discord CDN avatar segments.
- **Hardened pure-Rust TLS transport:** `ReqwestTransport` uses `rustls` + `ring` + `webpki-roots` (no OpenSSL) and checks every request it sends, including requests from custom drivers: `https://` only (`allow_insecure_http_for_testing(true)` exists for local mock servers only), no redirects (`Policy::none()`) so secrets never follow a 3xx, 10 s connect and 30 s request timeouts, and a 1 MiB streaming response cap (`Error::ResponseTooLarge`).
- **Secret-free errors:** Error strings never contain the request URL (Facebook's Graph URL carries `access_token` and `appsecret_proof`), JSON input, or provider-controlled HTTP error bodies: `Error::HttpStatus` exposes only the HTTP status code and a locally defined category in both `Display` and `Debug`.
- **Secret redaction and zeroization:** `SecretString` redacts to `"[REDACTED]"` in `Debug` output and wipes its memory on drop via `zeroize`. `HttpRequest` and `HttpResponse` wipe their URL/headers/form/body buffers on drop (including on early errors) and redact values/bytes in `Debug`. `SocialUser`, `MappedProfile`, and `DriverConfig` print only key metadata for `raw` and `options` in `Debug`; `OAuth2Authorization` and `OAuth1Authorization` redact `state` and `oauth_token` in their URLs.
- **Honest identity mapping:** `SocialUser::email_verified` is `Some(..)` only when the provider sent an explicit claim (Google, Okta, and Slack OpenID `email_verified`; Discord `verified`), and `None` otherwise. Azure's email is the tenant-controlled `userPrincipalName` and is never marked verified. GitHub, with the default `user:email` scope, only returns the primary verified address. An empty user id is rejected.

## What the application must still do

- **Bind `state`, `pkce_verifier`, and `OAuth1RequestToken` to an atomic server-side session store** behind an HttpOnly, Secure, SameSite=Lax cookie, and consume them atomically before calling `exchange_code` or `user_from_callback`, whatever the outcome, so they cannot be replayed. Do not use stateless client-side cookies for one-time transaction state. The quick start shows the pattern.
- **Regenerate the session identifier** after completing social sign-in to prevent session fixation.
- **Key accounts on the driver and `SocialUser::id`, not on email.** Link a social login to an existing account by email only when `email_verified == Some(true)`. Treat `None` as unverified. For Azure multi-tenant apps, restrict `tenant` or check the tenant in `user.raw`; for Slack, combine the team and user IDs.
- **Keep the default transport in production** and never expose `OAuth2Authorization::state`, `pkce_verifier`, `OAuth1RequestToken::token_secret`, or `SocialUser::token` in logs, URLs, or client-side storage.
- **Rate-limit** login redirect and callback routes at the HTTP layer.

## Reporting a vulnerability

See the repository's [security policy](../SECURITY.md) for disclosure instructions and [design/threat-model.md](../design/threat-model.md) for the full threat analysis.

## Next steps

- Compare driver defaults and `email_verified` guarantees in [Built-in drivers](drivers.md).
- Copy safe session-handling and offline testing recipes from the [Cookbook](cookbook.md).
- Diagnose verification and transport errors in [Troubleshooting](troubleshooting.md).
