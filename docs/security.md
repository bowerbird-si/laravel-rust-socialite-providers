# Security

Trust boundaries, cryptographic defaults, HTTP transport hardening, and application-side obligations when using `laravel-rust-socialite-providers`.

## What the package enforces

- **CSRF `state` protection:** `OAuth2Provider::authorization_request()` generates a 256-bit OS CSPRNG `state` token unless `.stateless()` is explicitly called. `exchange_code()` compares `callback_state` and `expected_state` in constant time (`subtle::ConstantTimeEq`) and rejects empty or missing values with `Error::StateMismatch`.
- **PKCE `S256`:** Enabled by default on `google`, `github`, `slack-openid`, `azure`, `okta`, `gitlab`, and `discord` (configurable on every OAuth 2.0 driver via `.pkce(bool)`). Generates a 64-byte CSPRNG verifier and sends `code_challenge_method=S256`.
- **OAuth 1.0a RFC 5849 hardening (`twitter`):** Generates CSPRNG `oauth_nonce`, requires `oauth_callback_confirmed=true` (`Error::CallbackNotConfirmed`), binds callback `oauth_token` to the stored `OAuth1RequestToken` in constant time (`Error::StateMismatch`), and signs requests with HMAC-SHA1.
- **Reserved protocol parameters:** `with_param` and `with_params` reject `client_id`, `client_secret`, `redirect_uri`, `response_type`, `state`, `code_challenge`, `code_challenge_method`, `code`, `code_verifier`, and `grant_type` (case-insensitively) with `Error::ReservedParameter`.
- **Strict URL and path-segment validation:** Rejects non-HTTPS schemes, embedded userinfo (`user:pass@host`), query strings, fragments, backslashes, ASCII control characters, and `.` / `..` / percent-encoded traversal sequences on `okta.base_url`, `okta.auth_server_id`, `gitlab.instance_uri`, `azure.tenant`, `azure.graph_url`, `redirect_uri`, and Discord CDN avatar segments.
- **Hardened pure-Rust TLS transport:** `ReqwestTransport` uses `rustls` + `ring` + `webpki-roots` (no OpenSSL), enforces `https://` by default (`allow_http(true)` is opt-in for local mock tests only), disables HTTP redirects (`Policy::none()`) so secrets never leak across 3xx hops, sets 10 s connect / 30 s request timeouts, caps streaming responses at 1 MiB (`Error::ResponseTooLarge`), and strips control characters while truncating upstream error excerpts to 256 bytes.
- **Secret redaction and zeroization:** `SecretString` redacts to `"[REDACTED]"` in `Debug` output and wipes its memory on drop via `zeroize`. `HttpRequest` redacts `Authorization` headers in `Debug`.

## What the application must still do

- **Bind `state`, `pkce_verifier`, and `OAuth1RequestToken` to the user's server-side session** with an HttpOnly, Secure, SameSite=Lax cookie, and consume (delete) them on the first callback so they cannot be replayed.
- **Regenerate the session identifier** after completing social sign-in to prevent session fixation.
- **Verify email ownership before linking accounts by email.** OAuth providers differ on whether `SocialUser::email` is verified (for example, check provider claims in `user.raw`, or rely on GitHub's `/user/emails` primary-verified lookup). Do not automatically merge a social login into an existing local account solely by unverified email address.
- **Keep `allow_http(false)` in production** and never expose `OAuth2Authorization::state`, `pkce_verifier`, `OAuth1RequestToken::token_secret`, or `SocialUser::token` in logs, URLs, or client-side storage.
- **Rate-limit** login redirect and callback routes at the HTTP layer.

## Reporting a vulnerability

See the repository's [security policy](../SECURITY.md) for disclosure instructions.
