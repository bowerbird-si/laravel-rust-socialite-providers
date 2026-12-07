# Threat model: `laravel-rust-socialite-providers`

`laravel-rust-socialite-providers` signs users in to a Laravel for Rust application through social
login providers. It builds the authorization redirect (OAuth 2.0) or obtains a request token
(OAuth 1.0a), checks the callback, exchanges the code or verifier for tokens, fetches the provider's
user profile, and maps it to a `SocialUser`. A flaw here lets someone sign in as another user or
steal the application's client secret or a user's tokens, so the package is
`security_sensitive = true`.

This document lists what we protect, where untrusted data enters, the attacks we considered, the code
that stops each one, and what remains the application's job. File paths are relative to
`crates/core/src/` unless stated. Tests are in `crates/core/tests/` unless stated.

## Assets

| Asset | Why it matters |
| --- | --- |
| The identity in `SocialUser` (`id`, `email`, `email_verified`) | Applications create sessions and link accounts from it. Forging it, or trusting an unverified email, is account takeover. |
| `client_secret` (OAuth 2.0) and consumer secret (OAuth 1.0a) | Lets anyone redeem codes issued to this application or impersonate it to the provider. |
| OAuth 2.0 `state`, PKCE `code_verifier`, authorization `code` | Together they bind a callback to the browser session that started the flow. |
| OAuth 1.0a request token and `oauth_token_secret`, `oauth_verifier` | The OAuth 1.0a equivalent of `state` plus a signing key for the access-token step. |
| Access, refresh, and OAuth 1.0a access tokens and secrets | Bearer credentials for the user's provider account. |
| Process availability | Callback handlers must not panic or be driven into unbounded memory, CPU, or waiting. |

## Actors

- **Remote attacker with a browser.** Crafts login and callback URLs, replays callbacks, and tries
  login CSRF (forcing a victim to complete the attacker's login) or code injection.
- **Network attacker.** Sits between the application and the provider (hostile Wi-Fi, a compromised
  proxy, DNS spoofing).
- **Hostile or compromised provider, or a provider tenant administrator.** Returns crafted token,
  userinfo, or OAuth 1.0a responses; controls profile fields such as `email`, `userPrincipalName`,
  and `display_name`.
- **Log reader.** Anyone who can read application logs, error pages, or crash reports.
- **Operator.** Sets client credentials, tenant, base URLs, and options. Trusted, but mistakes must
  fail closed.

## Trust boundaries and inputs

| Boundary | Untrusted input | Entry point |
| --- | --- | --- |
| Browser → application callback | `code`, `state` (OAuth 2.0); `oauth_token`, `oauth_verifier` (OAuth 1.0a) | `OAuth2Provider::exchange_code`, `OAuth1Provider::user_from_callback` |
| Application session store → library | Stored `state`, PKCE verifier, `OAuth1RequestToken` | The same two methods (the application passes them back) |
| Provider → application (HTTPS) | Token responses (JSON or form-encoded), userinfo JSON, GitHub `/user/emails`, HTTP status and error bodies | `oauth2.rs`, `oauth1.rs`, `providers/*.rs`, `http.rs` |
| Network path | Anything between the application and the provider | `http.rs` (`ReqwestTransport`: `rustls`, `ring`, `webpki-roots`) |
| Operator configuration | Credentials, `redirect_uri`, Azure `tenant` and `graph_url`, Okta `base_url` and `auth_server_id`, GitLab `instance_uri`, Facebook `graph_version`, Discord `avatar_default_extension`, custom authorization parameters | `validation.rs`, `providers/*.rs`, `crates/laravel-rust-socialite-providers/src/config.rs` |

## Threats and mitigations

### T1: Login CSRF and callback replay (OAuth 2.0 `state`)

- **Attack:** the attacker starts a login, stops at the callback, and gets a victim's browser to load
  the attacker's callback URL, so the victim ends up signed in to the attacker's account (or links
  it). Or the attacker replays a captured callback URL.
- **Mitigation:**
  - `oauth2.rs::OAuth2Provider::authorization_request` generates `state` from 32 bytes of the OS
    CSPRNG (`secret.rs::random_urlsafe_token`, `getrandom`), 43 URL-safe characters, fresh for every
    call.
  - `exchange_code` checks `state` first, before any other input or network request. It rejects a
    missing or empty expected value, a missing received value, and any mismatch with
    `Error::StateMismatch`, comparing with `subtle::ConstantTimeEq` (`secret.rs::constant_time_eq`).
  - The library holds no session. The API makes the one-time rule explicit: `exchange_code`'s docs,
    the README quick start and `examples/quickstart.rs` remove `state` and the verifier from the
    session **before** calling it, so a stored value is consumed on success and on failure.
  - `stateless()` is opt-in and documented as for non-browser flows only; the generated
    authorization never omits `state` otherwise.
- **Tests:** `hardening.rs::pkce_verifier_must_be_rfc7636` (empty, mismatched, and missing
  expected state), `drivers_and_security.rs::security_state_pkce_reserved_params_and_url_validation`,
  the quick start (a replayed callback fails), fuzz target `urls_and_callbacks` (any callback whose
  state is not an exact, non-empty match is rejected before I/O).

### T2: Authorization code interception and injection (PKCE)

- **Attack:** a code leaks through a referrer, log, or malicious app, and the attacker redeems it or
  injects it into their own session.
- **Mitigation:**
  - PKCE `S256` is on by default for `google`, `github`, `slack-openid`, `azure`, `okta`, `gitlab`,
    `discord`, and custom `OAuth2Spec::standard` drivers. The verifier is 64 CSPRNG bytes (86
    characters); the challenge is `BASE64URL(SHA-256(verifier))` (`secret.rs::pkce_s256_challenge`,
    RFC 7636 Appendix B vector in its doc test). `plain` is never sent.
  - With PKCE on, `exchange_code` refuses to run without a verifier (`Error::MissingPkceVerifier`)
    and rejects a verifier that is not 43 to 128 characters of `[A-Za-z0-9-._~]`
    (`validation.rs::is_valid_pkce_verifier`, `Error::InvalidPkceVerifier`), so a corrupted session
    value never reaches the provider. `authorization_url_with_state` applies the same check.
- **Tests:** `hardening.rs::pkce_verifier_must_be_rfc7636`,
  `drivers_and_security.rs::google_end_to_end_with_pkce_and_refresh_preserve`.

### T3: Authorization parameter downgrade and duplication

- **Attack:** application code passes user-influenced keys to `with_param`, overriding `state`,
  `redirect_uri`, `response_type`, or `code_challenge`; or a custom `scope` produces two `scope`
  parameters that providers resolve differently.
- **Mitigation:** `validation.rs::check_not_reserved_param` rejects `client_id`, `client_secret`,
  `redirect_uri`, `response_type`, `state`, `code_challenge`, `code_challenge_method`, `code`,
  `code_verifier`, and `grant_type` in any case, plus empty keys and keys with control characters.
  `oauth2.rs::build_auth_url` follows PHP's `array_merge`: a custom non-reserved key replaces the
  generated value in place, and provider overrides (Slack `scope`/`user_scope`, Discord `prompt`,
  Facebook `display`/`auth_type`) apply last. Every key appears once; values are form-encoded, so
  `&` or `=` inside a value cannot add parameters.
- **Tests:** `hardening.rs::custom_parameters_replace_protocol_fields_instead_of_duplicating`,
  fuzz target `urls_and_callbacks` (no duplicate query keys, `state` round-trips exactly).

### T4: OAuth 1.0a (`twitter`) request token fixation and signing errors

- **Attack:** the attacker swaps the `oauth_token` in a victim's callback, replays a request token,
  exploits a provider that did not confirm the callback URL (RFC 5849 Section 2.1), or exploits
  ambiguous token responses.
- **Mitigation:**
  - `oauth1.rs::OAuth1Provider::request_token` requires exactly `oauth_callback_confirmed=true`
    (`Error::CallbackNotConfirmed`) and non-empty `oauth_token` and `oauth_token_secret`.
  - `parse_form_response` rejects non-UTF-8 bodies and any repeated parameter, so two
    `oauth_token` or `oauth_callback_confirmed` values cannot be resolved differently by different
    parsers. Values sit in a buffer that is zeroized on drop.
  - `user_from_callback` requires a non-empty token and verifier (`Error::MissingOAuth1Verifier`),
    rejects an empty stored token, and compares the callback `oauth_token` with the stored one in
    constant time (`Error::StateMismatch`) before any request. It takes the `OAuth1RequestToken` **by
    value**, so the library's copy (and its secret) is dropped and zeroized when the call returns,
    on success or failure. The application removes it from the session first (T1).
  - Signing follows RFC 5849 Section 3.4: `percent_encode` leaves only the unreserved set and emits
    uppercase hex; the base string lowercases scheme and host, drops default ports, merges query and
    OAuth parameters, sorts, and excludes `oauth_signature`. The HMAC-SHA1 key is held in
    `Zeroizing`. Nonces are 16 CSPRNG bytes.
- **Tests:** `drivers_and_security.rs::oauth1_rfc5849_official_appendix_a_vector`,
  `drivers_and_security.rs::twitter_oauth1_full_three_legged_flow_and_security_checks`,
  `drivers_and_security.rs::twitter_rejects_unconfirmed_callback`,
  `hardening.rs::oauth1_token_responses_are_strict_and_errors_redacted`, conformance cases in
  `conformance/cases/oauth1_signing.json`, fuzz target `oauth1` (percent-encoding round-trips, base64
  signature length, header has no CR/LF, a mismatched callback token always fails).

### T5: Server-side request forgery and endpoint injection through configuration

- **Attack:** a tenant, base URL, or version string such as `common/../../evil`, `evil.com#`, a
  `user:pass@` userinfo prefix, `%2e%2e`, or `\\evil` moves the token request (with the client
  secret) or the userinfo request (with a bearer token) to another host or path.
- **Mitigation:**
  - `validation.rs::validate_path_segment` accepts only `[A-Za-z0-9._-]`, 1 to 128 bytes, and no `..`,
    for Azure `tenant`, Okta `auth_server_id`, Facebook `graph_version`, and Discord avatar `id` and
    hash. So `/`, `\`, `?`, `#`, `@`, `%`, whitespace, and control characters are all rejected.
  - `validation.rs::validate_base_url` (Okta `base_url`, GitLab `instance_uri`, Azure `graph_url`)
    requires `https`, a host, no userinfo, no query or fragment, no backslash or control character,
    no `.`/`..` segment, and no `%2e`, `%2f`, `%5c`, or `%00`. Endpoints are built by appending fixed
    paths to the parsed, normalized URL. `http` needs the per-driver
    `allow_insecure_http_for_testing(true)`.
  - Discord's avatar extension must be 1 to 8 ASCII alphanumerics. Avatar URLs always point at
    `cdn.discordapp.com/avatars/<id>/<hash>.<ext>`.
  - Okta and GitLab hosts are operator-chosen by design (self-hosted instances), so they can point
    at internal addresses; that is the operator's call, not attacker input.
- **Tests:** `drivers_and_security.rs::security_state_pkce_reserved_params_and_url_validation`,
  fuzz target `urls_and_callbacks` (every accepted configuration keeps every endpoint on the
  expected host and under the expected path, over HTTPS, without userinfo or traversal).

### T6: Transport attacks: plain HTTP, redirects, oversized or slow responses

- **Attack:** a misconfigured `http://` endpoint sends the client secret in clear text; a provider
  or network attacker answers with a 3xx to an attacker host so the client re-sends the bearer
  token or form body; a hostile server streams gigabytes or never answers.
- **Mitigation (`http.rs::ReqwestTransport`):**
  - Every `send` call validates the URL itself (`validation.rs::validate_request_url`): `https`
    only, a host, no userinfo, no fragment, no control characters. This covers custom drivers and
    direct calls, not only the built-in constructors. `reqwest`'s `https_only` is also set. Plain
    HTTP needs `ReqwestTransportBuilder::allow_insecure_http_for_testing(true)`, documented as for
    local mock servers only.
  - `redirect::Policy::none()`: a 3xx comes back as a non-2xx status and fails
    `ensure_success`; nothing is re-sent.
  - Responses are read in chunks with a running cap (1 MiB by default) and rejected early when
    `Content-Length` exceeds it (`Error::ResponseTooLarge`). No decompression features are enabled,
    so there is no decompression bomb.
  - 10 s connect and 30 s total timeouts by default.
  - TLS is `rustls` with `ring` and the Mozilla root set from `webpki-roots`, with safe default
    protocol versions. Certificates are always verified; there is no option to turn that off.
- **Tests:** `drivers_and_security.rs::reqwest_transport_enforces_https_no_redirects_body_cap_and_error_sanitization`,
  `hardening.rs::transport_errors_omit_the_request_url` (a custom driver with an `http://` token
  URL fails with `InvalidUrl` before connecting).

### T7: Secrets in logs, errors, and memory

- **Attack:** a `{:?}` log line, an error message, or a crash report exposes the client secret,
  a token, `state`, or a verifier. Paths: `Debug` of credential types; URLs that carry
  `access_token` and `appsecret_proof` in the query (Facebook Graph `/me`); `reqwest` errors, whose
  text includes the URL; `serde_json` errors, which quote the input (`invalid type: string
  "<token>"`); providers that echo the request in their error body.
- **Mitigation:**
  - `secret.rs::SecretString` prints `[REDACTED]`, compares in constant time, and zeroizes on drop.
    It holds client secrets, tokens, token secrets, `state`, and verifiers in `ProviderCredentials`,
    `DriverConfig`, `SocialUser`, `OAuth2Token`, `OAuth2Authorization`, and `OAuth1RequestToken`.
    The adapter's environment loader wraps the raw values it reads in `Zeroizing`
    (`crates/laravel-rust-socialite-providers/src/config.rs::env_non_empty`).
  - Hand-written `Debug` impls: `HttpRequest` redacts `Authorization`, `Proxy-Authorization`,
    `Cookie`, and `Set-Cookie`, every query-string value, the fragment, and every form value;
    `HttpResponse` prints only `status` and `body_len` (never raw body bytes); `SocialUser` and
    `MappedProfile` print `raw_keys` rather than provider-controlled `raw` values (non-secret
    profile fields remain shown); `DriverConfig` prints `option_keys` rather than arbitrary option
    values; `OAuth2Authorization` and `OAuth1Authorization` redact the query of `url` (which
    repeats `state` or `oauth_token`); `OAuth1RequestToken` redacts both fields; providers print
    credentials only through `ProviderCredentials`' redacted `Debug`.
  - `http.rs::transport_error` drops the URL (`reqwest::Error::without_url`) and keeps only the kind
    and the I/O, TLS, or protocol cause.
  - `validation.rs::json_error_message` reports only the category, line, and column of a JSON
    failure; `oauth2.rs::parse_json_object` uses it for every token and userinfo body.
  - `HttpResponse::ensure_success` returns `Error::HttpStatus { status, category }`, reporting only
    the numeric HTTP status code and a locally defined status category in both `Display` and
    `Debug`. Provider-controlled error bodies are completely omitted, so echoed `Authorization:
    Basic` headers, newly issued tokens, or arbitrary JSON cannot leak into logs.
  - `HttpRequest` and `HttpResponse` implement `Drop` to zeroize their URL, header, form, and body
    buffers on every exit path (including early HTTP error returns); `access_token`, `refresh_token`,
    and `id_token` are moved into `SecretString` or zeroized; custom userinfo fetchers wrap owned
    tokens in `Zeroizing`; Okta's Basic credentials and the OAuth 1.0a signing key live in
    `Zeroizing`. Zeroization is best effort: `reqwest`'s and `serde_json`'s internal buffers are
    outside our control.
- **Tests:** `hardening.rs::token_endpoint_errors_never_echo_secrets`,
  `hardening.rs::userinfo_errors_never_echo_the_access_token`,
  `hardening.rs::transport_errors_omit_the_request_url`,
  `hardening.rs::debug_output_redacts_every_secret`,
  `drivers_and_security.rs::debug_redaction_covers_all_secret_bearing_types`, fuzz targets
  `provider_payloads` and `oauth1` (no error ever contains the client secret, code, verifier, or
  token secret).

### T8: Identity confusion and unverified email (account takeover)

- **Attack:** the application links a social login to an existing local account by email. A
  provider that lets users (or tenant administrators) set an unverified address lets the attacker
  claim `victim@example.com`. Known cases: Microsoft Entra ID multi-tenant apps, where any tenant
  admin sets `userPrincipalName` and `mail` (the "nOAuth" pattern); Discord accounts with
  `verified: false`; Google and Okta accounts with `email_verified: false`.
- **Mitigation:**
  - `SocialUser::email_verified` reports only an explicit provider claim: `email_verified` for
    Google, Okta, Slack OpenID, and `OAuth2Spec::standard` drivers; `verified` for Discord. It is
    `None` when there is no email or no claim, and always `None` for Azure, Facebook, GitLab, Slack,
    Twitch, Twitter, and GitHub. The docs say to treat `None` as unverified.
  - Azure maps `email` from `userPrincipalName` only (PHP parity), never falling back to `mail`.
  - GitHub, with the default `user:email` scope, always takes the address from `/user/emails`: the
    entry that is both `primary` and `verified` (JSON booleans), or none, matching PHP. The public
    `/user` address is never used then. GitHub sends no per-response claim, so `email_verified`
    stays `None`.
  - Google takes `id` from `sub` only; there is no fallback to another field.
  - Every driver rejects an empty or whitespace-only user `id`
    (`oauth2.rs::map_checked`), so a provider response can never map to a shared empty identity.
- **Remaining risk (application):** see "What the application must do".
- **Tests:** `hardening.rs::email_verified_reflects_only_explicit_provider_claims`,
  `hardening.rs::empty_user_identifiers_are_rejected`,
  `drivers_and_security.rs::github_falls_back_to_primary_verified_email_when_user_email_is_null`,
  `drivers_and_security.rs::azure_okta_gitlab_discord_end_to_end`, PHP fixtures in
  `conformance/cases/user_mapping.json`, fuzz target `provider_payloads`.

### T9: Facebook token substitution (`appsecret_proof`)

- **Attack:** an access token issued to another app is presented to this application's Graph calls.
- **Mitigation:** `providers/facebook.rs` sends `appsecret_proof = HMAC-SHA256(client_secret,
  access_token)` (`secret.rs::hmac_sha256_hex`) on the Graph `/me` request whenever a client secret
  is set (always, since `DriverConfig::credentials` requires one), matching PHP. Applications should
  also enable "Require App Secret" in the Facebook app settings.
- **Tests:** `drivers_and_security.rs::facebook_sends_appsecret_proof_and_handles_expires_fallback`,
  `conformance/cases/config_and_helpers.json#facebook-appsecret-proof`.

### T10: Hostile provider payloads (parser robustness)

- **Attack:** malformed JSON, wrong types (`id` as an object, `data` as a string, `email` as a
  number), deep nesting, huge strings, non-UTF-8 form bodies, or an OAuth 1.0a body with odd
  encodings, aiming for a panic or a wrong mapping.
- **Mitigation:** all parsing goes through `serde_json` (recursion limit 128) on bodies capped at
  1 MiB; mappers read fields with typed accessors (`oauth2.rs::json_string`, `json_opt_str`,
  `json_opt_bool`) that return `None` on a wrong type; required fields fail with
  `Error::InvalidUserResponse` or `Error::InvalidTokenResponse`. The library has no `unwrap` or
  `expect` (`clippy::unwrap_used` and `expect_used` are denied) and no `unsafe`.
- **Tests:** fuzz targets `provider_payloads` and `oauth1`, `drivers_and_security.rs` error-path
  tests.

## Fuzzing

`fuzz/` holds three `cargo-fuzz` targets, outside the main workspace. Seed corpora are committed in
`fuzz/corpus/<target>/`.

| Target | Covers |
| --- | --- |
| `oauth1` | RFC 5849 percent-encoding round-trip, HMAC-SHA1 signing, `Authorization` header building, form token parsing, and the Twitter three-legged flow with hostile responses and callback values |
| `provider_payloads` | Token, userinfo, refresh, and GitHub email responses for all ten OAuth 2.0 drivers; user mapping invariants; secret-free errors |
| `urls_and_callbacks` | Azure, Okta, GitLab, Facebook, and Discord configuration validation; `redirect_uri`; custom parameters; authorization URLs; logout URLs; callback `state` checks |

Run one with `cargo +nightly fuzz run <target> -- -max_total_time=60`.

## Out of scope: what the application must do

- **Session storage.** Keep `state`, the PKCE verifier, and the `OAuth1RequestToken` in an atomic
  server-side session store behind a `Secure`, `HttpOnly`, `SameSite=Lax` session cookie, and
  consume (delete) them atomically before calling `exchange_code` or `user_from_callback`, whatever
  the outcome. Do not rely on stateless client-side cookies (even encrypted and authenticated ones)
  for one-time transaction state, because sending a replacement cookie cannot invalidate an earlier
  copy held by an attacker. Regenerate the session ID after sign-in.
- **Account linking.** Key accounts on `(driver, id)`, never on `email`. Link to an existing account
  by email only when `email_verified == Some(true)` and the provider is trusted to assert it. For
  Azure, also check the `tid` (tenant) claim or restrict `tenant` to your own tenant. For Slack, key
  on the team and user IDs together (`raw.team.id`), since user IDs are workspace-scoped.
- **Redirect URI.** Register exact redirect URIs at each provider. `redirect_uri` accepts `http://`
  for local development; use `https://` in production.
- **TLS trust.** The transport trusts the `webpki-roots` Mozilla set. Corporate TLS interception or
  custom roots need a custom `HttpTransport`; keep certificate verification on. `reqwest` honours
  `HTTPS_PROXY`-style environment variables; whoever controls the process environment controls the
  proxy.
- **Logging.** Never log `SecretString::expose()`, `SocialUser::token()`, or raw request URLs from a
  custom transport. `SocialUser::raw` holds provider-controlled personal data.
- **Rate limiting** of the redirect and callback routes.
- **Custom drivers.** `OAuth2Spec` and `OAuth1Spec` URLs and mappers come from the application;
  validate them and use HTTPS. A custom `HttpTransport` takes over every guarantee in T6.
- **Token storage.** Encrypt access and refresh tokens at rest if the application keeps them.
- **Not ported.** Verifying Google or Facebook ID tokens passed to `user_from_token` (PHP's JWT
  paths). Use an OpenID Connect library for ID tokens; `user_from_token` always treats its input as an
  access token.
