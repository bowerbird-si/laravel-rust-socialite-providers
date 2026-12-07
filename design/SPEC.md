# Specification: `laravel-rust-socialite-providers`

## Purpose

`laravel-rust-socialite-providers` is a Rust port of
[`socialiteproviders/manager`](https://github.com/SocialiteProviders/Manager) (`4.10.0`, commit
`65ad770276875682e246e5435566146bf0baebf2`) together with the 10 built-in social login drivers
consumed by BookStack `v26.09.3`, grounded in
[`laravel/socialite`](https://github.com/laravel/socialite) (`v5.33.0`, commit
`8032bb1fa9d74aae54438f216e4d45db90d27ea9`) and
[`SocialiteProviders/Providers`](https://github.com/SocialiteProviders/Providers) (commit
`2f88b1ccfb044b7c9507dde3346247c584cd0481`).

All three upstream projects are MIT-licensed. Licence notices are preserved in `NOTICE`.

## Architecture

The workspace splits into two crates:

1. **`laravel-rust-socialite-providers-core`** (`crates/core`): framework-free pure Rust library
   providing:
   - Normalized `SocialUser`, redacted & zeroized `SecretString`, `ProviderCredentials`,
     `OAuth2Authorization`, `OAuth2Token`, `OAuth1RequestToken`, `OAuth1Authorization`, and
     `Error`.
   - Pluggable `HttpTransport` trait and a hardened default `ReqwestTransport` backed by pure-Rust
     TLS (`rustls` + `ring` + `webpki-roots`, zero OpenSSL).
   - OAuth 2.0 (RFC 6749 + RFC 7636 PKCE `S256`) engine (`OAuth2Provider`, `OAuth2Spec`).
   - OAuth 1.0a (RFC 5849 HMAC-SHA1) engine (`OAuth1Provider`, `OAuth1Spec`).
   - All 10 built-in BookStack social drivers (`google`, `github`, `slack`, `facebook`, `azure`,
     `okta`, `gitlab`, `twitch`, `discord`, `twitter`) plus `slack-openid`.
   - Extensible `SocialiteManager` with built-in drivers and `extend(name, factory)` for custom
     OAuth 2.0 or OAuth 1.0a drivers.
2. **`laravel-rust-socialite-providers`** (`crates/laravel-rust-socialite-providers`): thin Laravel
   for Rust `0.2` adapter re-exporting core types alongside:
   - `SocialiteConfig` (`#[derive(Section)]`) reading standard environment variables (`APP_URL`,
     `*_APP_ID`, `*_APP_SECRET`, `*_REDIRECT_URI`, `GOOGLE_SELECT_ACCOUNT`, `AZURE_TENANT`,
     `OKTA_BASE_URL`, `OKTA_AUTH_SERVER_ID`, `GITLAB_BASE_URI`).
   - `SocialiteServiceProvider` (`ServiceProvider`) discovering config, registering
     `SocialiteManager` as a container singleton, and allowing custom driver registration via
     `extend()` and transport injection via `with_transport()`.

## Driver Matrix

| Driver | Protocol | Authorization URL | Token URL | Userinfo URL | Default scopes (sep) | Default PKCE |
| --- | --- | --- | --- | --- | --- | --- |
| `google` | OAuth 2.0 | `https://accounts.google.com/o/oauth2/auth` | `https://www.googleapis.com/oauth2/v4/token` | `https://www.googleapis.com/oauth2/v3/userinfo?prettyPrint=false` | `openid profile email` (` `) | On (`S256`) |
| `github` | OAuth 2.0 | `https://github.com/login/oauth/authorize` | `https://github.com/login/oauth/access_token` | `https://api.github.com/user` (+ `/user/emails` fallback) | `user:email` (`,`) | On (`S256`) |
| `slack` | OAuth 2.0 | `https://slack.com/oauth/v2/authorize` | `https://slack.com/api/oauth.v2.access` | `https://slack.com/api/users.identity` | `identity.basic,identity.email,identity.team,identity.avatar` (`,`, sent in `user_scope`) | Off (opt-in) |
| `slack-openid` | OAuth 2.0 | `https://slack.com/openid/connect/authorize` | `https://slack.com/api/openid.connect.token` | `https://slack.com/api/openid.connect.userInfo` | `openid email profile` (` `) | On (`S256`) |
| `facebook` | OAuth 2.0 | `https://www.facebook.com/v23.0/dialog/oauth` | `https://graph.facebook.com/v23.0/oauth/access_token` | `https://graph.facebook.com/v23.0/me` (+ `fields`, `appsecret_proof`) | `email` (`,`) | Off (opt-in) |
| `azure` | OAuth 2.0 | `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize` | `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` | `https://graph.microsoft.com/v1.0/me` | `User.Read` (` `) | On (`S256`) |
| `okta` | OAuth 2.0 | `{base_url}/oauth2/{auth_server_id/}v1/authorize` | `{base_url}/oauth2/{auth_server_id/}v1/token` | `{base_url}/oauth2/{auth_server_id/}v1/userinfo` | `openid profile email` (` `) | On (`S256`) |
| `gitlab` | OAuth 2.0 | `{instance_uri}oauth/authorize` | `{instance_uri}oauth/token` | `{instance_uri}api/v4/user` | `read_user` (` `) | On (`S256`) |
| `twitch` | OAuth 2.0 | `https://id.twitch.tv/oauth2/authorize` | `https://id.twitch.tv/oauth2/token` | `https://api.twitch.tv/helix/users` (`Client-ID` header) | `user:read:email` (` `) | Off (opt-in) |
| `discord` | OAuth 2.0 | `https://discord.com/api/oauth2/authorize` | `https://discord.com/api/oauth2/token` | `https://discord.com/api/users/@me` | `identify email` (` `) | On (`S256`) |
| `twitter` | OAuth 1.0a | `https://api.twitter.com/oauth/authenticate` | `https://api.twitter.com/oauth/request_token` / `access_token` | `https://api.twitter.com/1.1/account/verify_credentials.json?include_email=true` | N/A | N/A |

## Driver-Specific Behaviour

- **Google:** Supports `prompt=select_account` via `select_account(true)` / `GOOGLE_SELECT_ACCOUNT`,
  `hd` via `hosted_domain(...)`, and preserves the original `refresh_token` if Google omits it on
  refresh. Maps `sub -> id`, `nickname -> nickname`, `name -> name`, `email -> email`,
  `picture -> avatar`.
- **GitHub:** Sends `Accept: application/vnd.github.v3+json`, `Authorization: token {token}`, and
  `User-Agent`. When `user:email` is requested (the default), always replaces `email` with the
  `/user/emails` entry that has `primary == true && verified == true`, or null when there is none or
  the lookup fails (PHP parity; the public `/user` address is not used).
  Maps `id -> id` (stringified), `login -> nickname`, `name -> name`, `email -> email`,
  `avatar_url -> avatar`.
- **Slack:** Uses `user_scope` with empty `scope=""` by default (matching `Laravel\Socialite\Two\SlackProvider`)
  and unwraps `authed_user` from the token response unless `.as_bot_user()` is set. Maps
  `user.id -> id`, `user.name -> name`, `user.email -> email`, `user.image_512 -> avatar`.
  `slack-openid` maps OIDC `sub`, `name`, `email`, `picture`.
- **Facebook:** Requests `fields=name,email,gender,verified,link,picture.width(1920)` (overridable
  via `.fields(...)`), attaches `appsecret_proof = hex(HMAC-SHA256(client_secret, access_token))`
  when `client_secret` is non-empty, supports `.as_popup()`, `.re_request()`, `.graph_version(...)`,
  and falls back from `expires_in` to `expires`. Maps `id -> id`, `name -> name`, `email -> email`,
  `picture.data.url -> avatar`.
- **Azure:** Default `tenant` is `"common"`, strictly validated as a single safe path segment.
  Supports custom `graph_url` (validated HTTPS) and `logout_url(redirect_uri)`. Maps `id -> id`,
  `displayName -> name`, `userPrincipalName -> email` (no fallback; `mail` stays in `raw`),
  `nickname -> None`, `avatar -> None`, `email_verified -> None` (tenant-controlled).
- **Okta:** Requires validated HTTPS `base_url` (no userinfo, query, fragment, or path traversal)
  and optional validated `auth_server_id` segment. Supports `logout_url(...)`. Maps `sub -> id`,
  `nickname -> nickname`, `name -> name`, `email -> email`.
- **GitLab:** Defaults `instance_uri` to `https://gitlab.com/`, validated as HTTPS without
  userinfo/query/fragment/traversal, normalized with trailing slash. Maps `id -> id` (stringified),
  `username -> nickname`, `name -> name`, `email -> email`, `avatar_url -> avatar`.
- **Twitch:** Sends `Client-ID` header alongside `Authorization: Bearer` to `/helix/users`.
  Extracts `data[0]` (fails with `Error::InvalidUserResponse` if `data` is missing or empty). Maps
  `id -> id`, `display_name -> nickname` and `name`, `email -> email`, `profile_image_url -> avatar`.
- **Discord:** Sends `prompt=none` unless `.with_consent()` is enabled. Builds CDN avatar URL
  `https://cdn.discordapp.com/avatars/{id}/{avatar}.{ext}` using `gif` when `allow_gif_avatars` is
  true and the avatar hash contains `a_` followed by at least one character, otherwise
  `avatar_default_extension` (default `jpg`, as in the pinned `socialiteproviders/discord` 4.2.0). Validates `id` and `avatar` segments before URL
  interpolation. Maps `username` + optional `#{discriminator}` (when `discriminator != "0"`) to
  `nickname`, `username -> name`, `email -> email`.
- **Twitter (OAuth 1.0a RFC 5849):** Implements full RFC 5849 signing (`HMAC-SHA1`, RFC 5849
  percent-encoding, sorted normalized parameters, CSPRNG `oauth_nonce`), requires
  `oauth_callback_confirmed=true`, binds callback `oauth_token` to stored `OAuth1RequestToken` in
  constant time (`subtle::ConstantTimeEq`), exchanges `oauth_verifier` for access token + secret,
  and fetches `1.1/account/verify_credentials.json?include_email=true`. Maps `id_str` (or `id`) ->
  `id`, `screen_name -> nickname`, `name -> name`, `email -> email`,
  `profile_image_url` (fallback `profile_image_url_https`) -> `avatar`.

## Security Properties

1. **CSRF & Session Binding:** Mandatory 256-bit OS CSPRNG `state` (constant-time compared via
   `subtle::ConstantTimeEq`) on OAuth 2.0 unless explicitly `.stateless()`; mandatory
   `oauth_callback_confirmed=true` and constant-time `oauth_token` binding on OAuth 1.0a.
2. **PKCE `S256`:** Enabled by default on providers that support it; 64-byte CSPRNG verifier hashed
   with SHA-256 and base64url-encoded without padding.
3. **Reserved Protocol Parameters:** `with_params` rejects protocol parameters (`client_id`,
   `client_secret`, `redirect_uri`, `response_type`, `state`, `code_challenge`,
   `code_challenge_method`, `code`, `code_verifier`, `grant_type`, case-insensitively) so callers
   cannot accidentally downgrade security parameters.
4. **Hardened HTTP Transport:** Pure-Rust TLS (`rustls`), HTTPS enforced on every request (test-only
   `allow_insecure_http_for_testing` for local mock servers), HTTP redirects disabled,
   connect/request timeouts, streaming 1 MiB response body limit, and error strings that never
   contain the request URL, JSON input, or the secrets a request carried.
5. **URL & Segment Validation:** Strict validation on `okta.base_url`, `okta.auth_server_id`,
   `gitlab.instance_uri`, `azure.tenant`, `azure.graph_url`, `redirect_uri`, and Discord CDN
   segments.
6. **Secret Redaction & Zeroization:** `SecretString` redacts to `"[REDACTED]"` in `Debug` and
   zeroizes backing memory on drop via `zeroize`.
7. **Honest identity mapping:** `SocialUser::email_verified` is set only from an explicit provider
   claim; empty user ids are rejected.

The full threat model is in [`threat-model.md`](threat-model.md).
