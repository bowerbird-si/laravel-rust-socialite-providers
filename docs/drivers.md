# Built-in drivers

Reference for all 11 built-in OAuth 2.0 and OAuth 1.0a drivers: default scopes, PKCE defaults, `email_verified` behavior, and options.

## Driver summary

| Driver | Protocol | Default PKCE | Default scopes | `email_verified` | Driver options (`DriverConfig::with_option`) |
| --- | --- | --- | --- | --- | --- |
| `google` | OAuth 2.0 | On (`S256`) | `openid`, `profile`, `email` | `Some(bool)` (`email_verified`) | `select_account`, `hd` |
| `github` | OAuth 2.0 | On (`S256`) | `user:email` | `None` (fetches primary verified email) | — |
| `slack` | OAuth 2.0 | Off | `identity.basic`, `identity.email`, `identity.avatar`, `identity.team` | `None` | `as_bot_user` |
| `slack-openid` | OAuth 2.0 | On (`S256`) | `openid`, `email`, `profile` | `Some(bool)` (`email_verified`) | — |
| `facebook` | OAuth 2.0 | Off | `email` | `None` | `graph_version`, `as_popup`, `re_request` |
| `azure` | OAuth 2.0 | On (`S256`) | `User.Read` | `None` (tenant-controlled UPN) | `tenant`, `graph_url` |
| `okta` | OAuth 2.0 | On (`S256`) | `openid`, `profile`, `email` | `Some(bool)` (`email_verified`) | `base_url`, `auth_server_id` |
| `gitlab` | OAuth 2.0 | On (`S256`) | `read_user` | `None` | `instance_uri` |
| `twitch` | OAuth 2.0 | Off | `user:read:email` | `None` | — |
| `discord` | OAuth 2.0 | On (`S256`) | `identify`, `email` | `Some(bool)` (`verified`) | `with_consent`, `allow_gif_avatars`, `avatar_default_extension` |
| `twitter` | OAuth 1.0a | N/A | *(none)* | `None` | `scope` |

Use `manager.oauth2(name)` for the 10 OAuth 2.0 drivers and `manager.oauth1("twitter")` for Twitter. Calling the wrong accessor returns `Error::ProtocolMismatch`.

## Driver-specific notes

### Google (`google`)

- Set `GOOGLE_SELECT_ACCOUNT=true` (option `select_account`) to force the Google account chooser (`prompt=select_account`).
- Set `GOOGLE_HD=example.com` (option `hd`) to hint a Google Workspace hosted domain. Still verify the returned domain and `user.email_verified == Some(true)` server-side.
- `user.raw` keeps Google's original JSON without injecting deprecated PHP Socialite 4.0 `id`, `verified_email`, or `link` keys.

### GitHub (`github`)

- With the default `user:email` scope, the driver queries GitHub's `/user/emails` endpoint when `/user` omits `email` and selects the primary verified email address.
- `user.email_verified` remains `None` because `/user` itself does not emit a standard verification boolean across all token scopes.

### Slack (`slack` and `slack-openid`)

- Use `slack-openid` for new Sign in with Slack integrations (`openid`, `email`, `profile`, PKCE `S256` on by default, explicit `email_verified`).
- Use `slack` when maintaining legacy Slack identity flows; set `SLACK_AS_BOT_USER=true` (`as_bot_user`) when requesting bot scopes instead of `user_scope`.
- Key Slack accounts on both team/workspace ID and user ID (`user.raw`), because Slack user IDs are scoped to a workspace unless using Enterprise Grid IDs.

### Microsoft Azure / Entra ID (`azure`)

- `AZURE_TENANT` defaults to `"common"` (multi-tenant). For single-tenant apps, pin your exact tenant ID or domain (for example `contoso.onmicrosoft.com`; only `[A-Za-z0-9._-]` characters are accepted).
- `AZURE_GRAPH_URL` defaults to Microsoft Graph and requires an explicit `https://` URL with no path traversal or credentials.
- `user.email_verified` is always `None` because Azure returns tenant-controlled `userPrincipalName` / `mail` fields.
- Build a Microsoft logout URL via `AzureProvider::logout_url(post_logout_redirect_uri)`.

### Okta (`okta`)

- `OKTA_BASE_URL` (option `base_url`) is required and must be a valid `https://` origin without userinfo, queries, fragments, or path traversal.
- `OKTA_AUTH_SERVER_ID` (option `auth_server_id`) switches from the org authorization server (`/oauth2/v1/...`) to a custom server (`/oauth2/{id}/v1/...`); only `[A-Za-z0-9._-]` characters are accepted.
- Build an Okta logout URL via `OktaProvider::logout_url(id_token_hint, post_logout_redirect_uri)`.

### GitLab (`gitlab`)

- Defaults to `https://gitlab.com`. Set `GITLAB_BASE_URI` (option `instance_uri`) to point at a self-hosted HTTPS GitLab instance.

### Facebook (`facebook`)

- Computes `appsecret_proof` (`HMAC-SHA256(access_token, client_secret)`) automatically for Graph API calls.
- Configure `FACEBOOK_GRAPH_VERSION` (option `graph_version`, `[A-Za-z0-9._-]` only), `FACEBOOK_AS_POPUP`, and `FACEBOOK_RE_REQUEST`.
- Error paths never expose the Graph request URL, keeping `access_token` and `appsecret_proof` out of logs.

### Discord (`discord`)

- Set `DISCORD_WITH_CONSENT=false` (`with_consent`) to send `prompt=none` for returning users.
- Set `DISCORD_ALLOW_GIF_AVATARS=false` (`allow_gif_avatars`) to disable animated `.gif` avatars (unlike PHP's `empty(false)` quirk, Rust respects `false` accurately).
- Set `DISCORD_AVATAR_DEFAULT_EXTENSION` (`avatar_default_extension`, for example `png` or `webp`) for static avatars.

### Twitter (`twitter`, OAuth 1.0a RFC 5849)

- Uses three-legged OAuth 1.0a with HMAC-SHA1 request signing, OS CSPRNG `oauth_nonce`, mandatory `oauth_callback_confirmed=true`, and constant-time callback `oauth_token` verification.
- Call `twitter.request_token().await?`, store `auth.request_token` (`OAuth1RequestToken`) in the server-side session, redirect to `auth.url`, and pass `stored` by value into `twitter.user_from_callback(oauth_token, oauth_verifier, stored).await?`.

## Next steps

- Copy complete OAuth 2.0, OAuth 1.0a, and enterprise logout recipes from the [Cookbook](cookbook.md).
- Review URL validation, transport limits, and caller obligations in [Security](security.md).
- Diagnose configuration or callback errors in [Troubleshooting](troubleshooting.md).
