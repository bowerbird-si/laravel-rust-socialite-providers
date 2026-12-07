# Cookbook

Tested recipes for OAuth 2.0 callbacks, Twitter OAuth 1.0a, enterprise Azure/Okta setups, custom scopes and drivers, and offline transport tests.

## 1. Complete OAuth 2.0 login flow with atomic session state and replay protection

**Goal:** Start a Google login with CSPRNG `state` and PKCE `S256`, persist both in a server-side session, consume them once on callback, and link accounts safely.

```rust
use std::collections::HashMap;
use laravel_rust_socialite_providers::{Error, OAuth2Provider, SocialUser};

fn begin_oauth2(
    provider: &OAuth2Provider,
    session: &mut HashMap<&'static str, String>,
) -> Result<String, Error> {
    let auth = provider.authorization_request()?;
    if let Some(state) = &auth.state {
        session.insert("oauth_state", state.expose().to_owned());
    }
    if let Some(verifier) = &auth.pkce_verifier {
        session.insert("oauth_verifier", verifier.expose().to_owned());
    }
    Ok(auth.url)
}

async fn finish_oauth2(
    provider: &OAuth2Provider,
    session: &mut HashMap<&'static str, String>,
    callback_code: &str,
    callback_state: Option<&str>,
) -> Result<(String, Option<String>), Error> {
    // Remove one-time transaction values BEFORE awaiting the token request so replays fail.
    let expected_state = session.remove("oauth_state");
    let verifier = session.remove("oauth_verifier");

    let user: SocialUser = provider
        .exchange_code(
            callback_code,
            callback_state,
            expected_state.as_deref(),
            verifier.as_deref(),
        )
        .await?;

    // Primary account key: (driver, user.id). Only auto-link by email when verified == Some(true).
    let verified_email = (user.email_verified == Some(true))
        .then_some(user.email)
        .flatten();
    Ok((user.id, verified_email))
}
```

**Pitfalls:**
- Store `oauth_state` and `oauth_verifier` in a server-side session behind an `HttpOnly`, `Secure`, `SameSite=Lax` cookie—never in a client-readable cookie or URL parameter.
- Regenerate the session identifier after sign-in completes to prevent session fixation.

## 2. Twitter OAuth 1.0a three-legged sign-in

**Goal:** Run RFC 5849 OAuth 1.0a with `manager.oauth1("twitter")`, saving `OAuth1RequestToken` before redirecting and consuming it by value on callback so the request-token secret is zeroized on drop.

```rust
use laravel_rust_socialite_providers::{Error, OAuth1RequestToken, SocialUser, SocialiteManager};

async fn start_twitter_login(
    manager: &SocialiteManager,
) -> Result<(String, OAuth1RequestToken), Error> {
    let twitter = manager.oauth1("twitter")?;
    let auth = twitter.request_token().await?;
    // Persist `auth.request_token` in the user's server-side session, then redirect to `auth.url`.
    Ok((auth.url, auth.request_token))
}

async fn finish_twitter_login(
    manager: &SocialiteManager,
    callback_oauth_token: &str,
    callback_oauth_verifier: &str,
    stored_request_token: OAuth1RequestToken,
) -> Result<SocialUser, Error> {
    let twitter = manager.oauth1("twitter")?;
    // `stored_request_token` is consumed by value and its secret is zeroized on drop.
    twitter
        .user_from_callback(callback_oauth_token, callback_oauth_verifier, stored_request_token)
        .await
}
```

**Pitfalls:**
- Twitter uses OAuth 1.0a, so `manager.oauth2("twitter")` returns `Error::ProtocolMismatch`.
- If the provider omits `oauth_callback_confirmed=true`, `request_token()` fails closed with `Error::CallbackNotConfirmed`.

## 3. Enterprise Azure, Okta, and self-hosted GitLab with logout URLs

**Goal:** Pin a single Entra ID tenant or custom Okta authorization server, configure a self-hosted GitLab instance, and construct provider logout URLs safely.

```rust
use laravel_rust_socialite_providers::providers::{AzureProvider, OktaProvider};
use laravel_rust_socialite_providers::{DriverConfig, Error, ProviderCredentials, SocialiteManager};

fn configure_enterprise_drivers(manager: &SocialiteManager) -> Result<(String, String), Error> {
    manager.configure(
        "azure",
        DriverConfig::new(
            "azure-client-id",
            "azure-client-secret",
            "https://app.example.test/login/service/azure/callback",
        )
        .with_option("tenant", "contoso.onmicrosoft.com"),
    );

    manager.configure(
        "okta",
        DriverConfig::new(
            "okta-client-id",
            "okta-client-secret",
            "https://app.example.test/login/service/okta/callback",
        )
        .with_option("base_url", "https://dev-123.okta.com")
        .with_option("auth_server_id", "default"),
    );

    manager.configure(
        "gitlab",
        DriverConfig::new(
            "gitlab-client-id",
            "gitlab-client-secret",
            "https://app.example.test/login/service/gitlab/callback",
        )
        .with_option("instance_uri", "https://git.example.test"),
    );

    let azure_creds = ProviderCredentials::new(
        "azure-client-id",
        "azure-client-secret",
        "https://app.example.test/login/service/azure/callback",
    )?;
    let azure_logout = AzureProvider::new(azure_creds)
        .tenant("contoso.onmicrosoft.com")
        .logout_url(Some("https://app.example.test/signed-out"))?;

    let okta_creds = ProviderCredentials::new(
        "okta-client-id",
        "okta-client-secret",
        "https://app.example.test/login/service/okta/callback",
    )?;
    let okta_logout = OktaProvider::new(okta_creds, "https://dev-123.okta.com")
        .auth_server_id("default")
        .logout_url(Some("raw-id-token-hint"), Some("https://app.example.test/signed-out"))?;

    Ok((azure_logout, okta_logout))
}
```

## 4. Custom scopes, authorization parameters, and token refresh

**Goal:** Append or replace OAuth 2.0 scopes, pass non-reserved authorization query parameters, refresh an access token, or fetch a user profile from an existing access token.

```rust
use laravel_rust_socialite_providers::{Error, OAuth2Token, SocialUser, SocialiteManager};

async fn customize_and_refresh(
    manager: &SocialiteManager,
    existing_access_token: &str,
    existing_refresh_token: &str,
) -> Result<(String, SocialUser, OAuth2Token), Error> {
    let google = manager
        .oauth2("google")?
        .scopes(["https://www.googleapis.com/auth/calendar.readonly"])
        .with_param("access_type", "offline")?
        .with_param("prompt", "consent")?;

    let auth = google.authorization_request()?;
    let user = google.user_from_token(existing_access_token).await?;
    let refreshed = google.refresh_token(existing_refresh_token).await?;
    Ok((auth.url, user, refreshed))
}
```

**Pitfalls:**
- `with_param` rejects reserved protocol keys (`client_id`, `client_secret`, `redirect_uri`, `response_type`, `state`, `code_challenge`, `code_challenge_method`, `code`, `code_verifier`, `grant_type`) with `Error::ReservedParameter`.
- `user_from_token` always sends the value as an access token to the userinfo endpoint; to verify an OIDC ID token JWT, use [`laravel-rust-oidc`](https://oss.bowerbird.si/oidc/).

## 5. Register a custom driver in Laravel for Rust

**Goal:** Attach a company-internal OAuth 2.0 provider before application boot using `SocialiteServiceProvider::extend`, matching PHP's `SocialiteWasCalled` listener pattern.

```rust
use laravel::Application;
use laravel_rust_socialite_providers::{
    DriverConfig, OAuth2Provider, OAuth2Spec, SocialDriver, SocialiteConfig,
    SocialiteServiceProvider,
};

fn build_app_with_custom_driver() {
    let _builder = Application::configure()
        .with_providers(|providers| {
            providers.add(SocialiteServiceProvider::new().extend(
                "corp",
                |cfg, transport| {
                    let creds = cfg.credentials("corp")?;
                    let spec = OAuth2Spec::standard(
                        "corp",
                        "https://sso.corp.test/oauth/authorize",
                        "https://sso.corp.test/oauth/token",
                        "https://sso.corp.test/oauth/userinfo",
                    );
                    Ok(SocialDriver::OAuth2(OAuth2Provider::with_transport_inner(
                        creds, spec, transport,
                    )))
                },
            ));
        })
        .with_config(|config, _| {
            config.section_mut::<SocialiteConfig>().set_driver(
                "corp",
                DriverConfig::new(
                    "corp-id",
                    "corp-secret",
                    "https://app.example.test/login/service/corp/callback",
                ),
            );
        });
}
```

## 6. Offline integration testing with a stub `HttpTransport`

**Goal:** Test redirect, callback exchange, user mapping, and replay protection deterministically with zero network traffic using `SocialiteManager::with_transport` or `SocialiteServiceProvider::with_transport`.

See [`crates/laravel-rust-socialite-providers/examples/quickstart.rs`](../crates/laravel-rust-socialite-providers/examples/quickstart.rs) (`cargo run --example quickstart`) for the full runnable example. The stub transport pattern is:

```rust
use std::sync::Arc;
use laravel_rust_socialite_providers::{
    BoxFuture, Error, HttpRequest, HttpResponse, HttpTransport, SocialiteManager,
    SocialiteServiceProvider,
};

struct StubTransport;

impl HttpTransport for StubTransport {
    fn send<'a>(&'a self, request: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, Error>> {
        let body = match request.url.as_str() {
            "https://www.googleapis.com/oauth2/v4/token" => {
                r#"{"access_token":"stub-token","expires_in":3599}"#
            }
            "https://www.googleapis.com/oauth2/v3/userinfo?prettyPrint=false" => {
                r#"{"sub":"110169484474386276334","name":"Ada Lovelace","email_verified":true}"#
            }
            _ => r#"{"error":"not_found"}"#,
        };
        Box::pin(async move {
            Ok(HttpResponse {
                status: 200,
                body: body.as_bytes().to_vec(),
            })
        })
    }
}

fn test_manager() -> SocialiteManager {
    SocialiteManager::with_transport(Arc::new(StubTransport))
}

fn test_provider() -> SocialiteServiceProvider {
    SocialiteServiceProvider::new().with_transport(Arc::new(StubTransport))
}
```
