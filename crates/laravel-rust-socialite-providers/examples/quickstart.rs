//! Quick start: a complete Google sign-in with CSRF `state` and PKCE `S256`, verified on the
//! callback. Runs offline: a stub transport plays Google's token and userinfo endpoints.

use std::collections::HashMap;
use std::sync::Arc;

use laravel_rust_socialite_providers::{
    BoxFuture, DriverConfig, Error, HttpRequest, HttpResponse, HttpTransport, OAuth2Provider, SocialUser,
    SocialiteManager,
};

/// Atomically consume the one-time `state` and PKCE verifier from the server-side session before
/// verifying the callback. Calling this handler a second time with the same session and callback
/// parameters fails with [`Error::StateMismatch`].
async fn handle_callback(
    google: &OAuth2Provider,
    session: &mut HashMap<&'static str, String>,
    callback_code: &str,
    callback_state: Option<&str>,
) -> Result<SocialUser, Error> {
    let expected_state = session.remove("oauth_state");
    let verifier = session.remove("oauth_verifier");
    google
        .exchange_code(
            callback_code,
            callback_state,
            expected_state.as_deref(),
            verifier.as_deref(),
        )
        .await
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    // In an application, `SocialiteServiceProvider` builds the manager from `GOOGLE_APP_ID`,
    // `GOOGLE_APP_SECRET` and `APP_URL`, with the default HTTPS-only transport.
    let manager = SocialiteManager::with_transport(Arc::new(StubGoogle));
    manager.configure(
        "google",
        DriverConfig::new(
            "google-client-id",
            "google-client-secret",
            "https://app.example.test/login/service/google/callback",
        ),
    );
    let google = manager.oauth2("google")?;

    // 1. Redirect route: keep `state` and the PKCE verifier in an atomic server-side session
    //    store, then send the browser to `auth.url`.
    let auth = google.authorization_request()?;
    let mut session: HashMap<&'static str, String> = HashMap::new();
    if let Some(state) = &auth.state {
        session.insert("oauth_state", state.expose().to_owned());
    }
    if let Some(verifier) = &auth.pkce_verifier {
        session.insert("oauth_verifier", verifier.expose().to_owned());
    }
    println!("Redirect to Google (state and PKCE challenge in the query)");

    // 2. Callback route: Google sends the browser back with `?code=...&state=...`.
    let callback_code = "code-from-google";
    let callback_state = auth.state.as_ref().map(|s| s.expose().to_owned());

    let user = handle_callback(&google, &mut session, callback_code, callback_state.as_deref()).await?;

    // Never log `user.token()`; `SocialUser`'s Debug output redacts it. Link accounts by email
    // only when the provider asserted it is verified.
    println!("Signed in Google user {} ({:?})", user.id, user.name);
    println!("Email {:?}, verified: {:?}", user.email, user.email_verified);

    // Replaying the exact same callback against the same session fails because the first call
    // consumed the stored state and PKCE verifier.
    let replay = handle_callback(&google, &mut session, callback_code, callback_state.as_deref()).await;
    assert!(matches!(replay, Err(Error::StateMismatch)));
    println!("Replayed callback rejected: {}", replay.is_err());
    Ok(())
}

/// Plays Google's token and userinfo endpoints so the example needs no network.
struct StubGoogle;

impl HttpTransport for StubGoogle {
    fn send<'a>(&'a self, request: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, Error>> {
        let body = match request.url.as_str() {
            "https://www.googleapis.com/oauth2/v4/token" => {
                r#"{"access_token":"stub-access-token","expires_in":3599,"scope":"openid profile email"}"#
            }
            "https://www.googleapis.com/oauth2/v3/userinfo?prettyPrint=false" => {
                r#"{"sub":"110169484474386276334","name":"Ada Lovelace","email":"ada@example.test","email_verified":true}"#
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
