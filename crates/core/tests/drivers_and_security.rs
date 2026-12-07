//! Integration and security tests covering all 10 BookStack drivers (plus `slack-openid`),
//! OAuth 1.0a RFC 5849 test vectors, custom driver extension, input validation, secret redaction,
//! and hardened HTTP transport enforcement.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use laravel_rust_socialite_providers_core::oauth1::{hmac_sha1_sign, percent_encode};
use laravel_rust_socialite_providers_core::providers::{
    AzureProvider, DiscordProvider, FacebookProvider, GithubProvider, GitlabProvider, GoogleProvider,
    OktaProvider, SlackProvider, TwitchProvider, TwitterProvider,
};
use laravel_rust_socialite_providers_core::{
    BoxFuture, DriverConfig, Error, HttpMethod, HttpRequest, HttpResponse, HttpTransport, OAuth1RequestToken,
    OAuth2Provider, OAuth2Spec, ProviderCredentials, ReqwestTransport, SecretString, SocialDriver,
    SocialiteManager, hmac_sha256_hex, pkce_s256_challenge,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

type MockHandler = Box<dyn Fn(HttpRequest) -> Result<HttpResponse, Error> + Send + Sync>;

struct MockTransport {
    recorded: Mutex<Vec<HttpRequest>>,
    responses: Mutex<VecDeque<MockHandler>>,
}

impl MockTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            recorded: Mutex::new(Vec::new()),
            responses: Mutex::new(VecDeque::new()),
        })
    }

    fn push_json(&self, status: u16, body: serde_json::Value) {
        let bytes = serde_json::to_vec(&body).unwrap_or_default();
        self.push_raw(status, bytes);
    }

    fn push_raw(&self, status: u16, body: Vec<u8>) {
        if let Ok(mut queue) = self.responses.lock() {
            queue.push_back(Box::new(move |_| {
                Ok(HttpResponse {
                    status,
                    body: body.clone(),
                })
            }));
        }
    }

    fn recorded(&self) -> Vec<HttpRequest> {
        self.recorded
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl HttpTransport for MockTransport {
    fn send<'a>(&'a self, request: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, Error>> {
        Box::pin(async move {
            if let Ok(mut log) = self.recorded.lock() {
                log.push(request.clone());
            }
            let handler = self.responses.lock().ok().and_then(|mut q| q.pop_front());
            match handler {
                Some(h) => h(request),
                None => Err(Error::Transport("no queued mock HTTP response".to_owned())),
            }
        })
    }
}

fn creds(driver: &str) -> ProviderCredentials {
    ProviderCredentials::new(
        format!("{driver}-client-id"),
        format!("{driver}-client-secret"),
        format!("https://app.example.test/login/service/{driver}/callback"),
    )
    .unwrap_or_else(|e| panic!("valid creds: {e}"))
}

#[tokio::test]
async fn google_end_to_end_with_pkce_and_refresh_preserve() {
    let mock = MockTransport::new();
    mock.push_json(
        200,
        json!({
            "access_token": "google-access-tok",
            "refresh_token": "google-refresh-1",
            "expires_in": 3599,
            "scope": "openid profile email"
        }),
    );
    mock.push_json(
        200,
        json!({
            "sub": "110169484474386276334",
            "name": "Ada Lovelace",
            "email": "ada@example.test",
            "picture": "https://lh3.googleusercontent.com/ada"
        }),
    );
    // Refresh omits refresh_token; GoogleProvider must preserve the previous one.
    mock.push_json(
        200,
        json!({
            "access_token": "google-access-tok-2",
            "expires_in": 3599,
            "scope": "openid email"
        }),
    );

    let google = GoogleProvider::new(creds("google"))
        .select_account(true)
        .hosted_domain("example.test")
        .with_transport(mock.clone())
        .build()
        .unwrap_or_else(|e| panic!("{e}"));

    let auth = google.authorization_request().unwrap_or_else(|e| panic!("{e}"));
    let url = Url::parse(&auth.url).unwrap_or_else(|e| panic!("{e}"));
    let query: std::collections::BTreeMap<_, _> = url.query_pairs().collect();
    assert_eq!(query.get("prompt").map(AsRef::as_ref), Some("select_account"));
    assert_eq!(query.get("hd").map(AsRef::as_ref), Some("example.test"));
    assert_eq!(
        query.get("code_challenge_method").map(AsRef::as_ref),
        Some("S256")
    );
    let verifier = auth.pkce_verifier.as_ref().map(SecretString::expose);
    assert_eq!(
        query.get("code_challenge").map(AsRef::as_ref),
        verifier.map(pkce_s256_challenge).as_deref()
    );

    let state = auth.state.as_ref().map(SecretString::expose);
    let user = google
        .exchange_code("auth-code-1", state, state, verifier)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(user.id, "110169484474386276334");
    assert_eq!(user.email.as_deref(), Some("ada@example.test"));
    assert_eq!(
        user.email_verified, None,
        "no email_verified claim in the payload"
    );
    assert_eq!(user.token(), "google-access-tok");
    assert_eq!(user.refresh_token(), Some("google-refresh-1"));
    assert_eq!(user.approved_scopes, vec!["openid", "profile", "email"]);

    let refreshed = google
        .refresh_token("google-refresh-1")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(refreshed.access_token.expose(), "google-access-tok-2");
    assert_eq!(
        refreshed.refresh_token.as_ref().map(SecretString::expose),
        Some("google-refresh-1")
    );

    let reqs = mock.recorded();
    assert_eq!(reqs.len(), 3);
    let token_form = reqs[0].form_body.as_ref().unwrap_or_else(|| panic!("form"));
    assert!(token_form.iter().any(|(k, _)| k == "code_verifier"));
    assert!(reqs[1].url.contains("prettyPrint=false"));
}

#[tokio::test]
async fn github_falls_back_to_primary_verified_email_when_user_email_is_null() {
    let mock = MockTransport::new();
    mock.push_json(
        200,
        json!({
            "access_token": "gho_secret_token",
            "scope": "user:email"
        }),
    );
    mock.push_json(
        200,
        json!({
            "id": 583231,
            "login": "octocat",
            "name": "The Octocat",
            "email": null,
            "avatar_url": "https://avatars.githubusercontent.com/u/583231"
        }),
    );
    mock.push_json(
        200,
        json!([
            {"email": "unverified@example.test", "primary": true, "verified": false},
            {"email": "secondary@example.test", "primary": false, "verified": true},
            {"email": "primary.verified@example.test", "primary": true, "verified": true}
        ]),
    );

    let github = GithubProvider::new(creds("github"))
        .with_transport(mock.clone())
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let auth = github.authorization_request().unwrap_or_else(|e| panic!("{e}"));

    let user = github
        .exchange_code(
            "gh-code",
            auth.state.as_ref().map(SecretString::expose),
            auth.state.as_ref().map(SecretString::expose),
            auth.pkce_verifier.as_ref().map(SecretString::expose),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(user.id, "583231");
    assert_eq!(user.nickname.as_deref(), Some("octocat"));
    assert_eq!(user.email.as_deref(), Some("primary.verified@example.test"));
    assert_eq!(user.email_verified, None);

    let reqs = mock.recorded();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[2].url, "https://api.github.com/user/emails");
    assert!(
        reqs[1]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "token gho_secret_token")
    );
}

#[tokio::test]
async fn github_emails_fallback_failure_does_not_fail_login() {
    let mock = MockTransport::new();
    mock.push_json(200, json!({"access_token": "gho_tok"}));
    mock.push_json(
        200,
        json!({"id": 7, "login": "anon", "name": null, "email": null, "avatar_url": null}),
    );
    mock.push_raw(403, b"forbidden".to_vec());

    let github = GithubProvider::new(creds("github"))
        .with_transport(mock)
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let auth = github.authorization_request().unwrap_or_else(|e| panic!("{e}"));
    let user = github
        .exchange_code(
            "code",
            auth.state.as_ref().map(SecretString::expose),
            auth.state.as_ref().map(SecretString::expose),
            auth.pkce_verifier.as_ref().map(SecretString::expose),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(user.id, "7");
    assert_eq!(user.email, None);
}

#[tokio::test]
async fn slack_unwraps_authed_user_and_maps_identity() {
    let mock = MockTransport::new();
    mock.push_json(
        200,
        json!({
            "ok": true,
            "authed_user": {
                "id": "U0G9QF9C6",
                "scope": "identity.basic,identity.email",
                "access_token": "xoxp-slack-user-token"
            }
        }),
    );
    mock.push_json(
        200,
        json!({
            "ok": true,
            "user": {
                "id": "U0G9QF9C6",
                "name": "Grace Hopper",
                "email": "grace@example.test",
                "image_512": "https://avatars.slack-edge.com/grace.png"
            },
            "team": {"id": "T123"}
        }),
    );

    let slack = SlackProvider::new(creds("slack"))
        .with_transport(mock)
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let auth = slack.authorization_request().unwrap_or_else(|e| panic!("{e}"));
    let user = slack
        .exchange_code(
            "slack-code",
            auth.state.as_ref().map(SecretString::expose),
            auth.state.as_ref().map(SecretString::expose),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(user.id, "U0G9QF9C6");
    assert_eq!(user.token(), "xoxp-slack-user-token");
    assert_eq!(user.email.as_deref(), Some("grace@example.test"));
    assert_eq!(user.approved_scopes, vec!["identity.basic", "identity.email"]);
}

#[tokio::test]
async fn facebook_sends_appsecret_proof_and_handles_expires_fallback() {
    let mock = MockTransport::new();
    mock.push_json(
        200,
        json!({
            "access_token": "fb-tok-xyz",
            "expires": 5183944
        }),
    );
    mock.push_json(
        200,
        json!({
            "id": "102030",
            "name": "Meta User",
            "email": "meta@example.test",
            "picture": {"data": {"url": "https://cdn.fb.example/pic.jpg"}}
        }),
    );

    let fb = FacebookProvider::new(creds("facebook"))
        .with_transport(mock.clone())
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let auth = fb.authorization_request().unwrap_or_else(|e| panic!("{e}"));
    let user = fb
        .exchange_code(
            "fb-code",
            auth.state.as_ref().map(SecretString::expose),
            auth.state.as_ref().map(SecretString::expose),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(user.id, "102030");
    assert_eq!(user.expires_in, Some(5183944));
    assert_eq!(user.avatar.as_deref(), Some("https://cdn.fb.example/pic.jpg"));

    let reqs = mock.recorded();
    let me_url = Url::parse(&reqs[1].url).unwrap_or_else(|e| panic!("{e}"));
    let q: std::collections::BTreeMap<_, _> = me_url.query_pairs().collect();
    let expected_proof = hmac_sha256_hex("facebook-client-secret", "fb-tok-xyz");
    assert_eq!(
        q.get("appsecret_proof").map(AsRef::as_ref),
        Some(expected_proof.as_str())
    );
}

#[tokio::test]
async fn twitch_sends_client_id_header_and_rejects_empty_data() {
    let mock = MockTransport::new();
    mock.push_json(
        200,
        json!({
            "access_token": "tw-tok",
            "scope": ["user:read:email"]
        }),
    );
    mock.push_json(
        200,
        json!({
            "data": [{
                "id": "141981764",
                "display_name": "TwitchDev",
                "email": "tw@example.test",
                "profile_image_url": "https://static-cdn.jtvnw.net/u.png"
            }]
        }),
    );

    let twitch = TwitchProvider::new(creds("twitch"))
        .with_transport(mock.clone())
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let auth = twitch.authorization_request().unwrap_or_else(|e| panic!("{e}"));
    let user = twitch
        .exchange_code(
            "tw-code",
            auth.state.as_ref().map(SecretString::expose),
            auth.state.as_ref().map(SecretString::expose),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(user.id, "141981764");
    assert_eq!(user.nickname.as_deref(), Some("TwitchDev"));
    let reqs = mock.recorded();
    assert!(
        reqs[1]
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("client-id") && v == "twitch-client-id")
    );

    // Empty data array must fail cleanly with InvalidUserResponse.
    let err = twitch
        .map_raw_user(json!({"data": []}).as_object().cloned().unwrap_or_default())
        .unwrap_err();
    assert!(matches!(err, Error::InvalidUserResponse(_)));
}

#[tokio::test]
async fn azure_okta_gitlab_discord_end_to_end() {
    // Azure
    let mock = MockTransport::new();
    mock.push_json(200, json!({"access_token": "az-tok", "scope": "User.Read"}));
    mock.push_json(
        200,
        json!({"id": "az-1", "displayName": "Adele", "userPrincipalName": "adele@contoso.test", "mail": "adele.mail@contoso.test"}),
    );
    let azure = AzureProvider::new(creds("azure"))
        .tenant("contoso.onmicrosoft.com")
        .with_transport(mock)
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let auth = azure.authorization_request().unwrap_or_else(|e| panic!("{e}"));
    let user = azure
        .exchange_code(
            "az-code",
            auth.state.as_ref().map(SecretString::expose),
            auth.state.as_ref().map(SecretString::expose),
            auth.pkce_verifier.as_ref().map(SecretString::expose),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    // PHP parity: `email` is the UPN; `mail` stays in `raw`. Tenant-controlled, so never verified.
    assert_eq!(user.email.as_deref(), Some("adele@contoso.test"));
    assert_eq!(user.email_verified, None);
    assert_eq!(
        user.raw.get("mail").and_then(serde_json::Value::as_str),
        Some("adele.mail@contoso.test")
    );

    // Okta (including Basic Auth refresh)
    let mock = MockTransport::new();
    mock.push_json(200, json!({"access_token": "ok-tok", "refresh_token": "ok-ref"}));
    mock.push_json(
        200,
        json!({"sub": "00u123", "name": "Okta User", "email": "u@okta.test", "email_verified": true}),
    );
    mock.push_json(
        200,
        json!({"access_token": "ok-tok-2", "scope": "openid profile email"}),
    );
    let okta = OktaProvider::new(creds("okta"), "https://dev-123.okta.com")
        .auth_server_id("default")
        .with_transport(mock.clone())
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let auth = okta.authorization_request().unwrap_or_else(|e| panic!("{e}"));
    let user = okta
        .exchange_code(
            "ok-code",
            auth.state.as_ref().map(SecretString::expose),
            auth.state.as_ref().map(SecretString::expose),
            auth.pkce_verifier.as_ref().map(SecretString::expose),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(user.id, "00u123");
    assert_eq!(user.email_verified, Some(true));
    let refreshed = okta
        .refresh_token("ok-ref")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(refreshed.access_token.expose(), "ok-tok-2");
    assert!(
        mock.recorded()[2]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v.starts_with("Basic "))
    );

    // GitLab self-hosted (without trailing slash normalized)
    let mock = MockTransport::new();
    mock.push_json(200, json!({"access_token": "gl-tok"}));
    mock.push_json(
        200,
        json!({"id": 99, "username": "jdoe", "name": "Jane", "email": "j@gl.test", "avatar_url": "https://gl.test/a.png"}),
    );
    let gitlab = GitlabProvider::new(creds("gitlab"))
        .instance_uri("https://git.corp.example.test")
        .with_transport(mock.clone())
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(gitlab.token_url(), "https://git.corp.example.test/oauth/token");
    let auth = gitlab.authorization_request().unwrap_or_else(|e| panic!("{e}"));
    let user = gitlab
        .exchange_code(
            "gl-code",
            auth.state.as_ref().map(SecretString::expose),
            auth.state.as_ref().map(SecretString::expose),
            auth.pkce_verifier.as_ref().map(SecretString::expose),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(user.id, "99");
    assert_eq!(
        mock.recorded()[1].url,
        "https://git.corp.example.test/api/v4/user"
    );

    // Discord with allow_gif_avatars(false) (fixes PHP empty(false) bug!)
    let discord = DiscordProvider::new(creds("discord"))
        .allow_gif_avatars(false)
        .avatar_default_extension("webp")
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let mapped = discord
        .map_raw_user(
            json!({
                "id": "80351110224678912",
                "username": "nelly",
                "discriminator": "0",
                "email": "nelly@example.test",
                "avatar": "a_8342729096ea3675442027381ff50dfe"
            })
            .as_object()
            .cloned()
            .unwrap_or_default(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        mapped.avatar.as_deref(),
        Some("https://cdn.discordapp.com/avatars/80351110224678912/a_8342729096ea3675442027381ff50dfe.webp")
    );
}

#[test]
fn oauth1_rfc5849_official_appendix_a_vector() {
    // RFC 5849 Section 3.4.1 / OAuth 1.0a standard test vector (photos.example.net).
    assert_eq!(percent_encode("Ladies + Gentlemen"), "Ladies%20%2B%20Gentlemen");
    let params = [
        ("oauth_consumer_key", "dpf43f3p2l4k3l03"),
        ("oauth_token", "nnch734d00sl2jdk"),
        ("oauth_signature_method", "HMAC-SHA1"),
        ("oauth_timestamp", "1191242096"),
        ("oauth_nonce", "kllo9940pd9333jh"),
        ("oauth_version", "1.0"),
    ];
    let sig = hmac_sha1_sign(
        "GET",
        "http://photos.example.net/photos?file=vacation.jpg&size=original",
        &params,
        "kd94hf93k423kf44",
        Some("pfkkdhi9sl3r4s00"),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(sig, "tR3+Ty81lMeYAr/Fid0kMTYa/WM=");
}

#[tokio::test]
async fn twitter_oauth1_full_three_legged_flow_and_security_checks() {
    let mock = MockTransport::new();
    mock.push_raw(
        200,
        b"oauth_token=req-tok-1&oauth_token_secret=req-sec-1&oauth_callback_confirmed=true".to_vec(),
    );
    mock.push_raw(
        200,
        b"oauth_token=acc-tok-1&oauth_token_secret=acc-sec-1&user_id=6253282&screen_name=twitterapi".to_vec(),
    );
    mock.push_json(
        200,
        json!({
            "id_str": "6253282",
            "screen_name": "twitterapi",
            "name": "Twitter API",
            "email": "api@twitter.example.test",
            "profile_image_url": "https://pbs.twimg.com/avatar.png"
        }),
    );

    let twitter = TwitterProvider::new(creds("twitter"))
        .with_transport(mock.clone())
        .build()
        .unwrap_or_else(|e| panic!("{e}"));

    let auth = twitter.request_token().await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        auth.url,
        "https://api.twitter.com/oauth/authenticate?oauth_token=req-tok-1"
    );
    assert_eq!(auth.request_token.token, "req-tok-1");
    assert!(!format!("{:?}", auth.request_token).contains("req-sec-1"));

    // Mismatched oauth_token must be rejected with StateMismatch.
    let bad_state = twitter
        .user_from_callback("wrong-token", "verifier-1", auth.request_token.clone())
        .await
        .unwrap_err();
    assert!(matches!(bad_state, Error::StateMismatch));

    // Missing verifier must be rejected with MissingOAuth1Verifier.
    let missing_ver = twitter
        .user_from_callback("req-tok-1", "   ", auth.request_token.clone())
        .await
        .unwrap_err();
    assert!(matches!(missing_ver, Error::MissingOAuth1Verifier));

    // Valid callback succeeds.
    let user = twitter
        .user_from_callback("req-tok-1", "verifier-1", auth.request_token)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(user.id, "6253282");
    assert_eq!(user.nickname.as_deref(), Some("twitterapi"));
    assert_eq!(user.token(), "acc-tok-1");
    assert_eq!(user.token_secret(), Some("acc-sec-1"));
    let dbg = format!("{user:?}");
    assert!(!dbg.contains("acc-tok-1"));
    assert!(!dbg.contains("acc-sec-1"));

    let reqs = mock.recorded();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].method, HttpMethod::Post);
    assert!(
        reqs[0]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v.starts_with("OAuth "))
    );
}

#[tokio::test]
async fn twitter_rejects_unconfirmed_callback() {
    let mock = MockTransport::new();
    mock.push_raw(
        200,
        b"oauth_token=req-tok-1&oauth_token_secret=req-sec-1&oauth_callback_confirmed=false".to_vec(),
    );
    let twitter = TwitterProvider::new(creds("twitter"))
        .with_transport(mock)
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let err = twitter.request_token().await.unwrap_err();
    assert!(matches!(err, Error::CallbackNotConfirmed));
}

#[tokio::test]
async fn security_state_pkce_reserved_params_and_url_validation() {
    let google = GoogleProvider::new(creds("google"))
        .build()
        .unwrap_or_else(|e| panic!("{e}"));

    // Reserved parameters rejected (case-insensitive).
    for key in [
        "client_id",
        "CLIENT_SECRET",
        "redirect_uri",
        "response_type",
        "state",
        "STATE",
        "code_challenge",
        "code_challenge_method",
        "code",
        "code_verifier",
        "grant_type",
    ] {
        let err = google.clone().with_param(key, "evil").unwrap_err();
        assert!(
            matches!(err, Error::ReservedParameter { .. }),
            "key {key} should be rejected"
        );
    }

    // State mismatch rejected.
    let err = google
        .exchange_code("code", Some("wrong"), Some("expected"), Some("verifier"))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::StateMismatch));

    let err = google
        .exchange_code("code", None, Some("expected"), Some("verifier"))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::StateMismatch));

    // Missing PKCE verifier rejected when PKCE is enabled.
    let err = google
        .exchange_code("code", Some("same"), Some("same"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::MissingPkceVerifier));

    // Azure tenant injection rejected.
    for bad_tenant in [
        "",
        "../evil",
        "foo/bar",
        "common?x=1",
        "common#frag",
        "common%2fbar",
        "bad tenant",
        ".",
        "..",
    ] {
        let err = AzureProvider::new(creds("azure"))
            .tenant(bad_tenant)
            .build()
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidUrl { .. }),
            "tenant `{bad_tenant}` should fail"
        );
    }

    // Okta base_url & auth_server_id injection rejected.
    for bad_url in [
        "http://dev.okta.com",
        "https://user:pass@dev.okta.com",
        "https://dev.okta.com?foo=bar",
        "https://dev.okta.com#frag",
        "https://dev.okta.com/a/../b",
        "https://dev.okta.com/%2e%2e/evil",
        "https://dev.okta.com\\evil",
        "https://dev.okta.com\r\n",
    ] {
        let err = OktaProvider::new(creds("okta"), bad_url).build().unwrap_err();
        assert!(
            matches!(err, Error::InvalidUrl { .. }),
            "okta url `{bad_url}` should fail"
        );
    }
    assert!(matches!(
        OktaProvider::new(creds("okta"), "https://dev.okta.com")
            .auth_server_id("../evil")
            .build()
            .unwrap_err(),
        Error::InvalidUrl { .. }
    ));

    // GitLab instance_uri injection rejected.
    for bad_url in [
        "http://gitlab.example.test",
        "https://user@gitlab.example.test",
        "https://gitlab.example.test/?q=1",
        "https://gitlab.example.test/a/../b",
    ] {
        let err = GitlabProvider::new(creds("gitlab"))
            .instance_uri(bad_url)
            .build()
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidUrl { .. }),
            "gitlab url `{bad_url}` should fail"
        );
    }

    // Discord avatar traversal rejected.
    let discord = DiscordProvider::new(creds("discord"))
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let err = discord
        .map_raw_user(
            json!({
                "id": "12345",
                "username": "evil",
                "discriminator": "0",
                "avatar": "../../secret"
            })
            .as_object()
            .cloned()
            .unwrap_or_default(),
        )
        .unwrap_err();
    assert!(matches!(err, Error::InvalidUrl { .. }));
}

#[tokio::test]
async fn reqwest_transport_enforces_https_no_redirects_body_cap_and_error_sanitization() {
    let strict = ReqwestTransport::new().unwrap_or_else(|e| panic!("{e}"));
    let err = strict
        .send(HttpRequest::get("http://127.0.0.1:9/test"))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidUrl { .. }));

    // Local TCP server returning: (1) 302 redirect, (2) oversized 200 body, (3) 400 error with
    // control characters and > 256 bytes.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));

    let server = tokio::spawn(async move {
        for response in [
            "HTTP/1.1 302 Found\r\nLocation: https://evil.example.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned(),
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 200\r\nConnection: close\r\n\r\n{}",
                "A".repeat(200)
            ),
            format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 310\r\nConnection: close\r\n\r\nerr\r\n\x00{}",
                "X".repeat(304)
            ),
        ] {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        }
    });

    let transport = ReqwestTransport::builder()
        .allow_insecure_http_for_testing(true)
        .max_response_bytes(64)
        .build()
        .unwrap_or_else(|e| panic!("{e}"));

    // 1. 302 is NOT followed.
    let resp = transport
        .send(HttpRequest::get(format!("http://{addr}/redirect")))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(resp.status, 302);

    // 2. Oversized body (> 64 bytes) rejected with ResponseTooLarge.
    let err = transport
        .send(HttpRequest::get(format!("http://{addr}/big")))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::ResponseTooLarge { limit: 64 }));

    // 3. Control characters stripped and excerpt truncated to <= 256 bytes.
    let big_cap = ReqwestTransport::builder()
        .allow_insecure_http_for_testing(true)
        .max_response_bytes(4096)
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let resp = big_cap
        .send(HttpRequest::get(format!("http://{addr}/err")))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let err = resp.ensure_success().unwrap_err();
    match err {
        Error::HttpStatus { status, category } => {
            assert_eq!(status, 400);
            assert_eq!(category, "bad request");
            let text = format!("{err} {err:?}");
            assert!(!text.contains("err"));
        }
        other => panic!("expected HttpStatus, got {other:?}"),
    }

    let _ = server.await;
}

#[test]
fn manager_supports_all_builtins_and_custom_extend() {
    let manager = SocialiteManager::new().unwrap_or_else(|e| panic!("{e}"));
    for builtin in [
        "google",
        "github",
        "slack",
        "slack-openid",
        "facebook",
        "azure",
        "okta",
        "gitlab",
        "twitch",
        "discord",
        "twitter",
    ] {
        assert!(manager.has_driver(builtin), "missing builtin {builtin}");
        assert!(matches!(
            manager.driver(builtin),
            Err(Error::DriverNotConfigured(_))
        ));
    }
    assert!(matches!(
        manager.driver("nonexistent"),
        Err(Error::UnknownDriver(_))
    ));

    // Register custom OAuth 2.0 driver via extend().
    manager.extend("custom-idp", |cfg, transport| {
        let c = cfg.credentials("custom-idp")?;
        let spec = OAuth2Spec::standard(
            "custom-idp",
            "https://idp.custom.test/authorize",
            "https://idp.custom.test/token",
            "https://idp.custom.test/userinfo",
        );
        Ok(SocialDriver::OAuth2(OAuth2Provider::with_transport_inner(
            c, spec, transport,
        )))
    });
    manager.configure(
        "CUSTOM-IDP",
        DriverConfig::new(
            "cid",
            "csec",
            "https://app.example.test/login/service/custom-idp/callback",
        ),
    );
    manager.configure(
        "twitter",
        DriverConfig::new(
            "tid",
            "tsec",
            "https://app.example.test/login/service/twitter/callback",
        ),
    );

    assert_eq!(manager.active_drivers(), vec!["custom-idp", "twitter"]);
    let custom = manager.oauth2("custom-idp").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(custom.token_url(), "https://idp.custom.test/token");

    assert!(matches!(
        manager.oauth2("twitter"),
        Err(Error::ProtocolMismatch { .. })
    ));
    assert!(matches!(
        manager.oauth1("custom-idp"),
        Err(Error::ProtocolMismatch { .. })
    ));
    let _tw = manager.oauth1("twitter").unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn debug_redaction_covers_all_secret_bearing_types() {
    let tok = OAuth1RequestToken {
        token: "pub-tok".to_owned(),
        token_secret: SecretString::new("very-secret-oauth1"),
    };
    assert!(!format!("{tok:?}").contains("very-secret-oauth1"));

    let cfg = DriverConfig::new("id", "very-secret-client", "https://app.example.test/cb");
    assert!(!format!("{cfg:?}").contains("very-secret-client"));

    let req =
        HttpRequest::get("https://api.example.test/me").header("Authorization", "Bearer super-secret-bearer");
    assert!(!format!("{req:?}").contains("super-secret-bearer"));
}
