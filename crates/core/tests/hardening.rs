//! Security hardening regressions from the pre-release audit: PKCE verifier validation,
//! single-valued authorization parameters, secret-free error strings, OAuth 1.0a response
//! parsing, honest `email_verified` mapping, and `Debug` redaction.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use laravel_rust_socialite_providers_core::oauth1::parse_token_response;
use laravel_rust_socialite_providers_core::providers::{
    AzureProvider, DiscordProvider, FacebookProvider, GithubProvider, GoogleProvider, OktaProvider,
    SlackOpenIdProvider, SlackProvider, TwitterProvider,
};
use laravel_rust_socialite_providers_core::{
    BoxFuture, Error, HttpRequest, HttpResponse, HttpTransport, OAuth1Authorization, OAuth1RequestToken,
    OAuth2Authorization, OAuth2Provider, OAuth2Spec, OAuth2Token, ProviderCredentials, ReqwestTransport,
    SecretString, SocialUser,
};
use serde_json::{Value, json};
use url::Url;

const CLIENT_SECRET: &str = "cs-very-secret-client-value";
const CODE: &str = "auth-code-very-secret-value";
const VERIFIER: &str = "verifierverifierverifierverifierverifier-._~0123";

struct Mock {
    recorded: Mutex<Vec<HttpRequest>>,
    responses: Mutex<VecDeque<(u16, Vec<u8>)>>,
}

impl Mock {
    fn new(responses: Vec<(u16, Vec<u8>)>) -> Arc<Self> {
        Arc::new(Self {
            recorded: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
        })
    }

    fn recorded(&self) -> Vec<HttpRequest> {
        self.recorded.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl HttpTransport for Mock {
    fn send<'a>(&'a self, request: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, Error>> {
        Box::pin(async move {
            if let Ok(mut log) = self.recorded.lock() {
                log.push(request);
            }
            let next = self.responses.lock().ok().and_then(|mut q| q.pop_front());
            match next {
                Some((status, body)) => Ok(HttpResponse { status, body }),
                None => Err(Error::Transport("no queued response".to_owned())),
            }
        })
    }
}

fn json_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

fn creds(driver: &str) -> ProviderCredentials {
    ProviderCredentials::new(
        format!("{driver}-client-id"),
        CLIENT_SECRET,
        format!("https://app.example.test/login/service/{driver}/callback"),
    )
    .unwrap_or_else(|e| panic!("valid credentials: {e}"))
}

fn query_values(url: &str, key: &str) -> Vec<String> {
    Url::parse(url)
        .unwrap_or_else(|e| panic!("{url}: {e}"))
        .query_pairs()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .collect()
}

fn obj(value: Value) -> serde_json::Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

#[tokio::test]
async fn pkce_verifier_must_be_rfc7636() {
    let google = GoogleProvider::new(creds("google")).build().unwrap();

    // Generated values are well-formed and fresh on every call.
    let first = google.authorization_request().unwrap();
    let second = google.authorization_request().unwrap();
    let verifier = first.pkce_verifier.as_ref().unwrap().expose();
    assert!((43..=128).contains(&verifier.len()));
    assert!(
        verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    );
    assert!(first.state.as_ref().unwrap().len() >= 43);
    assert_ne!(first.state, second.state);
    assert_ne!(first.pkce_verifier, second.pkce_verifier);

    let too_short = "a".repeat(42);
    let too_long = "a".repeat(129);
    let bad_char = format!("{}+", "a".repeat(43));
    let space = format!("{} ", "a".repeat(43));
    for bad in [
        too_short.as_str(),
        too_long.as_str(),
        bad_char.as_str(),
        space.as_str(),
    ] {
        assert!(matches!(
            google.authorization_url_with_state(Some("s"), Some(bad)),
            Err(Error::InvalidPkceVerifier)
        ));
        assert!(matches!(
            google.exchange_code(CODE, Some("s"), Some("s"), Some(bad)).await,
            Err(Error::InvalidPkceVerifier)
        ));
    }
    assert!(
        google
            .authorization_url_with_state(Some("s"), Some(VERIFIER))
            .is_ok()
    );
    assert!(
        google
            .authorization_url_with_state(Some("s"), Some(&"a".repeat(128)))
            .is_ok()
    );

    // State is checked before anything else, including an empty expected value.
    assert!(matches!(
        google
            .exchange_code(CODE, Some(""), Some(""), Some(VERIFIER))
            .await,
        Err(Error::StateMismatch)
    ));
    assert!(matches!(
        google
            .exchange_code(CODE, Some("abc"), Some("abd"), Some(VERIFIER))
            .await,
        Err(Error::StateMismatch)
    ));
    assert!(matches!(
        google
            .exchange_code(CODE, Some("abc"), None, Some(VERIFIER))
            .await,
        Err(Error::StateMismatch)
    ));
}

#[test]
fn custom_parameters_replace_protocol_fields_instead_of_duplicating() {
    // PHP `array_merge`: a custom `scope` replaces the generated one; it is never sent twice.
    let github = GithubProvider::new(creds("github"))
        .build()
        .unwrap()
        .with_param("scope", "read:user")
        .unwrap();
    let url = github.authorization_url_with_state(Some("s"), None).unwrap();
    assert_eq!(query_values(&url, "scope"), vec!["read:user"]);
    for key in ["client_id", "redirect_uri", "response_type", "state"] {
        assert_eq!(query_values(&url, key).len(), 1, "{key} appears once");
    }

    // Slack user-token mode forces `scope=""` after the merge, like PHP's getCodeFields().
    let slack = SlackProvider::new(creds("slack"))
        .build()
        .unwrap()
        .with_param("scope", "chat:write")
        .unwrap();
    let url = slack.authorization_url_with_state(Some("s"), None).unwrap();
    assert_eq!(query_values(&url, "scope"), vec![""]);
    assert_eq!(query_values(&url, "user_scope").len(), 1);

    // Discord's provider-level `prompt=none` is applied after the merge, as in PHP.
    let discord = DiscordProvider::new(creds("discord"))
        .build()
        .unwrap()
        .with_param("prompt", "consent")
        .unwrap();
    let url = discord.authorization_url_with_state(Some("s"), None).unwrap();
    assert_eq!(query_values(&url, "prompt"), vec!["none"]);

    // Reserved keys stay rejected, including with control characters or empty names.
    let google = GoogleProvider::new(creds("google")).build().unwrap();
    for key in ["", "state\n", "Code_Verifier", "REDIRECT_URI"] {
        assert!(matches!(
            google.clone().with_param(key, "x"),
            Err(Error::ReservedParameter { .. })
        ));
    }
}

#[tokio::test]
async fn token_endpoint_errors_never_echo_secrets() {
    // A provider that echoes the form body (raw and URL-encoded) in a 400 response.
    let echoed = format!(
        "{{\"error\":\"invalid_grant\",\"echo\":\"client_secret={CLIENT_SECRET}&code={CODE}&code_verifier={}\"}}",
        url::form_urlencoded::byte_serialize(VERIFIER.as_bytes()).collect::<String>()
    );
    let mock = Mock::new(vec![(400, echoed.into_bytes())]);
    let google = GoogleProvider::new(creds("google"))
        .with_transport(mock)
        .build()
        .unwrap();
    let err = google
        .exchange_code(CODE, Some("s"), Some("s"), Some(VERIFIER))
        .await
        .unwrap_err();
    let text = format!("{err} {err:?}");
    assert!(matches!(
        err,
        Error::HttpStatus {
            status: 400,
            category: "bad request"
        }
    ));
    assert!(
        !text.contains("invalid_grant"),
        "provider body must not echo: {text}"
    );
    for secret in [CLIENT_SECRET, CODE, VERIFIER] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }

    // Okta refresh sends an Authorization: Basic header; even if the provider or a gateway echoes
    // the base64 Basic header and a newly issued token in a 401 body, neither leaks into Display
    // or Debug.
    let basic_header = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        format!("client-okta:{CLIENT_SECRET}"),
    );
    let okta_refresh = "okta-secret-refresh-token";
    let okta_new_token = "newly-minted-access-token";
    let mock = Mock::new(vec![(
        401,
        format!(
            "echo Authorization: Basic {basic_header} refresh={okta_refresh} access_token={okta_new_token}"
        )
        .into_bytes(),
    )]);
    let okta = OktaProvider::new(creds("okta"), "https://dev-123.okta.test")
        .with_transport(mock)
        .build()
        .unwrap();
    let err = okta.refresh_token(okta_refresh).await.unwrap_err();
    let text = format!("{err} {err:?}");
    assert!(matches!(
        err,
        Error::HttpStatus {
            status: 401,
            category: "unauthorized"
        }
    ));
    for secret in [
        basic_header.as_str(),
        CLIENT_SECRET,
        okta_refresh,
        okta_new_token,
        "Basic",
    ] {
        assert!(
            !text.contains(secret),
            "{secret} leaked from Okta refresh error: {text}"
        );
    }

    // A 200 whose body is a bare JSON string must not be quoted back by serde_json.
    let leaked = "gho_leaked_access_token_value";
    let mock = Mock::new(vec![(200, format!("\"{leaked}\"").into_bytes())]);
    let github = GithubProvider::new(creds("github"))
        .with_transport(mock)
        .build()
        .unwrap();
    let err = github
        .exchange_code(CODE, Some("s"), Some("s"), Some(VERIFIER))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidTokenResponse(_)));
    assert!(!format!("{err} {err:?}").contains(leaked));

    // Malformed JSON with a token inside it.
    let mock = Mock::new(vec![(
        200,
        format!("{{\"access_token\": \"{leaked}\", oops").into_bytes(),
    )]);
    let github = GithubProvider::new(creds("github"))
        .with_transport(mock)
        .build()
        .unwrap();
    let err = github
        .exchange_code(CODE, Some("s"), Some("s"), Some(VERIFIER))
        .await
        .unwrap_err();
    assert!(!format!("{err} {err:?}").contains(leaked));

    // Refresh errors redact the refresh token and client secret.
    let refresh = "rt-very-secret-refresh-value";
    let mock = Mock::new(vec![(
        401,
        format!("bad refresh_token={refresh} for {CLIENT_SECRET}").into_bytes(),
    )]);
    let google = GoogleProvider::new(creds("google"))
        .with_transport(mock)
        .build()
        .unwrap();
    let err = google.refresh_token(refresh).await.unwrap_err();
    let text = format!("{err} {err:?}");
    assert!(!text.contains(refresh) && !text.contains(CLIENT_SECRET), "{text}");
}

#[tokio::test]
async fn userinfo_errors_never_echo_the_access_token() {
    let token = "ya29-very-secret-access-token";
    for (driver, provider) in [
        (
            "google",
            GoogleProvider::new(creds("google"))
                .with_transport(Mock::new(vec![(
                    401,
                    format!("invalid token {token} (Bearer {token})").into_bytes(),
                )]))
                .build()
                .unwrap(),
        ),
        (
            "facebook",
            FacebookProvider::new(creds("facebook"))
                .with_transport(Mock::new(vec![(
                    400,
                    format!("access_token={token}").into_bytes(),
                )]))
                .build()
                .unwrap(),
        ),
        (
            "azure",
            AzureProvider::new(creds("azure"))
                .with_transport(Mock::new(vec![(200, format!("[\"{token}\"]").into_bytes())]))
                .build()
                .unwrap(),
        ),
    ] {
        let err = provider.user_from_token(token).await.unwrap_err();
        let text = format!("{err} {err:?}");
        assert!(!text.contains(token), "{driver} leaked the token: {text}");
    }
}

#[tokio::test]
async fn transport_errors_omit_the_request_url() {
    let transport = ReqwestTransport::builder()
        .allow_insecure_http_for_testing(true)
        .connect_timeout(std::time::Duration::from_secs(2))
        .build()
        .unwrap();
    // Port 9 (discard) is closed on test machines, so the connection fails.
    let err = transport
        .send(HttpRequest::get(
            "http://127.0.0.1:9/me?access_token=leaky-query-token&appsecret_proof=leaky-proof",
        ))
        .await
        .unwrap_err();
    let text = format!("{err} {err:?}");
    assert!(matches!(err, Error::Transport(_)));
    assert!(
        !text.contains("leaky-query-token") && !text.contains("leaky-proof"),
        "{text}"
    );
    assert!(!text.contains("127.0.0.1"), "{text}");

    // The default transport refuses plain HTTP for any request, including custom drivers.
    let strict = ReqwestTransport::new().unwrap();
    assert!(!strict.allows_insecure_http());
    let spec = OAuth2Spec::standard(
        "insecure-idp",
        "https://idp.example.test/authorize",
        "http://idp.example.test/token",
        "https://idp.example.test/userinfo",
    );
    let custom = OAuth2Provider::with_transport_inner(creds("insecure-idp"), spec, Arc::new(strict));
    let err = custom
        .exchange_code(CODE, Some("s"), Some("s"), Some(VERIFIER))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidUrl { .. }), "{err:?}");
}

#[tokio::test]
async fn oauth1_token_responses_are_strict_and_errors_redacted() {
    // Repeated parameters are ambiguous and rejected.
    for body in [
        &b"oauth_token=a&oauth_token=b&oauth_token_secret=s&oauth_callback_confirmed=true"[..],
        b"oauth_token=a&oauth_token_secret=s&oauth_callback_confirmed=false&oauth_callback_confirmed=true",
    ] {
        assert!(matches!(
            parse_token_response(body),
            Err(Error::InvalidTokenResponse(_))
        ));
    }
    assert!(matches!(
        parse_token_response(b"oauth_token=\xff"),
        Err(Error::InvalidTokenResponse(_))
    ));
    // Malformed percent-encoding, non-UTF-8 percent-decoded bytes, and >64 fields are rejected.
    assert!(matches!(
        parse_token_response(b"oauth_token=bad%ZZ&oauth_token_secret=s"),
        Err(Error::InvalidTokenResponse(_))
    ));
    assert!(matches!(
        parse_token_response(b"oauth_token=bad%2&oauth_token_secret=s"),
        Err(Error::InvalidTokenResponse(_))
    ));
    assert!(matches!(
        parse_token_response(b"oauth_token=%FF&oauth_token_secret=s"),
        Err(Error::InvalidTokenResponse(_))
    ));
    let too_many: String = (0..65)
        .map(|i| format!("k{i}=v{i}"))
        .collect::<Vec<_>>()
        .join("&");
    assert!(matches!(
        parse_token_response(too_many.as_bytes()),
        Err(Error::InvalidTokenResponse(_))
    ));
    let (_, _, confirmed) = parse_token_response(b"oauth_callback_confirmed=TRUE").unwrap();
    assert!(!confirmed, "only the exact value `true` confirms the callback");

    // RFC 5849 Section 3.4.1.3.1: `oauth_signature` is excluded from BOTH explicit parameters
    // and URI query parameters.
    let base_sig = laravel_rust_socialite_providers_core::oauth1::hmac_sha1_sign(
        "POST",
        "https://api.twitter.com/oauth/request_token?foo=bar",
        &[("oauth_consumer_key", "k"), ("oauth_nonce", "n")],
        "secret",
        None,
    )
    .unwrap();
    let with_query_sig = laravel_rust_socialite_providers_core::oauth1::hmac_sha1_sign(
        "POST",
        "https://api.twitter.com/oauth/request_token?foo=bar&oauth_signature=must-be-ignored",
        &[
            ("oauth_consumer_key", "k"),
            ("oauth_nonce", "n"),
            ("oauth_signature", "also-ignored"),
        ],
        "secret",
        None,
    )
    .unwrap();
    assert_eq!(base_sig, with_query_sig);

    let twitter = |responses| {
        TwitterProvider::new(creds("twitter"))
            .with_transport(Mock::new(responses))
            .build()
            .unwrap()
    };
    let dup = twitter(vec![(
        200,
        b"oauth_token=t&oauth_token_secret=s&oauth_callback_confirmed=true&oauth_callback_confirmed=true"
            .to_vec(),
    )]);
    assert!(matches!(
        dup.request_token().await,
        Err(Error::InvalidTokenResponse(_))
    ));
    let missing = twitter(vec![(200, b"oauth_token=t&oauth_token_secret=s".to_vec())]);
    assert!(matches!(
        missing.request_token().await,
        Err(Error::CallbackNotConfirmed)
    ));

    // The access-token step redacts the verifier and the request token secret if echoed.
    let stored = OAuth1RequestToken {
        token: "req-token".to_owned(),
        token_secret: SecretString::new("req-token-secret-value"),
    };
    let echo = twitter(vec![(
        401,
        format!("bad oauth_verifier=verifier-secret-value secret=req-token-secret-value {CLIENT_SECRET}")
            .into_bytes(),
    )]);
    let err = echo
        .user_from_callback("req-token", "verifier-secret-value", stored.clone())
        .await
        .unwrap_err();
    let text = format!("{err} {err:?}");
    for secret in ["verifier-secret-value", "req-token-secret-value", CLIENT_SECRET] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }

    // An empty stored token never matches, even against an empty callback token.
    let empty = OAuth1RequestToken {
        token: String::new(),
        token_secret: SecretString::new("x"),
    };
    let tw = twitter(vec![]);
    assert!(matches!(
        tw.user_from_callback("t", "v", empty).await,
        Err(Error::StateMismatch)
    ));
    assert!(matches!(
        tw.user_from_callback("", "v", stored.clone()).await,
        Err(Error::MissingOAuth1Verifier)
    ));
    assert!(matches!(
        tw.user_from_callback("req-token-x", "v", stored).await,
        Err(Error::StateMismatch)
    ));
}

#[tokio::test]
async fn email_verified_reflects_only_explicit_provider_claims() {
    let google = GoogleProvider::new(creds("google")).build().unwrap();
    let verified = google
        .map_raw_user(obj(
            json!({"sub": "1", "email": "a@x.test", "email_verified": true}),
        ))
        .unwrap();
    assert_eq!(verified.email_verified, Some(true));
    let unverified = google
        .map_raw_user(obj(
            json!({"sub": "1", "email": "a@x.test", "email_verified": "false"}),
        ))
        .unwrap();
    assert_eq!(unverified.email_verified, Some(false));
    let odd = google
        .map_raw_user(obj(json!({"sub": "1", "email": "a@x.test", "email_verified": 1})))
        .unwrap();
    assert_eq!(odd.email_verified, None);
    // No email means no verification claim, whatever the payload says.
    let no_email = google
        .map_raw_user(obj(json!({"sub": "1", "email_verified": true})))
        .unwrap();
    assert_eq!(no_email.email_verified, None);
    // Google identity comes from `sub` only (PHP parity), never from another field.
    assert!(google.map_raw_user(obj(json!({"id": "1"}))).is_err());

    let discord = DiscordProvider::new(creds("discord")).build().unwrap();
    let mapped = discord
        .map_raw_user(obj(json!({
            "id": "80351110224678912", "username": "n", "discriminator": "0",
            "email": "n@x.test", "verified": false
        })))
        .unwrap();
    assert_eq!(mapped.email_verified, Some(false));

    let slack_oidc = SlackOpenIdProvider::new(creds("slack-openid")).build().unwrap();
    let mapped = slack_oidc
        .map_raw_user(obj(
            json!({"sub": "U1", "email": "s@x.test", "email_verified": true}),
        ))
        .unwrap();
    assert_eq!(mapped.email_verified, Some(true));

    // Azure: tenant-controlled UPN, never reported as verified even if a claim is present.
    let azure = AzureProvider::new(creds("azure")).build().unwrap();
    let mapped = azure
        .map_raw_user(obj(json!({
            "id": "a", "displayName": "A", "userPrincipalName": "victim@x.test",
            "mail": "victim@x.test", "email_verified": true
        })))
        .unwrap();
    assert_eq!(mapped.email_verified, None);

    // GitHub with `user:email`: the public `/user` address is replaced by the primary verified one
    // (PHP parity), and dropped when there is none.
    for (emails, expected) in [
        (
            json!([
                {"email": "public@x.test", "primary": false, "verified": true},
                {"email": "primary@x.test", "primary": true, "verified": true}
            ]),
            Some("primary@x.test"),
        ),
        (
            json!([{"email": "public@x.test", "primary": true, "verified": false}]),
            None,
        ),
        (
            json!([{"email": "public@x.test", "primary": "true", "verified": "true"}]),
            None,
        ),
        (json!({"message": "not an array"}), None),
    ] {
        let mock = Mock::new(vec![
            (200, json_bytes(&json!({"access_token": "gho_x"}))),
            (
                200,
                json_bytes(&json!({"id": 1, "login": "o", "email": "public@x.test"})),
            ),
            (200, json_bytes(&emails)),
        ]);
        let github = GithubProvider::new(creds("github"))
            .with_transport(mock)
            .build()
            .unwrap();
        let user = github
            .exchange_code(CODE, Some("s"), Some("s"), Some(VERIFIER))
            .await
            .unwrap();
        assert_eq!(user.email.as_deref(), expected, "emails payload {emails}");
        assert_eq!(user.email_verified, None);
        assert_eq!(user.raw.get("email").and_then(Value::as_str), expected);
    }

    // Without `user:email`, `/user/emails` is not called and the public address is kept.
    let mock = Mock::new(vec![
        (200, json_bytes(&json!({"access_token": "gho_x"}))),
        (
            200,
            json_bytes(&json!({"id": 1, "login": "o", "email": "public@x.test"})),
        ),
    ]);
    let github = GithubProvider::new(creds("github"))
        .with_transport(mock.clone())
        .build()
        .unwrap()
        .set_scopes(["read:user"]);
    let user = github
        .exchange_code(CODE, Some("s"), Some("s"), Some(VERIFIER))
        .await
        .unwrap();
    assert_eq!(user.email.as_deref(), Some("public@x.test"));
    assert_eq!(mock.recorded().len(), 2);
}

#[tokio::test]
async fn debug_output_redacts_every_secret() {
    let auth = OAuth2Authorization {
        url: "https://idp.example.test/authorize?client_id=c&state=state-secret-value&code_challenge=cc"
            .to_owned(),
        state: Some(SecretString::new("state-secret-value")),
        pkce_verifier: Some(SecretString::new("verifier-secret-value")),
    };
    let dbg = format!("{auth:?}");
    assert!(!dbg.contains("state-secret-value") && !dbg.contains("verifier-secret-value"));
    assert!(dbg.contains("client_id=[REDACTED]"));

    let auth1 = OAuth1Authorization {
        url: "https://api.twitter.com/oauth/authenticate?oauth_token=tmp-token-value".to_owned(),
        request_token: OAuth1RequestToken {
            token: "tmp-token-value".to_owned(),
            token_secret: SecretString::new("tmp-secret-value"),
        },
    };
    let dbg = format!("{auth1:?}");
    assert!(!dbg.contains("tmp-token-value") && !dbg.contains("tmp-secret-value"));

    let token = OAuth2Token {
        access_token: SecretString::new("at-secret-value"),
        refresh_token: Some(SecretString::new("rt-secret-value")),
        expires_in: Some(1),
        approved_scopes: vec![],
    };
    let dbg = format!("{token:?}");
    assert!(!dbg.contains("at-secret-value") && !dbg.contains("rt-secret-value"));

    let mut raw_with_secret = serde_json::Map::new();
    raw_with_secret.insert(
        "sensitive_claim".to_owned(),
        serde_json::Value::String("raw-provider-secret-value".to_owned()),
    );
    let user = SocialUser {
        id: "1".to_owned(),
        nickname: None,
        name: None,
        email: None,
        email_verified: None,
        avatar: None,
        token: SecretString::new("at-secret-value"),
        token_secret: Some(SecretString::new("ts-secret-value")),
        refresh_token: Some(SecretString::new("rt-secret-value")),
        expires_in: None,
        approved_scopes: vec![],
        raw: raw_with_secret.clone(),
    };
    let dbg = format!("{user:?}");
    for s in [
        "at-secret-value",
        "ts-secret-value",
        "rt-secret-value",
        "raw-provider-secret-value",
    ] {
        assert!(!dbg.contains(s), "{s} leaked in SocialUser Debug: {dbg}");
    }
    assert!(
        dbg.contains("sensitive_claim"),
        "expected raw key metadata: {dbg}"
    );

    let driver_cfg = laravel_rust_socialite_providers_core::DriverConfig::new(
        "cid",
        "cfg-client-secret",
        "https://app.example.test/callback",
    )
    .with_option("private_opt", "cfg-option-secret-value");
    let cfg_dbg = format!("{driver_cfg:?}");
    assert!(!cfg_dbg.contains("cfg-client-secret") && !cfg_dbg.contains("cfg-option-secret-value"));
    assert!(cfg_dbg.contains("private_opt"));

    let http_resp = HttpResponse {
        status: 200,
        body: b"{\"access_token\":\"http-response-body-secret\"}".to_vec(),
    };
    let resp_dbg = format!("{http_resp:?}");
    assert!(!resp_dbg.contains("http-response-body-secret"), "{resp_dbg}");
    assert!(resp_dbg.contains("body_len"));

    let provider = GoogleProvider::new(creds("google")).build().unwrap();
    assert!(!format!("{provider:?}").contains(CLIENT_SECRET));
    let twitter = TwitterProvider::new(creds("twitter")).build().unwrap();
    assert!(!format!("{twitter:?}").contains(CLIENT_SECRET));
    assert!(!format!("{:?}", creds("x")).contains(CLIENT_SECRET));

    let req = HttpRequest::get("https://graph.example.test/me?access_token=q-token-value&fields=name#frag")
        .header("Proxy-Authorization", "Basic proxy-secret-value")
        .header("cookie", "session=cookie-secret-value")
        .header("AUTHORIZATION", "Bearer bearer-secret-value")
        .form(vec![("client_secret".to_owned(), "form-secret-value".to_owned())]);
    let dbg = format!("{req:?}");
    for s in [
        "q-token-value",
        "proxy-secret-value",
        "cookie-secret-value",
        "bearer-secret-value",
        "form-secret-value",
        "frag",
    ] {
        assert!(!dbg.contains(s), "{s} in {dbg}");
    }
    assert!(dbg.contains("access_token=[REDACTED]"));

    // Facebook sends access_token and appsecret_proof in the query; neither shows in Debug.
    let mock = Mock::new(vec![(200, json_bytes(&json!({"id": "1", "name": "F"})))]);
    let facebook = FacebookProvider::new(creds("facebook"))
        .with_transport(mock.clone())
        .build()
        .unwrap();
    facebook.user_from_token("fb-access-token-value").await.unwrap();
    let recorded = mock.recorded();
    assert!(recorded[0].url.contains("appsecret_proof="));
    let dbg = format!("{:?}", recorded[0]);
    assert!(!dbg.contains("fb-access-token-value"));
    assert!(
        !dbg.contains(&laravel_rust_socialite_providers_core::hmac_sha256_hex(
            CLIENT_SECRET,
            "fb-access-token-value"
        ))
    );
}

#[tokio::test]
async fn empty_user_identifiers_are_rejected() {
    let github = GithubProvider::new(creds("github")).build().unwrap();
    for raw in [json!({"id": ""}), json!({"id": "   "})] {
        assert!(matches!(
            github.map_raw_user(obj(raw)),
            Err(Error::InvalidUserResponse(_))
        ));
    }
    let twitter = TwitterProvider::new(creds("twitter")).build().unwrap();
    assert!(matches!(
        twitter.map_raw_user(obj(json!({"id_str": ""}))),
        Err(Error::InvalidUserResponse(_))
    ));
    let mock = Mock::new(vec![(200, json_bytes(&json!({"sub": ""})))]);
    let google = GoogleProvider::new(creds("google"))
        .with_transport(mock)
        .build()
        .unwrap();
    assert!(matches!(
        google.user_from_token("tok").await,
        Err(Error::InvalidUserResponse(_))
    ));
}

#[test]
fn custom_url_and_endpoint_query_invariants() {
    // Path traversal after a second `://` delimiter, missing `://`, or `://` hidden inside path
    // must be rejected.
    for bad in [
        "https://idp.example.test/a://b/../c",
        "https:idp.example.test/a/../b",
        "https:idp.example.test/a/../b://c",
        "https://idp.example.test/a%2e%2e/b",
        "https://idp.example.test/a\\..\\b",
    ] {
        assert!(
            OktaProvider::new(creds("okta"), bad).build().is_err(),
            "expected Okta base_url `{bad}` to be rejected"
        );
    }

    // Custom OAuth 2.0 auth_url with reserved, duplicate, or colliding query keys is rejected.
    for (auth_url, extra_param) in [
        ("https://idp.example.test/authorize?state=evil", None),
        ("https://idp.example.test/authorize?foo=1&foo=2", None),
        (
            "https://idp.example.test/authorize?prompt=none",
            Some(("prompt", "consent")),
        ),
    ] {
        let spec = OAuth2Spec::standard(
            "custom",
            auth_url,
            "https://idp.example.test/token",
            "https://idp.example.test/userinfo",
        );
        let mut provider = OAuth2Provider::new(creds("custom"), spec).unwrap();
        if let Some((k, v)) = extra_param {
            provider = provider.with_param(k, v).unwrap();
        }
        assert!(
            provider.authorization_url_with_state(Some("s"), None).is_err(),
            "expected auth_url `{auth_url}` to be rejected"
        );
    }
}
