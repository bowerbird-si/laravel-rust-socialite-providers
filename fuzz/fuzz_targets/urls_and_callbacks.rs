//! Configuration and callback input validation: Azure `tenant` and `graph_url`, Okta `base_url`
//! and `auth_server_id`, GitLab `instance_uri`, Facebook `graph_version`, Discord avatar
//! extension, `redirect_uri`, custom authorization parameters, `state` and PKCE verifier on the
//! authorization URL and callback, and the logout URLs.
//!
//! Input layout: fields separated by `0x00`.
//! `[tenant, okta_base_url, auth_server_id, gitlab_uri, graph_url, graph_version, avatar_ext,
//! redirect_uri, param_key, param_value, state, verifier, callback_state]`.

#![no_main]

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use laravel_rust_socialite_providers_core::providers::{
    AzureProvider, DiscordProvider, FacebookProvider, GitlabProvider, OktaProvider,
};
use laravel_rust_socialite_providers_core::{
    BoxFuture, DriverConfig, Error, HttpRequest, HttpResponse, HttpTransport, OAuth2Provider,
    ProviderCredentials, SocialiteManager,
};
use libfuzzer_sys::fuzz_target;
use url::Url;

const PROTOCOL_KEYS: &[&str] = &[
    "client_id",
    "redirect_uri",
    "scope",
    "response_type",
    "state",
    "code_challenge",
    "code_challenge_method",
];

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

/// Fails every request: callback checks must reject bad input before any network I/O.
struct NoNetwork;

impl HttpTransport for NoNetwork {
    fn send<'a>(&'a self, _request: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, Error>> {
        Box::pin(async { Err(Error::Transport("network disabled in fuzzing".to_owned())) })
    }
}

fn creds() -> ProviderCredentials {
    ProviderCredentials::new(
        "fuzz-client-id",
        "fuzz-client-secret",
        "https://app.example.test/login/service/fuzz/callback",
    )
    .unwrap_or_else(|_| unreachable!())
}

/// Every endpoint stays on `expected_host` and its path stays under `expected_prefix`.
fn assert_endpoint(url: &str, expected_host: &str, expected_prefix: &str) {
    let parsed = Url::parse(url).unwrap_or_else(|e| panic!("endpoint {url} does not parse: {e}"));
    assert_eq!(parsed.scheme(), "https", "{url}");
    assert_eq!(parsed.host_str(), Some(expected_host), "{url}");
    assert!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "{url}"
    );
    assert!(parsed.fragment().is_none(), "{url}");
    assert!(
        parsed.path().starts_with(expected_prefix),
        "{url} escaped {expected_prefix}"
    );
    assert!(
        !parsed.path().split('/').any(|seg| seg == ".." || seg == "."),
        "{url}"
    );
}

fn assert_provider_endpoints(provider: &OAuth2Provider, host: &str, prefix: &str) {
    assert_endpoint(provider.auth_base_url(), host, prefix);
    assert_endpoint(provider.token_url(), host, prefix);
}

/// Each protocol key appears at most once and `state` round-trips exactly.
fn assert_single_valued(url: &str, state: Option<&str>) {
    let parsed = Url::parse(url).unwrap_or_else(|e| panic!("authorization URL {url}: {e}"));
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    for key in PROTOCOL_KEYS {
        let count = pairs.iter().filter(|(k, _)| k == key).count();
        assert!(count <= 1, "`{key}` appears {count} times in {url}");
    }
    let mut keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
    keys.sort_unstable();
    let before = keys.len();
    keys.dedup();
    assert_eq!(before, keys.len(), "duplicate query key in {url}");
    if let Some(state) = state {
        let sent: Vec<&str> = pairs
            .iter()
            .filter(|(k, _)| k == "state")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(sent, vec![state], "{url}");
    }
}

fuzz_target!(|data: &[u8]| {
    let fields: Vec<String> = data
        .split(|&b| b == 0)
        .map(|f| String::from_utf8_lossy(f).into_owned())
        .collect();
    let field = |i: usize| fields.get(i).map(String::as_str).unwrap_or("");
    let transport: Arc<dyn HttpTransport> = Arc::new(NoNetwork);

    // Azure tenant: a single path segment under login.microsoftonline.com.
    if let Ok(provider) = AzureProvider::new(creds())
        .tenant(field(0))
        .with_transport(Arc::clone(&transport))
        .build()
    {
        let tenant = field(0);
        assert!(!tenant.is_empty() && !tenant.contains(['/', '\\', '?', '#', '@', '%', ' ']));
        assert!(!tenant.contains(".."));
        assert_provider_endpoints(&provider, "login.microsoftonline.com", &format!("/{tenant}/"));
        assert_endpoint(provider.user_url(), "graph.microsoft.com", "/v1.0/me");
    }
    if let Ok(logout) = AzureProvider::new(creds())
        .tenant(field(0))
        .logout_url((!field(7).is_empty()).then(|| field(7)))
    {
        assert_endpoint(&logout, "login.microsoftonline.com", &format!("/{}/", field(0)));
    }
    if let Ok(provider) = AzureProvider::new(creds())
        .graph_url(field(4))
        .with_transport(Arc::clone(&transport))
        .build()
    {
        let parsed = Url::parse(provider.user_url()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(parsed.scheme(), "https");
        assert!(parsed.query().is_none() && parsed.fragment().is_none());
        assert!(parsed.username().is_empty() && parsed.password().is_none());
    }

    // Okta base_url and auth_server_id: every endpoint stays on the configured host.
    let okta = OktaProvider::new(creds(), field(1))
        .auth_server_id(field(2))
        .with_transport(Arc::clone(&transport));
    if let Ok(provider) = okta.clone().build() {
        let base = Url::parse(field(1).trim()).unwrap_or_else(|e| panic!("accepted base_url: {e}"));
        let host = base.host_str().unwrap_or_default().to_owned();
        assert_provider_endpoints(&provider, &host, base.path().trim_end_matches('/'));
        assert_endpoint(provider.user_url(), &host, base.path().trim_end_matches('/'));
        if let Ok(logout) = okta.logout_url("id-token", Some(field(7)), Some(field(10))) {
            assert_endpoint(&logout, &host, base.path().trim_end_matches('/'));
        }
    }

    // GitLab instance_uri.
    if let Ok(provider) = GitlabProvider::new(creds())
        .instance_uri(field(3))
        .with_transport(Arc::clone(&transport))
        .build()
    {
        let base = Url::parse(field(3).trim()).unwrap_or_else(|e| panic!("accepted instance_uri: {e}"));
        let host = base.host_str().unwrap_or_default().to_owned();
        assert_provider_endpoints(&provider, &host, base.path().trim_end_matches('/'));
        assert_endpoint(provider.user_url(), &host, base.path().trim_end_matches('/'));
    }

    // Facebook Graph version and Discord avatar extension.
    if let Ok(provider) = FacebookProvider::new(creds())
        .graph_version(field(5))
        .with_transport(Arc::clone(&transport))
        .build()
    {
        assert_endpoint(
            provider.token_url(),
            "graph.facebook.com",
            &format!("/{}/", field(5)),
        );
        assert_endpoint(
            provider.auth_base_url(),
            "www.facebook.com",
            &format!("/{}/", field(5)),
        );
    }
    if let Ok(provider) = DiscordProvider::new(creds())
        .avatar_default_extension(field(6))
        .with_transport(Arc::clone(&transport))
        .build()
    {
        assert!(field(6).bytes().all(|b| b.is_ascii_alphanumeric()));
        let mut raw = serde_json::Map::new();
        raw.insert("id".to_owned(), field(8).into());
        raw.insert("avatar".to_owned(), field(9).into());
        raw.insert("username".to_owned(), "u".into());
        raw.insert("discriminator".to_owned(), "0".into());
        if let Ok(profile) = provider.map_raw_user(raw)
            && let Some(avatar) = profile.avatar
        {
            assert_endpoint(&avatar, "cdn.discordapp.com", "/avatars/");
            assert_eq!(
                Url::parse(&avatar)
                    .map(|u| u.path_segments().map(Iterator::count))
                    .ok()
                    .flatten(),
                Some(3)
            );
        }
    }

    // redirect_uri validation.
    if ProviderCredentials::new("id", "secret", field(7)).is_ok() {
        let parsed = Url::parse(field(7).trim()).unwrap_or_else(|e| panic!("accepted redirect_uri: {e}"));
        assert!(matches!(parsed.scheme(), "http" | "https"));
        assert!(parsed.host_str().is_some() && parsed.fragment().is_none());
        assert!(!field(7).bytes().any(|b| b < 0x20 || b == 0x7f));
    }

    // Authorization URL with custom parameters, state and PKCE, for every driver.
    let manager = SocialiteManager::with_transport(Arc::clone(&transport));
    for driver in [
        "google",
        "github",
        "slack",
        "slack-openid",
        "discord",
        "facebook",
        "twitch",
    ] {
        manager.configure(
            driver,
            DriverConfig::new(
                "fuzz-client-id",
                "fuzz-client-secret",
                "https://app.example.test/cb",
            ),
        );
        let Ok(provider) = manager.oauth2(driver) else {
            continue;
        };
        let provider = match provider.clone().with_param(field(8), field(9)) {
            Ok(p) => p,
            Err(_) => provider,
        };
        let state = field(10);
        let verifier = (!field(11).is_empty()).then(|| field(11));
        if let Ok(url) = provider.authorization_url_with_state(Some(state), verifier) {
            assert!(url.starts_with(provider.auth_base_url()));
            assert_single_valued(&url, Some(state));
        }
        if let Ok(auth) = provider.authorization_request() {
            assert_single_valued(&auth.url, auth.state.as_ref().map(|s| s.expose()));
        }

        // The callback: anything but an exact, non-empty state match is rejected before I/O.
        let expected = (!state.is_empty()).then_some(state);
        let received = Some(field(12));
        let result = block_on(provider.exchange_code("code", received, expected, verifier));
        let matches = expected.is_some_and(|e| Some(e) == received);
        if !matches {
            assert!(
                matches!(result, Err(Error::StateMismatch)),
                "{driver}: {result:?}"
            );
        } else {
            assert!(!matches!(result, Ok(_)), "network is disabled");
        }
    }
});
