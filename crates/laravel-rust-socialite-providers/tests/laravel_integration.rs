//! Laravel for Rust `0.2` adapter integration tests (`SocialiteConfig` and
//! `SocialiteServiceProvider`).

use std::sync::Arc;

use laravel::Application;
use laravel::config::Env;
use laravel_rust_socialite_providers::{
    BoxFuture, DriverConfig, Error, HttpRequest, HttpResponse, HttpTransport, OAuth2Provider, OAuth2Spec,
    SocialDriver, SocialiteConfig, SocialiteManager, SocialiteServiceProvider,
};
use serde_json::json;

struct StaticJsonTransport(serde_json::Value);

impl HttpTransport for StaticJsonTransport {
    fn send<'a>(&'a self, _request: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, Error>> {
        let body = serde_json::to_vec(&self.0).unwrap_or_default();
        Box::pin(async move { Ok(HttpResponse { status: 200, body }) })
    }
}

#[test]
fn config_loads_bookstack_env_variables_and_ignores_false_sentinels() {
    let env = Env::from_iter([
        ("APP_URL", "https://wiki.example.test"),
        ("GOOGLE_APP_ID", "g-id"),
        ("GOOGLE_APP_SECRET", "g-secret"),
        ("GOOGLE_SELECT_ACCOUNT", "true"),
        ("AZURE_APP_ID", "az-id"),
        ("AZURE_APP_SECRET", "az-secret"),
        ("AZURE_TENANT", "contoso.onmicrosoft.com"),
        ("OKTA_APP_ID", "ok-id"),
        ("OKTA_APP_SECRET", "ok-secret"),
        ("OKTA_BASE_URL", "https://dev-123.okta.com"),
        ("GITLAB_APP_ID", "gl-id"),
        ("GITLAB_APP_SECRET", "gl-secret"),
        ("GITLAB_BASE_URI", "https://git.example.test"),
        ("TWITTER_APP_ID", "tw-id"),
        ("TWITTER_APP_SECRET", "tw-secret"),
        // Unconfigured sentinel matching BookStack's `env('GITHUB_APP_ID', false)`
        ("GITHUB_APP_ID", "false"),
        ("GITHUB_APP_SECRET", "false"),
    ]);

    let config = SocialiteConfig::from_env(&env);
    assert_eq!(config.callback_base_url, "https://wiki.example.test");
    assert!(config.driver("github").is_none());

    let manager = config.build_manager().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        manager.active_drivers(),
        vec!["azure", "gitlab", "google", "okta", "twitter"]
    );

    let google = manager.oauth2("google").unwrap_or_else(|e| panic!("{e}"));
    let url = google
        .authorization_url_with_state(Some("st"), None)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(url.contains("prompt=select_account"));
    assert!(url.contains("wiki.example.test%2Flogin%2Fservice%2Fgoogle%2Fcallback"));

    let azure = manager.oauth2("azure").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        azure.token_url(),
        "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token"
    );

    let okta = manager.oauth2("okta").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(okta.token_url(), "https://dev-123.okta.com/oauth2/v1/token");

    let gitlab = manager.oauth2("gitlab").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(gitlab.token_url(), "https://git.example.test/oauth/token");
}

#[tokio::test]
async fn service_provider_registers_manager_singleton_and_custom_extensions() {
    let mock = Arc::new(StaticJsonTransport(json!({
        "sub": "custom-user-1",
        "name": "Custom User",
        "email": "custom@example.test"
    })));

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SocialiteServiceProvider::new().with_transport(mock).extend(
                "corp",
                |cfg, transport| {
                    let creds = cfg.credentials("corp")?;
                    let spec = OAuth2Spec::standard(
                        "corp",
                        "https://sso.corp.test/authorize",
                        "https://sso.corp.test/token",
                        "https://sso.corp.test/userinfo",
                    );
                    Ok(SocialDriver::OAuth2(OAuth2Provider::with_transport_inner(
                        creds, spec, transport,
                    )))
                },
            ));
        })
        .with_config(|config, _| {
            let socialite = config.section_mut::<SocialiteConfig>();
            socialite.set_driver(
                "corp",
                DriverConfig::new(
                    "corp-id",
                    "corp-secret",
                    "https://app.example.test/login/service/corp/callback",
                ),
            );
        })
        .create();

    app.boot().await.unwrap_or_else(|e| panic!("boot app: {e}"));

    let manager = app
        .scope(async || laravel::resolve::<SocialiteManager>().await)
        .await
        .unwrap_or_else(|e| panic!("resolve SocialiteManager: {e}"));

    assert!(manager.is_configured("corp"));
    let corp = manager.oauth2("corp").unwrap_or_else(|e| panic!("{e}"));
    let user = corp
        .user_from_token("corp-access-token")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(user.id, "custom-user-1");
    assert_eq!(user.email.as_deref(), Some("custom@example.test"));
}
