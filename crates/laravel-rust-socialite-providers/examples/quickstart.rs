//! Quick start: configure drivers, generate a PKCE-protected OAuth 2.0 authorization URL, and
//! register a custom provider with `SocialiteManager::extend`. Runs completely offline.

use laravel_rust_socialite_providers::{
    DriverConfig, Error, OAuth2Provider, OAuth2Spec, SocialDriver, SocialiteManager,
};

fn main() -> Result<(), Error> {
    let manager = SocialiteManager::new()?;

    // Configure built-in drivers (or load them automatically via SocialiteServiceProvider).
    manager.configure(
        "google",
        DriverConfig::new(
            "google-client-id",
            "google-client-secret",
            "https://app.example.test/login/service/google/callback",
        )
        .with_option("select_account", "true"),
    );

    // Register a custom OAuth 2.0 provider via SocialiteManager::extend().
    manager.extend("acme", |cfg, transport| {
        let creds = cfg.credentials("acme")?;
        let spec = OAuth2Spec::standard(
            "acme",
            "https://idp.acme.test/oauth/authorize",
            "https://idp.acme.test/oauth/token",
            "https://idp.acme.test/oauth/userinfo",
        );
        Ok(SocialDriver::OAuth2(OAuth2Provider::with_transport_inner(
            creds, spec, transport,
        )))
    });
    manager.configure(
        "acme",
        DriverConfig::new(
            "acme-client-id",
            "acme-client-secret",
            "https://app.example.test/login/service/acme/callback",
        ),
    );

    let google = manager.oauth2("google")?;
    let auth = google.authorization_request()?;

    println!("Active drivers: {:?}", manager.active_drivers());
    println!("Google authorization URL: {}", auth.url);
    println!("CSRF state generated: {}", auth.state.is_some());
    println!("PKCE verifier generated: {}", auth.pkce_verifier.is_some());
    Ok(())
}
