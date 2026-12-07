# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-07

### Added

- Two-crate workspace split: framework-free `laravel-rust-socialite-providers-core` and Laravel for Rust `0.2` adapter `laravel-rust-socialite-providers`.
- All 10 BookStack social drivers (`google`, `github`, `slack`, `facebook`, `azure`, `okta`, `gitlab`, `twitch`, `discord`, and OAuth 1.0a RFC 5849 `twitter`) plus `slack-openid`.
- Extensible `SocialiteManager` with `extend()` and `SocialiteServiceProvider` (`SocialiteConfig` reading BookStack and Laravel environment variables).
- Hardened pure-Rust TLS `ReqwestTransport` (HTTPS-only on every request, test-only `allow_insecure_http_for_testing`, redirects disabled, 1 MiB streaming body cap, connect/request timeouts), CSPRNG `state` with constant-time verification, PKCE `S256` with RFC 7636 verifier validation, reserved protocol parameter protection, strict URL/tenant validation, and `SecretString` redaction/zeroization.
- Secret-free errors: no request URLs, JSON input, or request secrets in error strings; `HttpResponse::ensure_success_redacting`.
- `SocialUser::email_verified`, set only from explicit provider claims; empty user ids are rejected.
- Strict OAuth 1.0a token response parsing; `user_from_callback` consumes the stored request token.
- Threat model (`design/threat-model.md`) and three `cargo-fuzz` targets (`fuzz/`).
- PHP 8.4 conformance suite with 49 fixtures generated from `socialiteproviders/manager` 4.10.0, `laravel/socialite` 5.33.0, and the pinned `socialiteproviders/*` drivers.
