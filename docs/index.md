# laravel-rust-socialite-providers

Rust port of `socialiteproviders/manager` v4.10.0 and `laravel/socialite` v5.33.0 with 11 built-in OAuth 2.0 and OAuth 1.0a social login drivers.

`laravel-rust-socialite-providers-core` provides the framework-free OAuth 2.0 and OAuth 1.0a engines, `SocialiteManager`, and pure-Rust `rustls` transport. `laravel-rust-socialite-providers` adds `SocialiteConfig` and `SocialiteServiceProvider` for Laravel for Rust `0.3`, verified against 50 PHP 8.4 fixtures.

Community package, not affiliated with Laravel.

## Start here

| If you want to… | Read |
| --- | --- |
| Install the crate, configure environment variables, and build your first redirect | [Getting started](getting-started.md) |

## Guides and recipes

| If you want to… | Read |
| --- | --- |
| Compare all 11 built-in drivers, default scopes, PKCE defaults, and provider options | [Built-in drivers](drivers.md) |
| Follow complete patterns for OAuth 2.0, OAuth 1.0a, enterprise IdPs, extensions, and tests | [Cookbook](cookbook.md) |

## Security and troubleshooting

| If you want to… | Read |
| --- | --- |
| Review CSRF, PKCE, URL validation, transport limits, and app obligations | [Security](security.md) |
| Diagnose `Error` variants, `"false"` env sentinels, protocol mismatches, and PKCE failures | [Troubleshooting](troubleshooting.md) |

## Migration

| If you want to… | Read |
| --- | --- |
| Map `socialiteproviders/manager` and `laravel/socialite` calls and PHP differences to Rust | [Migrating from PHP](migrating-from-php.md) |

## Crates and design documents

- `laravel-rust-socialite-providers` provides `SocialiteConfig` (`#[derive(Section)]`) and `SocialiteServiceProvider` for Laravel for Rust `0.3`, and re-exports every public core type (with `laravel_rust_socialite_providers::core` as a namespace).
- `laravel-rust-socialite-providers-core` provides `SocialiteManager`, `OAuth2Provider`, `OAuth1Provider`, all 11 built-in provider builders, `ReqwestTransport`, and `SecretString` with `#![forbid(unsafe_code)]`.
- For full OpenID Connect discovery, JWKS caching, and ID token JWT signature verification, see [`laravel-rust-oidc`](https://oss.bowerbird.si/oidc/).
- Detailed specification, threat analysis, and PHP parity tracking live in [design/SPEC.md](../design/SPEC.md), [design/threat-model.md](../design/threat-model.md), [parity.toml](../parity.toml), and [SECURITY.md](../SECURITY.md).
