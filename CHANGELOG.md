# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.5.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.4
Update your dependencies in `Cargo.toml`.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-socialite-providers = "0.4"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-socialite-providers = "0.5"
```

If you use only `laravel-rust-socialite-providers-core`, update it to `"0.5"`. The core crate remains independent of Laravel.

## [0.4.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands, requirement lines and framework version mentions in the README and the guides name the current versions.

### Migration from 0.3

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-socialite-providers = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-socialite-providers = "0.4"
```

If you use only `laravel-rust-socialite-providers-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.2

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-socialite-providers = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-socialite-providers = "0.3"
```

If you use only `laravel-rust-socialite-providers-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.1] - 2026-12-13

### Changed

- Tighten migration guide and parity notes to describe only this package's URL validation and HTTP transport rules.
- Upgrade the package kit to v0.3.21.

## [0.2.0] - 2026-12-11

Requires `laravel-rust` 0.3 (was 0.2).

### Changed

- **Breaking:** requires `laravel-rust` 0.3 (was 0.2).

### Migration from 0.1

Before:

```toml
[dependencies]
laravel-rust = "0.2"
laravel-rust-socialite-providers = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-socialite-providers = "0.2"
```

If you depend directly on the framework-free core, update `laravel-rust-socialite-providers-core` to `0.2`.

## [0.1.0] - 2026-12-07

### Added

- Two-crate workspace split: framework-free `laravel-rust-socialite-providers-core` and Laravel for Rust `0.2` adapter `laravel-rust-socialite-providers`.
- All 10 BookStack social drivers (`google`, `github`, `slack`, `facebook`, `azure`, `okta`, `gitlab`, `twitch`, `discord`, and OAuth 1.0a RFC 5849 `twitter`) plus `slack-openid`.
- Extensible `SocialiteManager` with `extend()` and `SocialiteServiceProvider` (`SocialiteConfig` reading BookStack and Laravel environment variables).
- Hardened pure-Rust TLS `ReqwestTransport` (HTTPS-only on every request, test-only `allow_insecure_http_for_testing`, redirects disabled, 1 MiB streaming body cap, connect/request timeouts), CSPRNG `state` with constant-time verification, PKCE `S256` with RFC 7636 verifier validation, reserved protocol parameter protection, strict URL/tenant validation, and `SecretString` redaction/zeroization.
- Secret-free errors: no request URLs, JSON input, or provider-controlled HTTP error bodies in error strings (`Error::HttpStatus` reports only status and a local category), plus drop-based buffer zeroization on `HttpRequest`/`HttpResponse` and redacted `Debug` for `HttpResponse` body bytes (length only), `SocialUser`/`MappedProfile` `raw` values (keys only; non-secret profile fields remain shown), and `DriverConfig` `options` values (keys only).
- `SocialUser::email_verified`, set only from explicit provider claims; empty user ids are rejected; Google `user.raw` preserves unmodified provider JSON.
- Strict O(n) OAuth 1.0a token response parsing (rejecting repeated keys, malformed percent-encoding, non-UTF-8 decoded bytes, and > 64 fields); `user_from_callback` consumes the stored request token; OAuth 1.0a signing excludes `oauth_signature` from both query and explicit parameters.
- Custom OAuth 2.0 parameters merge into token requests (matching PHP `getTokenFields`) while reserved protocol keys and colliding/duplicate query keys in custom `auth_url`s remain rejected.
- Threat model (`design/threat-model.md`) and three `cargo-fuzz` targets (`fuzz/`).
- PHP 8.4 conformance suite with 50 fixtures generated from `socialiteproviders/manager` 4.10.0, `laravel/socialite` 5.33.0, and the pinned `socialiteproviders/*` drivers.
