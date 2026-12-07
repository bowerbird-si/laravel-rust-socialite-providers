//! Rust port of socialiteproviders/manager: and BookStack social login drivers (OAuth 2.0 and OAuth 1.0a) for Laravel for Rust.
//!
//! Upstream: <https://github.com/SocialiteProviders/Manager>
//!
//! ```
//! assert_eq!(laravel_rust_socialite_providers::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_socialite_providers::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
