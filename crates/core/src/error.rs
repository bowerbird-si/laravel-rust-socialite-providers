//! Error types returned by OAuth providers, HTTP transports, and the driver manager.

use thiserror::Error;

/// Errors returned by `laravel-rust-socialite-providers-core`.
///
/// Maps PHP exceptions from `laravel/socialite` (`InvalidStateException`,
/// `DriverMissingConfigurationException`, `MissingVerifierException`,
/// `MissingTemporaryCredentialsException`) and `socialiteproviders/manager`
/// (`MissingConfigException`, `InvalidArgumentException`) onto typed Rust variants.
///
/// ```
/// use laravel_rust_socialite_providers_core::Error;
///
/// let err = Error::StateMismatch;
/// assert!(err.to_string().contains("state"));
/// ```
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// A driver is missing required configuration or has an invalid setting.
    ///
    /// PHP equivalents: `SocialiteProviders\Manager\Exception\MissingConfigException`,
    /// `Laravel\Socialite\Exceptions\DriverMissingConfigurationException`.
    #[error("invalid driver configuration for `{driver}`: {message}")]
    InvalidConfig {
        /// Name of the driver that failed configuration validation.
        driver: String,
        /// Human-readable reason.
        message: String,
    },

    /// A URL or URL path segment failed security or syntax validation.
    #[error("invalid URL or path segment for `{field}`: {message}")]
    InvalidUrl {
        /// Configuration field or parameter name.
        field: String,
        /// Human-readable reason.
        message: String,
    },

    /// A caller attempted to override a reserved OAuth protocol parameter via `with_params`.
    #[error("reserved OAuth parameter `{parameter}` cannot be overridden via custom parameters")]
    ReservedParameter {
        /// Name of the rejected parameter.
        parameter: String,
    },

    /// The OAuth 2.0 `state` or OAuth 1.0a `oauth_token` did not match the stored session value.
    ///
    /// PHP equivalent: `Laravel\Socialite\Two\InvalidStateException`.
    #[error("OAuth state verification failed")]
    StateMismatch,

    /// PKCE is enabled on the OAuth 2.0 provider, but no `code_verifier` was supplied on callback.
    #[error("PKCE is enabled but no code_verifier was supplied")]
    MissingPkceVerifier,

    /// A PKCE `code_verifier` is not 43 to 128 characters from `[A-Za-z0-9-._~]` (RFC 7636
    /// Section 4.1).
    #[error("PKCE code_verifier is malformed")]
    InvalidPkceVerifier,

    /// The OAuth 1.0a callback is missing `oauth_token` or `oauth_verifier`.
    ///
    /// PHP equivalent: `Laravel\Socialite\One\MissingVerifierException`.
    #[error("missing OAuth 1.0a callback verifier or token")]
    MissingOAuth1Verifier,

    /// The OAuth 1.0a provider did not return `oauth_callback_confirmed=true`.
    #[error("OAuth 1.0a provider did not confirm callback URL")]
    CallbackNotConfirmed,

    /// The upstream OAuth provider returned a non-2xx HTTP status code.
    ///
    /// Provider-controlled response text is omitted from both `Display` and `Debug` so echoed
    /// credentials (such as `Authorization: Basic` headers or newly minted tokens) cannot leak
    /// into logs.
    #[error("provider returned HTTP status {status} ({category})")]
    HttpStatus {
        /// HTTP status code.
        status: u16,
        /// Locally defined status category (never provider-controlled text).
        category: &'static str,
    },

    /// The HTTP transport failed to send or receive a request.
    ///
    /// The message never contains the request URL (which may carry query-string tokens).
    #[error("HTTP transport error: {0}")]
    Transport(String),

    /// The upstream provider response exceeded the configured maximum byte size.
    #[error("provider response exceeded maximum allowed size of {limit} bytes")]
    ResponseTooLarge {
        /// Configured response body cap in bytes.
        limit: usize,
    },

    /// The token endpoint returned malformed JSON, malformed form data, or omitted the access token.
    #[error("invalid token response from provider: {0}")]
    InvalidTokenResponse(String),

    /// The userinfo endpoint returned malformed JSON or omitted required identity fields.
    #[error("invalid user response from provider: {0}")]
    InvalidUserResponse(String),

    /// No driver is registered under the requested name.
    ///
    /// PHP equivalent: `InvalidArgumentException("Driver [...] not supported.")`.
    #[error("unknown social driver `{0}`")]
    UnknownDriver(String),

    /// A known driver has not been configured with credentials.
    ///
    /// PHP equivalent: `BookStack\Exceptions\SocialDriverNotConfigured`.
    #[error("social driver `{0}` is not configured")]
    DriverNotConfigured(String),

    /// The requested driver uses a different OAuth protocol version than asked for.
    #[error("social driver `{driver}` uses {actual}, not {expected}")]
    ProtocolMismatch {
        /// Driver name.
        driver: String,
        /// Expected protocol label.
        expected: &'static str,
        /// Actual protocol label.
        actual: &'static str,
    },

    /// Operating system CSPRNG generation failed.
    #[error("failed to generate cryptographic random bytes: {0}")]
    RandomFailed(String),

    /// System clock is before the Unix epoch.
    #[error("system clock error: {0}")]
    TimeFailed(String),
}
