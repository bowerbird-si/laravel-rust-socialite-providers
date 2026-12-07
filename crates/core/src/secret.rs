//! Redacted, zeroized secret strings and cryptographic primitives.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;

/// A secret string (client secret, OAuth token, refresh token, token secret, state, or PKCE
/// verifier) that redacts itself in `Debug` output and zeroizes its memory on drop.
///
/// PHP's `laravel/socialite` stores tokens and secrets as plain public strings. Rust wraps them
/// in `SecretString` so accidental `{:?}` logging cannot leak credentials.
///
/// ```
/// use laravel_rust_socialite_providers_core::SecretString;
///
/// let secret = SecretString::new("super-secret-token");
/// assert_eq!(format!("{secret:?}"), "[REDACTED]");
/// assert_eq!(secret.expose(), "super-secret-token");
/// ```
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// Wrap a string value as a zeroized, debug-redacted secret.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self { inner: value.into() }
    }

    /// Expose the underlying secret string slice.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.inner
    }

    /// Return `true` when the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Return the byte length of the secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.inner, &other.inner)
    }
}

impl Eq for SecretString {}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

/// Compare two strings in constant time with respect to their bytes.
///
/// Returns `false` if their lengths differ. Mirrors PHP's `hash_equals()`.
///
/// ```
/// use laravel_rust_socialite_providers_core::constant_time_eq;
///
/// assert!(constant_time_eq("abc123", "abc123"));
/// assert!(!constant_time_eq("abc123", "abc124"));
/// ```
#[must_use]
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Generate `byte_len` bytes from the OS CSPRNG encoded as unpadded URL-safe Base64.
pub(crate) fn random_urlsafe_token(byte_len: usize) -> Result<SecretString, Error> {
    let mut bytes = vec![0u8; byte_len];
    getrandom::fill(&mut bytes).map_err(|err| Error::RandomFailed(err.to_string()))?;
    let encoded = URL_SAFE_NO_PAD.encode(&bytes);
    bytes.zeroize();
    Ok(SecretString::new(encoded))
}

/// Generate `byte_len` bytes from the OS CSPRNG encoded as lowercase hexadecimal.
pub(crate) fn random_hex(byte_len: usize) -> Result<String, Error> {
    let mut bytes = vec![0u8; byte_len];
    getrandom::fill(&mut bytes).map_err(|err| Error::RandomFailed(err.to_string()))?;
    let hex = encode_hex(&bytes);
    bytes.zeroize();
    Ok(hex)
}

/// Compute the RFC 7636 PKCE `S256` code challenge from a `code_verifier`.
///
/// PHP equivalent: `Laravel\Socialite\Two\AbstractProvider::getCodeChallenge()`.
///
/// ```
/// use laravel_rust_socialite_providers_core::pkce_s256_challenge;
///
/// let challenge = pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
/// assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
/// ```
#[must_use]
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Compute lowercase hexadecimal HMAC-SHA256, used for Facebook's `appsecret_proof`.
///
/// PHP equivalent: `hash_hmac('sha256', $token, $this->clientSecret)`.
///
/// ```
/// use laravel_rust_socialite_providers_core::hmac_sha256_hex;
///
/// let proof = hmac_sha256_hex("fb-app-secret-value", "EAAJZCtestAccessToken12345");
/// assert_eq!(proof, "b476baf7a90bf16fe8e7cbb7f162e732833bd93bff8df321cdca3f2ca8a87d29");
/// ```
#[must_use]
pub fn hmac_sha256_hex(secret: &str, message: &str) -> String {
    type HmacSha256 = Hmac<Sha256>;
    // HMAC-SHA256 accepts keys of any length; new_from_slice is infallible for HMAC.
    let mut mac = match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC accepts keys of any length"),
    };
    mac.update(message.as_bytes());
    let bytes = mac.finalize().into_bytes();
    encode_hex(&bytes)
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
