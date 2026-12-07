//! OAuth 1.0a (RFC 5849 HMAC-SHA1) signing and provider engine.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::http::{HttpMethod, HttpRequest, HttpTransport, default_transport};
use crate::oauth2::{MappedProfile, UserMapper, map_checked, parse_json_object};
use crate::secret::{constant_time_eq, random_hex};
use crate::{Error, OAuth1Authorization, OAuth1RequestToken, ProviderCredentials, SecretString, SocialUser};

/// RFC 5849 Section 3.6 percent-encoding.
///
/// Leaves RFC 3986 unreserved bytes (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) untouched and
/// encodes every other byte as uppercase `%XX`.
///
/// ```
/// use laravel_rust_socialite_providers_core::oauth1::percent_encode;
///
/// assert_eq!(percent_encode("Ladies + Gentlemen"), "Ladies%20%2B%20Gentlemen");
/// assert_eq!(percent_encode("a~b-c.d_e"), "a~b-c.d_e");
/// ```
#[must_use]
pub fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Compute the RFC 5849 HMAC-SHA1 signature for an HTTP request.
///
/// PHP equivalent: `League\OAuth1\Client\Signature\HmacSha1Signature::sign()`.
///
/// # Errors
///
/// Returns [`Error::InvalidUrl`] if `uri` cannot be parsed or lacks a host.
///
/// ```
/// use laravel_rust_socialite_providers_core::oauth1::hmac_sha1_sign;
///
/// let params = [
///     ("oauth_consumer_key", "dpf43f3p2l4k3l03"),
///     ("oauth_nonce", "9438f7e320b9c8a1"),
///     ("oauth_signature_method", "HMAC-SHA1"),
///     ("oauth_timestamp", "1700000000"),
///     ("oauth_token", "nnch734d00sl2jdk"),
///     ("oauth_version", "1.0"),
/// ];
/// let sig = hmac_sha1_sign(
///     "GET",
///     "https://api.twitter.com/1.1/account/verify_credentials.json?include_email=true",
///     &params,
///     "kd94hf93k423kf44",
///     Some("pfkkdhi9sl3r4s00"),
/// )
/// .unwrap();
/// assert_eq!(sig, "C83C+UD7VLFgRqMqcsd/8EhaIdQ=");
/// ```
pub fn hmac_sha1_sign(
    method: &str,
    uri: &str,
    parameters: &[(&str, &str)],
    consumer_secret: &str,
    token_secret: Option<&str>,
) -> Result<String, Error> {
    let base_string = signature_base_string(method, uri, parameters)?;
    let encoded_consumer_secret = Zeroizing::new(percent_encode(consumer_secret));
    let encoded_token_secret = Zeroizing::new(percent_encode(token_secret.unwrap_or("")));
    let signing_key = Zeroizing::new(format!(
        "{}&{}",
        encoded_consumer_secret.as_str(),
        encoded_token_secret.as_str()
    ));

    type HmacSha1 = Hmac<Sha1>;
    let mut mac = match HmacSha1::new_from_slice(signing_key.as_bytes()) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC accepts keys of any length"),
    };
    mac.update(base_string.as_bytes());
    let digest = mac.finalize().into_bytes();
    Ok(STANDARD.encode(digest))
}

/// Build the RFC 5849 Section 3.4.1 signature base string.
pub(crate) fn signature_base_string(
    method: &str,
    uri: &str,
    parameters: &[(&str, &str)],
) -> Result<String, Error> {
    let parsed = Url::parse(uri).map_err(|err| Error::InvalidUrl {
        field: "oauth1_uri".to_owned(),
        message: err.to_string(),
    })?;
    let host = parsed.host_str().ok_or_else(|| Error::InvalidUrl {
        field: "oauth1_uri".to_owned(),
        message: "URI must contain a host".to_owned(),
    })?;

    let scheme = parsed.scheme().to_ascii_lowercase();
    let host_lower = host.to_ascii_lowercase();
    let port_part = match parsed.port() {
        Some(port) if !((scheme == "http" && port == 80) || (scheme == "https" && port == 443)) => {
            format!(":{port}")
        }
        _ => String::new(),
    };
    let base_uri = format!("{scheme}://{host_lower}{port_part}{}", parsed.path());

    // Combine query parameters from the URI with provided OAuth/body parameters.
    let mut encoded_pairs: Vec<(String, String)> = Vec::new();
    for (k, v) in parsed.query_pairs() {
        encoded_pairs.push((percent_encode(&k), percent_encode(&v)));
    }
    for (k, v) in parameters {
        if *k == "oauth_signature" {
            continue;
        }
        encoded_pairs.push((percent_encode(k), percent_encode(v)));
    }

    encoded_pairs.sort();

    let normalized_params = encoded_pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    Ok(format!(
        "{}&{}&{}",
        method.to_ascii_uppercase(),
        percent_encode(&base_uri),
        percent_encode(&normalized_params)
    ))
}

/// Build an RFC 5849 Section 3.5.1 `Authorization: OAuth ...` header value.
#[must_use]
pub fn build_authorization_header(oauth_params: &[(&str, &str)]) -> String {
    let mut sorted: Vec<(&str, &str)> = oauth_params.to_vec();
    sorted.sort_by_key(|(k, _)| *k);
    let body = sorted
        .into_iter()
        .map(|(k, v)| format!("{}=\"{}\"", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join(", ");
    format!("OAuth {body}")
}

/// Specification for an OAuth 1.0a provider.
#[derive(Clone)]
pub struct OAuth1Spec {
    /// Canonical driver name (e.g. `"twitter"`).
    pub name: String,
    /// Temporary credentials (request token) endpoint URL.
    pub request_token_url: String,
    /// User authorization redirect endpoint URL.
    pub authorize_url: String,
    /// Access token exchange endpoint URL.
    pub access_token_url: String,
    /// Authenticated user profile endpoint URL.
    pub user_details_url: String,
    /// Profile mapper turning the provider's JSON object into [`MappedProfile`].
    pub user_mapper: UserMapper,
}

/// Configured OAuth 1.0a provider (RFC 5849).
///
/// PHP equivalent: `Laravel\Socialite\One\AbstractProvider` paired with
/// `League\OAuth1\Client\Server\Server`.
#[derive(Clone)]
pub struct OAuth1Provider {
    credentials: ProviderCredentials,
    spec: OAuth1Spec,
    transport: Arc<dyn HttpTransport>,
}

impl fmt::Debug for OAuth1Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth1Provider")
            .field("name", &self.spec.name)
            .field("credentials", &self.credentials)
            .field("request_token_url", &self.spec.request_token_url)
            .field("authorize_url", &self.spec.authorize_url)
            .field("access_token_url", &self.spec.access_token_url)
            .field("user_details_url", &self.spec.user_details_url)
            .finish()
    }
}

impl OAuth1Provider {
    /// Construct a new OAuth 1.0a provider with the hardened default [`crate::ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Transport`] if the default HTTP transport cannot be initialized.
    pub fn new(credentials: ProviderCredentials, spec: OAuth1Spec) -> Result<Self, Error> {
        let transport = default_transport()?;
        Ok(Self::with_transport_inner(credentials, spec, transport))
    }

    /// Construct a new OAuth 1.0a provider with an explicit [`HttpTransport`].
    #[must_use]
    pub fn with_transport_inner(
        credentials: ProviderCredentials,
        spec: OAuth1Spec,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self {
            credentials,
            spec,
            transport,
        }
    }

    /// Replace the HTTP transport.
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = transport;
        self
    }

    /// Return the driver's canonical name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.spec.name
    }

    /// Return the request token endpoint URL.
    #[must_use]
    pub fn request_token_url(&self) -> &str {
        &self.spec.request_token_url
    }

    /// Return the access token endpoint URL.
    #[must_use]
    pub fn access_token_url(&self) -> &str {
        &self.spec.access_token_url
    }

    /// Return the user details endpoint URL.
    #[must_use]
    pub fn user_details_url(&self) -> &str {
        &self.spec.user_details_url
    }

    /// Build the user-facing authorization redirect URL for a given temporary `oauth_token`.
    ///
    /// PHP equivalent: `League\OAuth1\Client\Server\Server::getAuthorizationUrl()`.
    #[must_use]
    pub fn authorization_url(&self, oauth_token: &str) -> String {
        let sep = if self.spec.authorize_url.contains('?') {
            '&'
        } else {
            '?'
        };
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("oauth_token", oauth_token)
            .finish();
        format!("{}{sep}{encoded}", self.spec.authorize_url)
    }

    /// Step 1 of OAuth 1.0a: obtain a temporary request token from the provider and build the
    /// redirect URL.
    ///
    /// Verifies `oauth_callback_confirmed=true` per RFC 5849 Section 2.1.
    ///
    /// PHP equivalent: `Laravel\Socialite\One\AbstractProvider::redirect()`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CallbackNotConfirmed`], [`Error::InvalidTokenResponse`], or transport
    /// errors.
    pub async fn request_token(&self) -> Result<OAuth1Authorization, Error> {
        let nonce = random_hex(16)?;
        let timestamp = unix_timestamp()?;

        let oauth_params = vec![
            ("oauth_callback", self.credentials.redirect_uri()),
            ("oauth_consumer_key", self.credentials.client_id()),
            ("oauth_nonce", nonce.as_str()),
            ("oauth_signature_method", "HMAC-SHA1"),
            ("oauth_timestamp", timestamp.as_str()),
            ("oauth_version", "1.0"),
        ];

        let signature = hmac_sha1_sign(
            HttpMethod::Post.as_str(),
            &self.spec.request_token_url,
            &oauth_params,
            self.credentials.client_secret(),
            None,
        )?;

        let mut header_params = oauth_params;
        header_params.push(("oauth_signature", signature.as_str()));
        let auth_header = build_authorization_header(&header_params);

        let req = HttpRequest::post(&self.spec.request_token_url)
            .header("Authorization", auth_header)
            .header("Accept", "application/x-www-form-urlencoded");

        let mut resp = self.transport.send(req).await?;
        resp.ensure_success_redacting(&[self.credentials.client_secret()])?;

        let parsed = parse_form_response(&resp.body);
        resp.body.zeroize();
        let mut parsed = parsed?;
        if parsed.get("oauth_callback_confirmed") != Some("true") {
            return Err(Error::CallbackNotConfirmed);
        }

        let token = parsed.take_non_empty("oauth_token").ok_or_else(|| {
            Error::InvalidTokenResponse("OAuth 1.0a request_token response missing `oauth_token`".to_owned())
        })?;
        let token_secret = parsed.take_non_empty("oauth_token_secret").ok_or_else(|| {
            Error::InvalidTokenResponse(
                "OAuth 1.0a request_token response missing `oauth_token_secret`".to_owned(),
            )
        })?;

        let url = self.authorization_url(token.expose());
        Ok(OAuth1Authorization {
            url,
            request_token: OAuth1RequestToken {
                token: token.expose().to_owned(),
                token_secret,
            },
        })
    }

    /// Step 2 & 3 of OAuth 1.0a: verify callback `oauth_token` against `stored` in constant time,
    /// exchange `oauth_verifier` for access credentials, and fetch the normalized [`SocialUser`].
    ///
    /// `stored` is taken by value and dropped (its secret zeroized) when this call returns, on
    /// success or failure. **Remove it from the session before calling**, so a request token can
    /// be used for at most one callback.
    ///
    /// PHP equivalent: `Laravel\Socialite\One\AbstractProvider::user()`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MissingOAuth1Verifier`], [`Error::StateMismatch`],
    /// [`Error::InvalidTokenResponse`], [`Error::InvalidUserResponse`], or transport errors.
    pub async fn user_from_callback(
        &self,
        callback_token: &str,
        callback_verifier: &str,
        stored: OAuth1RequestToken,
    ) -> Result<SocialUser, Error> {
        if callback_token.trim().is_empty() || callback_verifier.trim().is_empty() {
            return Err(Error::MissingOAuth1Verifier);
        }
        if stored.token.is_empty() || !constant_time_eq(&stored.token, callback_token) {
            return Err(Error::StateMismatch);
        }

        let nonce = random_hex(16)?;
        let timestamp = unix_timestamp()?;

        let oauth_params = vec![
            ("oauth_consumer_key", self.credentials.client_id()),
            ("oauth_nonce", nonce.as_str()),
            ("oauth_signature_method", "HMAC-SHA1"),
            ("oauth_timestamp", timestamp.as_str()),
            ("oauth_token", stored.token.as_str()),
            ("oauth_verifier", callback_verifier),
            ("oauth_version", "1.0"),
        ];

        let signature = hmac_sha1_sign(
            HttpMethod::Post.as_str(),
            &self.spec.access_token_url,
            &oauth_params,
            self.credentials.client_secret(),
            Some(stored.token_secret.expose()),
        )?;

        let mut header_params = oauth_params;
        header_params.push(("oauth_signature", signature.as_str()));
        let auth_header = build_authorization_header(&header_params);

        let req = HttpRequest::post(&self.spec.access_token_url)
            .header("Authorization", auth_header)
            .header("Accept", "application/x-www-form-urlencoded");

        let mut resp = self.transport.send(req).await?;
        resp.ensure_success_redacting(&[
            self.credentials.client_secret(),
            stored.token_secret.expose(),
            callback_verifier,
        ])?;
        drop(stored);

        let parsed = parse_form_response(&resp.body);
        resp.body.zeroize();
        let mut parsed = parsed?;
        let access_token = parsed.take_non_empty("oauth_token").ok_or_else(|| {
            Error::InvalidTokenResponse("OAuth 1.0a access_token response missing `oauth_token`".to_owned())
        })?;
        let access_secret = parsed.take_non_empty("oauth_token_secret").ok_or_else(|| {
            Error::InvalidTokenResponse(
                "OAuth 1.0a access_token response missing `oauth_token_secret`".to_owned(),
            )
        })?;

        self.user_from_token_and_secret(access_token.expose(), access_secret.expose())
            .await
    }

    /// Fetch the normalized [`SocialUser`] from an already-known OAuth 1.0a token and secret.
    ///
    /// PHP equivalent: `Laravel\Socialite\One\AbstractProvider::userFromTokenAndSecret()`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidTokenResponse`], [`Error::InvalidUserResponse`], or transport
    /// errors.
    pub async fn user_from_token_and_secret(
        &self,
        token: &str,
        token_secret: &str,
    ) -> Result<SocialUser, Error> {
        if token.trim().is_empty() || token_secret.trim().is_empty() {
            return Err(Error::InvalidTokenResponse(
                "OAuth 1.0a token and token_secret must not be empty".to_owned(),
            ));
        }

        let nonce = random_hex(16)?;
        let timestamp = unix_timestamp()?;

        let oauth_params = vec![
            ("oauth_consumer_key", self.credentials.client_id()),
            ("oauth_nonce", nonce.as_str()),
            ("oauth_signature_method", "HMAC-SHA1"),
            ("oauth_timestamp", timestamp.as_str()),
            ("oauth_token", token),
            ("oauth_version", "1.0"),
        ];

        let signature = hmac_sha1_sign(
            HttpMethod::Get.as_str(),
            &self.spec.user_details_url,
            &oauth_params,
            self.credentials.client_secret(),
            Some(token_secret),
        )?;

        let mut header_params = oauth_params;
        header_params.push(("oauth_signature", signature.as_str()));
        let auth_header = build_authorization_header(&header_params);

        let req = HttpRequest::get(&self.spec.user_details_url)
            .header("Authorization", auth_header)
            .header("Accept", "application/json");

        let resp = self.transport.send(req).await?;
        resp.ensure_success_redacting(&[self.credentials.client_secret(), token, token_secret])?;

        let raw = parse_json_object(&resp.body).map_err(Error::InvalidUserResponse)?;
        let profile = map_checked(&self.spec.user_mapper, raw)?;

        Ok(SocialUser {
            id: profile.id,
            nickname: profile.nickname,
            name: profile.name,
            email: profile.email,
            email_verified: profile.email_verified,
            avatar: profile.avatar,
            token: SecretString::new(token),
            token_secret: Some(SecretString::new(token_secret)),
            refresh_token: None,
            expires_in: None,
            approved_scopes: Vec::new(),
            raw: profile.raw,
        })
    }

    /// Map a raw user JSON object into [`MappedProfile`] without network I/O.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidUserResponse`] if required fields are absent.
    pub fn map_raw_user(
        &self,
        raw: serde_json::Map<String, serde_json::Value>,
    ) -> Result<MappedProfile, Error> {
        map_checked(&self.spec.user_mapper, raw)
    }
}

fn unix_timestamp() -> Result<String, Error> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| Error::TimeFailed(err.to_string()))?;
    Ok(duration.as_secs().to_string())
}

/// Parsed `application/x-www-form-urlencoded` OAuth 1.0a token response whose values are
/// zeroized on drop.
struct FormResponse(Vec<(String, String)>);

impl FormResponse {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// Move a non-empty value out as a [`SecretString`].
    fn take_non_empty(&mut self, key: &str) -> Option<SecretString> {
        let idx = self.0.iter().position(|(k, v)| k == key && !v.is_empty())?;
        let (_, value) = self.0.swap_remove(idx);
        Some(SecretString::new(value))
    }
}

impl Drop for FormResponse {
    fn drop(&mut self) {
        for (key, value) in &mut self.0 {
            key.zeroize();
            value.zeroize();
        }
    }
}

/// Parse an OAuth 1.0a token response (RFC 5849 Section 2.1 and 2.3).
///
/// Rejects non-UTF-8 bodies and repeated keys: a response with two `oauth_token` or two
/// `oauth_callback_confirmed` values is ambiguous, and picking either would let a parser
/// differential decide which credentials are used.
fn parse_form_response(body: &[u8]) -> Result<FormResponse, Error> {
    if std::str::from_utf8(body).is_err() {
        return Err(Error::InvalidTokenResponse(
            "OAuth 1.0a token response is not valid UTF-8".to_owned(),
        ));
    }
    let mut out = FormResponse(Vec::new());
    for (k, v) in url::form_urlencoded::parse(body) {
        if out.0.iter().any(|(existing, _)| existing.as_str() == k.as_ref()) {
            return Err(Error::InvalidTokenResponse(
                "OAuth 1.0a token response repeats a parameter".to_owned(),
            ));
        }
        out.0.push((k.into_owned(), v.into_owned()));
    }
    Ok(out)
}

/// Fuzzing and test hook: parse an OAuth 1.0a form token response and return
/// `(oauth_token, oauth_token_secret, oauth_callback_confirmed)` as the provider code sees them.
///
/// ```
/// use laravel_rust_socialite_providers_core::oauth1::parse_token_response;
///
/// let (token, secret, confirmed) =
///     parse_token_response(b"oauth_token=t&oauth_token_secret=s&oauth_callback_confirmed=true").unwrap();
/// assert_eq!(token.as_deref(), Some("t"));
/// assert_eq!(secret.as_ref().map(|s| s.expose()), Some("s"));
/// assert!(confirmed);
/// assert!(parse_token_response(b"oauth_token=a&oauth_token=b").is_err());
/// ```
///
/// # Errors
///
/// Returns [`Error::InvalidTokenResponse`] for non-UTF-8 bodies or repeated parameters.
#[doc(hidden)]
pub fn parse_token_response(body: &[u8]) -> Result<(Option<String>, Option<SecretString>, bool), Error> {
    let mut parsed = parse_form_response(body)?;
    let confirmed = parsed.get("oauth_callback_confirmed") == Some("true");
    let token = parsed
        .take_non_empty("oauth_token")
        .map(|t| t.expose().to_owned());
    let secret = parsed.take_non_empty("oauth_token_secret");
    Ok((token, secret, confirmed))
}
