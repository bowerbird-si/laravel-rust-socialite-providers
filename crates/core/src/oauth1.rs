//! OAuth 1.0a (RFC 5849 HMAC-SHA1) signing and provider engine.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Map, Value};
use sha1::Sha1;
use url::Url;

use crate::http::{HttpMethod, HttpRequest, HttpTransport, default_transport};
use crate::oauth2::{MappedProfile, UserMapper};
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
    let signing_key = format!(
        "{}&{}",
        percent_encode(consumer_secret),
        percent_encode(token_secret.unwrap_or(""))
    );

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

        let resp = self.transport.send(req).await?;
        resp.ensure_success()?;

        let parsed = parse_form_response(&resp.body)?;
        let confirmed = parsed
            .get("oauth_callback_confirmed")
            .map(String::as_str)
            .unwrap_or("");
        if confirmed != "true" {
            return Err(Error::CallbackNotConfirmed);
        }

        let token = parsed
            .get("oauth_token")
            .filter(|v| !v.is_empty())
            .cloned()
            .ok_or_else(|| {
                Error::InvalidTokenResponse(
                    "OAuth 1.0a request_token response missing `oauth_token`".to_owned(),
                )
            })?;

        let token_secret = parsed
            .get("oauth_token_secret")
            .filter(|v| !v.is_empty())
            .cloned()
            .ok_or_else(|| {
                Error::InvalidTokenResponse(
                    "OAuth 1.0a request_token response missing `oauth_token_secret`".to_owned(),
                )
            })?;

        let url = self.authorization_url(&token);
        Ok(OAuth1Authorization {
            url,
            request_token: OAuth1RequestToken {
                token,
                token_secret: SecretString::new(token_secret),
            },
        })
    }

    /// Step 2 & 3 of OAuth 1.0a: verify callback `oauth_token` against `stored` in constant time,
    /// exchange `oauth_verifier` for access credentials, and fetch the normalized [`SocialUser`].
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
        stored: &OAuth1RequestToken,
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

        let resp = self.transport.send(req).await?;
        resp.ensure_success()?;

        let parsed = parse_form_response(&resp.body)?;
        let access_token = parsed
            .get("oauth_token")
            .filter(|v| !v.is_empty())
            .cloned()
            .ok_or_else(|| {
                Error::InvalidTokenResponse(
                    "OAuth 1.0a access_token response missing `oauth_token`".to_owned(),
                )
            })?;
        let access_secret = parsed
            .get("oauth_token_secret")
            .filter(|v| !v.is_empty())
            .cloned()
            .ok_or_else(|| {
                Error::InvalidTokenResponse(
                    "OAuth 1.0a access_token response missing `oauth_token_secret`".to_owned(),
                )
            })?;

        self.user_from_token_and_secret(&access_token, &access_secret)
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
        resp.ensure_success()?;

        let raw: Map<String, Value> =
            serde_json::from_slice(&resp.body).map_err(|err| Error::InvalidUserResponse(err.to_string()))?;
        let profile = (self.spec.user_mapper)(raw)?;

        Ok(SocialUser {
            id: profile.id,
            nickname: profile.nickname,
            name: profile.name,
            email: profile.email,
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
    pub fn map_raw_user(&self, raw: Map<String, Value>) -> Result<MappedProfile, Error> {
        (self.spec.user_mapper)(raw)
    }
}

fn unix_timestamp() -> Result<String, Error> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| Error::TimeFailed(err.to_string()))?;
    Ok(duration.as_secs().to_string())
}

fn parse_form_response(body: &[u8]) -> Result<std::collections::BTreeMap<String, String>, Error> {
    let text = std::str::from_utf8(body)
        .map_err(|err| Error::InvalidTokenResponse(format!("non-UTF-8 form body: {err}")))?;
    let mut map = std::collections::BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(text.as_bytes()) {
        map.insert(k.into_owned(), v.into_owned());
    }
    Ok(map)
}
