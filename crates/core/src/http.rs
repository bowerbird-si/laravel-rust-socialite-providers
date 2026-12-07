//! Pluggable HTTP transport abstraction and hardened `reqwest` implementation.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use rustls::crypto::ring;
use rustls::{ClientConfig, RootCertStore};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::validation::validate_request_url;

/// Default maximum upstream HTTP response size (1 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1_048_576;

/// Default TCP/TLS connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default overall HTTP request timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// HTTP request method supported by OAuth flows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    /// HTTP `GET`.
    Get,
    /// HTTP `POST`.
    Post,
}

impl HttpMethod {
    /// Uppercase HTTP method name as used in OAuth 1.0a signature base strings.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// Outbound HTTP request built by an OAuth provider and executed by an [`HttpTransport`].
#[derive(Clone)]
pub struct HttpRequest {
    /// HTTP method (`GET` or `POST`).
    pub method: HttpMethod,
    /// Target URL (validated by the transport before sending).
    pub url: String,
    /// Request headers (`(name, value)` pairs). Sensitive headers such as `Authorization` are
    /// redacted in `Debug` output.
    pub headers: Vec<(String, String)>,
    /// Optional `application/x-www-form-urlencoded` body fields for `POST` requests.
    pub form_body: Option<Vec<(String, String)>>,
}

impl HttpRequest {
    /// Create a new `GET` request.
    #[must_use]
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            url: url.into(),
            headers: Vec::new(),
            form_body: None,
        }
    }

    /// Create a new `POST` request.
    #[must_use]
    pub fn post(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Post,
            url: url.into(),
            headers: Vec::new(),
            form_body: None,
        }
    }

    /// Append a header to the request.
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Attach URL-encoded form parameters to a `POST` request.
    #[must_use]
    pub fn form(mut self, params: Vec<(String, String)>) -> Self {
        self.form_body = Some(params);
        self
    }
}

impl Drop for HttpRequest {
    fn drop(&mut self) {
        self.url.zeroize();
        for (name, value) in &mut self.headers {
            name.zeroize();
            value.zeroize();
        }
        if let Some(pairs) = &mut self.form_body {
            for (k, v) in pairs {
                k.zeroize();
                v.zeroize();
            }
        }
    }
}

/// Header names whose values are credentials and are always redacted in `Debug` output.
const SENSITIVE_HEADERS: &[&str] = &["authorization", "proxy-authorization", "cookie", "set-cookie"];

impl fmt::Debug for HttpRequest {
    /// Redacts credential headers, every query-string value (Facebook and GitLab-style endpoints
    /// carry `access_token` and `appsecret_proof` in the query), and every form-body value.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if SENSITIVE_HEADERS.iter().any(|h| k.eq_ignore_ascii_case(h)) {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &redact_url_query(&self.url))
            .field("headers", &redacted_headers)
            .field(
                "form_body_keys",
                &self
                    .form_body
                    .as_ref()
                    .map(|pairs| pairs.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>()),
            )
            .finish()
    }
}

/// Return `url` with every query-string value replaced by `[REDACTED]` (keys are kept) and any
/// fragment dropped. Used for `Debug` output only.
pub(crate) fn redact_url_query(url: &str) -> String {
    let without_fragment = url.split('#').next().unwrap_or_default();
    let Some((base, query)) = without_fragment.split_once('?') else {
        return without_fragment.to_owned();
    };
    let redacted = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((key, _)) => format!("{key}=[REDACTED]"),
            None => pair.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("&");
    format!("{base}?{redacted}")
}

/// Raw HTTP response returned by an [`HttpTransport`].
///
/// `Debug` prints only the HTTP status code and body length (never raw bytes), and `Drop`
/// zeroizes `body` so token-bearing responses are wiped on every exit path, including early errors.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code (e.g. `200`).
    pub status: u16,
    /// Raw response body bytes (bounded by the transport's size cap; zeroized on drop).
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Drop for HttpResponse {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

/// Map an HTTP status code to a locally defined, provider-independent category label.
#[must_use]
pub(crate) const fn http_status_category(status: u16) -> &'static str {
    match status {
        300..=399 => "redirect",
        400 => "bad request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not found",
        429 => "rate limited",
        402 | 405..=428 | 430..=499 => "client error",
        500..=599 => "server error",
        _ => "unexpected status",
    }
}

impl HttpResponse {
    /// Return an error when the HTTP status is outside `200..=299`.
    ///
    /// The error records only the status code and a locally defined category, omitting the
    /// provider-controlled response body so echoed credentials or tokens cannot leak into logs.
    ///
    /// ```
    /// use laravel_rust_socialite_providers_core::{Error, HttpResponse};
    ///
    /// let resp = HttpResponse { status: 401, body: b"Authorization: Basic secret".to_vec() };
    /// let Err(err) = resp.ensure_success() else {
    ///     panic!("expected HttpStatus");
    /// };
    /// assert!(matches!(err, Error::HttpStatus { status: 401, category: "unauthorized" }));
    /// assert!(!format!("{err} {err:?}").contains("Basic"));
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`Error::HttpStatus`] for non-2xx responses.
    pub fn ensure_success(&self) -> Result<(), Error> {
        if (200..300).contains(&self.status) {
            Ok(())
        } else {
            Err(Error::HttpStatus {
                status: self.status,
                category: http_status_category(self.status),
            })
        }
    }
}

/// Boxed future returned by [`HttpTransport::send`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pluggable asynchronous HTTP transport used by all OAuth 2.0 and OAuth 1.0a providers.
///
/// PHP equivalent: `setHttpClient(\GuzzleHttp\Client $client)` on `AbstractProvider`.
/// Implement this trait in tests or custom runtimes to stub provider endpoints without network I/O.
pub trait HttpTransport: Send + Sync {
    /// Execute a single HTTP request without following redirects.
    fn send<'a>(&'a self, request: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, Error>>;
}

/// Hardened default [`HttpTransport`] backed by `reqwest` and pure-Rust TLS (`rustls` + `ring` +
/// `webpki-roots`).
///
/// Enforces, on every request it sends (including requests built by custom drivers):
/// - `https://` URLs only. Plain `http://` needs the explicit, test-only
///   [`ReqwestTransportBuilder::allow_insecure_http_for_testing`] opt-in.
/// - HTTP redirects disabled (`Policy::none()`) so credentials and bearer tokens never leak on
///   3xx responses.
/// - Connect and request timeouts.
/// - Streaming response body cap (1 MiB by default).
///
/// ```
/// use laravel_rust_socialite_providers_core::ReqwestTransport;
///
/// let transport = ReqwestTransport::new().unwrap();
/// assert!(!transport.allows_insecure_http());
/// ```
#[derive(Clone, Debug)]
pub struct ReqwestTransport {
    client: reqwest::Client,
    allow_http: bool,
    max_response_bytes: usize,
}

impl ReqwestTransport {
    /// Build a transport with hardened defaults (HTTPS-only, redirects disabled, 10 s connect
    /// timeout, 30 s request timeout, 1 MiB response cap).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Transport`] if the underlying TLS or HTTP client fails to initialize.
    pub fn new() -> Result<Self, Error> {
        Self::builder().build()
    }

    /// Return a builder to customize timeouts and the response size limit.
    #[must_use]
    pub fn builder() -> ReqwestTransportBuilder {
        ReqwestTransportBuilder::default()
    }

    /// Return whether plain `http://` URLs are permitted (`false` unless
    /// [`ReqwestTransportBuilder::allow_insecure_http_for_testing`] was used).
    #[must_use]
    pub const fn allows_insecure_http(&self) -> bool {
        self.allow_http
    }

    /// Return the configured streaming response body limit in bytes.
    #[must_use]
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }
}

/// Builder for [`ReqwestTransport`].
#[derive(Clone, Debug)]
pub struct ReqwestTransportBuilder {
    allow_http: bool,
    connect_timeout: Duration,
    timeout: Duration,
    max_response_bytes: usize,
    user_agent: String,
}

impl Default for ReqwestTransportBuilder {
    fn default() -> Self {
        Self {
            allow_http: false,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            timeout: DEFAULT_REQUEST_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            user_agent: concat!("laravel-rust-socialite-providers/", env!("CARGO_PKG_VERSION")).to_owned(),
        }
    }
}

impl ReqwestTransportBuilder {
    /// Allow plain `http://` requests. **Testing only**, for local mock servers.
    ///
    /// Plain HTTP exposes the client secret, authorization codes, and bearer tokens to anyone on
    /// the network path. Never enable this in production.
    #[must_use]
    pub const fn allow_insecure_http_for_testing(mut self, allow: bool) -> Self {
        self.allow_http = allow;
        self
    }

    /// Set the TCP/TLS connect timeout.
    #[must_use]
    pub const fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set the total per-request timeout.
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set the maximum allowed response body size in bytes.
    #[must_use]
    pub const fn max_response_bytes(mut self, limit: usize) -> Self {
        self.max_response_bytes = limit;
        self
    }

    /// Override the default `User-Agent` header.
    #[must_use]
    pub fn user_agent(mut self, agent: impl Into<String>) -> Self {
        self.user_agent = agent.into();
        self
    }

    /// Finalize the [`ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Transport`] if TLS or `reqwest::Client` setup fails.
    pub fn build(self) -> Result<ReqwestTransport, Error> {
        let tls = build_rustls_config()?;
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(!self.allow_http)
            .redirect(Policy::none())
            .connect_timeout(self.connect_timeout)
            .timeout(self.timeout)
            .user_agent(self.user_agent)
            .build()
            .map_err(transport_error)?;

        Ok(ReqwestTransport {
            client,
            allow_http: self.allow_http,
            max_response_bytes: self.max_response_bytes,
        })
    }
}

fn build_rustls_config() -> Result<ClientConfig, Error> {
    // Rustls marks ring deprecated in favor of aws-lc-rs, but ring is pure-Rust/minimal and
    // avoids native C/CMake build requirements.
    #[allow(deprecated)]
    let provider = ring::default_provider();
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| Error::Transport(err.to_string()))?
        .with_root_certificates(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth()
        .pipe(Ok)
}

trait Pipe: Sized {
    fn pipe<R>(self, f: impl FnOnce(Self) -> R) -> R {
        f(self)
    }
}
impl<T> Pipe for T {}

impl HttpTransport for ReqwestTransport {
    fn send<'a>(&'a self, request: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, Error>> {
        Box::pin(async move {
            let parsed = validate_request_url(&request.url, "url", self.allow_http)?;

            let mut header_map = HeaderMap::new();
            for (name, value) in &request.headers {
                let header_name = HeaderName::from_bytes(name.as_bytes())
                    .map_err(|err| Error::Transport(format!("invalid header name: {err}")))?;
                let header_value = HeaderValue::from_str(value)
                    .map_err(|err| Error::Transport(format!("invalid header value: {err}")))?;
                header_map.append(header_name, header_value);
            }

            let mut builder = match request.method {
                HttpMethod::Get => self.client.get(parsed),
                HttpMethod::Post => self.client.post(parsed),
            };

            if let Some(form_pairs) = &request.form_body {
                let encoded = encode_form_body(form_pairs);
                header_map.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/x-www-form-urlencoded"),
                );
                builder = builder.body(encoded);
            }

            let mut response = builder
                .headers(header_map)
                .send()
                .await
                .map_err(transport_error)?;

            let status = response.status().as_u16();
            if let Some(declared_len) = response.content_length()
                && declared_len > self.max_response_bytes as u64
            {
                return Err(Error::ResponseTooLarge {
                    limit: self.max_response_bytes,
                });
            }

            let mut body = Zeroizing::new(Vec::new());
            while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
                if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                    return Err(Error::ResponseTooLarge {
                        limit: self.max_response_bytes,
                    });
                }
                body.extend_from_slice(&chunk);
            }

            Ok(HttpResponse {
                status,
                body: std::mem::take(&mut *body),
            })
        })
    }
}

/// Convert a `reqwest` error into [`Error::Transport`] without the request URL.
///
/// `reqwest::Error`'s `Display` includes the URL, and some provider endpoints (Facebook's Graph
/// `/me`) carry `access_token` and `appsecret_proof` in the query string.
fn transport_error(err: reqwest::Error) -> Error {
    let err = err.without_url();
    let kind = if err.is_timeout() {
        "request timed out"
    } else if err.is_connect() {
        "connection failed"
    } else if err.is_redirect() {
        "redirect rejected"
    } else if err.is_body() || err.is_decode() {
        "response body error"
    } else if err.is_builder() {
        "invalid request"
    } else {
        "request failed"
    };
    // Walk the source chain (I/O, TLS, and HTTP protocol errors) for diagnostics. None of these
    // layers format the URL, query, headers, or body.
    let mut detail = String::new();
    let mut source = std::error::Error::source(&err);
    while let Some(cause) = source {
        detail.push_str(": ");
        detail.push_str(&cause.to_string());
        source = cause.source();
    }
    Error::Transport(crate::validation::sanitize_text(
        &format!("{kind}{detail}"),
        crate::validation::MAX_ERROR_EXCERPT_BYTES,
    ))
}

/// Encode key-value pairs as `application/x-www-form-urlencoded` (RFC 1738 / HTML form style).
pub(crate) fn encode_form_body(pairs: &[(String, String)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        serializer.append_pair(k, v);
    }
    serializer.finish()
}

/// Build a default shared [`ReqwestTransport`].
pub(crate) fn default_transport() -> Result<Arc<dyn HttpTransport>, Error> {
    Ok(Arc::new(ReqwestTransport::new()?))
}
