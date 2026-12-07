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

use crate::Error;
use crate::validation::{sanitize_error_body, validate_request_url};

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

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if k.eq_ignore_ascii_case("authorization") {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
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

/// Raw HTTP response returned by an [`HttpTransport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code (e.g. `200`).
    pub status: u16,
    /// Raw response body bytes (bounded by the transport's size cap).
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Return an error when the HTTP status is outside `200..=299`, stripping control characters
    /// and truncating the upstream body to at most 256 bytes.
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
                body: sanitize_error_body(&self.body),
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
/// Enforces:
/// - `https://` URLs by default (`allow_http(true)` is opt-in for local mock testing).
/// - HTTP redirects disabled (`Policy::none()`) so credentials and bearer tokens never leak on
///   3xx responses.
/// - Connect and request timeouts.
/// - Streaming response body cap (1 MiB by default).
///
/// ```
/// use laravel_rust_socialite_providers_core::ReqwestTransport;
///
/// let transport = ReqwestTransport::new().unwrap();
/// assert!(!transport.allows_http());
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

    /// Return a builder to customize timeouts, response size limits, or `allow_http` for local
    /// testing.
    #[must_use]
    pub fn builder() -> ReqwestTransportBuilder {
        ReqwestTransportBuilder::default()
    }

    /// Return whether plain `http://` URLs are permitted (always `false` by default).
    #[must_use]
    pub const fn allows_http(&self) -> bool {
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
    /// Allow plain `http://` requests (for local mock testing only; keep `false` in production).
    #[must_use]
    pub const fn allow_http(mut self, allow: bool) -> Self {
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
            .map_err(|err| Error::Transport(err.to_string()))?;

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
                .map_err(|err| Error::Transport(err.to_string()))?;

            let status = response.status().as_u16();
            if let Some(declared_len) = response.content_length()
                && declared_len > self.max_response_bytes as u64
            {
                return Err(Error::ResponseTooLarge {
                    limit: self.max_response_bytes,
                });
            }

            let mut body = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|err| Error::Transport(err.to_string()))?
            {
                if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                    return Err(Error::ResponseTooLarge {
                        limit: self.max_response_bytes,
                    });
                }
                body.extend_from_slice(&chunk);
            }

            Ok(HttpResponse { status, body })
        })
    }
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
