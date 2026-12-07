//! Strict URL, path-segment, parameter, and error-body validation helpers.

use url::Url;

use crate::Error;

/// Reserved OAuth 2.0 protocol parameters that cannot be overridden through custom `with_params`.
const RESERVED_OAUTH2_PARAMS: &[&str] = &[
    "client_id",
    "client_secret",
    "redirect_uri",
    "response_type",
    "state",
    "code_challenge",
    "code_challenge_method",
    "code",
    "code_verifier",
    "grant_type",
];

/// Maximum number of bytes preserved in sanitized upstream error excerpts.
pub(crate) const MAX_ERROR_EXCERPT_BYTES: usize = 256;

/// Reject reserved OAuth 2.0 protocol query/form parameters (case-insensitive).
pub(crate) fn check_not_reserved_param(key: &str) -> Result<(), Error> {
    if key.is_empty() || key.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::ReservedParameter {
            parameter: sanitize_text(key, 64),
        });
    }
    let lower = key.to_ascii_lowercase();
    if RESERVED_OAUTH2_PARAMS.contains(&lower.as_str()) {
        return Err(Error::ReservedParameter {
            parameter: key.to_owned(),
        });
    }
    Ok(())
}

/// Validate an endpoint or base URL for custom OAuth providers (`okta`, `gitlab`, `azure`).
///
/// Enforces:
/// - No ASCII control characters or backslashes.
/// - Valid URL syntax with `https://` scheme (or `http://` only when `allow_http` is `true`).
/// - Present host, no embedded username/password (`userinfo`).
/// - No query string and no fragment.
/// - No `.` or `..` path segments or percent-encoded path traversal (`%2e`, `%2f`, `%5c`, `%00`).
pub(crate) fn validate_base_url(raw: &str, field: &str, allow_http: bool) -> Result<Url, Error> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "URL must not contain control characters".to_owned(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "URL must not be empty".to_owned(),
        });
    }
    if trimmed.contains('\\') {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "URL must not contain backslashes".to_owned(),
        });
    }

    let lower = trimmed.to_ascii_lowercase();
    for forbidden in ["%2e", "%2f", "%5c", "%00"] {
        if lower.contains(forbidden) {
            return Err(Error::InvalidUrl {
                field: field.to_owned(),
                message: format!("URL must not contain encoded traversal sequence `{forbidden}`"),
            });
        }
    }

    let parsed = Url::parse(trimmed).map_err(|err| Error::InvalidUrl {
        field: field.to_owned(),
        message: err.to_string(),
    })?;

    let scheme_ok = parsed.scheme() == "https" || (allow_http && parsed.scheme() == "http");
    if !scheme_ok {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: format!("URL scheme `{}` is not allowed; expected https", parsed.scheme()),
        });
    }

    if parsed.host_str().is_none() {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "URL must include a host".to_owned(),
        });
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "URL must not contain userinfo credentials".to_owned(),
        });
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "base URL must not contain a query string or fragment".to_owned(),
        });
    }

    // Check raw path segments before url normalization as well as parsed segments.
    if let Some(after_scheme) = trimmed.split("://").nth(1)
        && let Some(path_part) = after_scheme.find('/').map(|i| &after_scheme[i..])
    {
        for seg in path_part.split('/') {
            if seg == "." || seg == ".." {
                return Err(Error::InvalidUrl {
                    field: field.to_owned(),
                    message: "URL must not contain path traversal segments".to_owned(),
                });
            }
        }
    }

    Ok(parsed)
}

/// Validate a request URL (may contain a query string, must not contain userinfo or fragments).
pub(crate) fn validate_request_url(raw: &str, field: &str, allow_http: bool) -> Result<Url, Error> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "URL must not contain control characters".to_owned(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "URL must not be empty".to_owned(),
        });
    }
    let parsed = Url::parse(trimmed).map_err(|err| Error::InvalidUrl {
        field: field.to_owned(),
        message: err.to_string(),
    })?;
    let scheme_ok = parsed.scheme() == "https" || (allow_http && parsed.scheme() == "http");
    if !scheme_ok {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: format!("URL scheme `{}` is not allowed; expected https", parsed.scheme()),
        });
    }
    if parsed.host_str().is_none() {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "URL must include a host".to_owned(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "URL must not contain userinfo credentials".to_owned(),
        });
    }
    if parsed.fragment().is_some() {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "request URL must not contain a fragment".to_owned(),
        });
    }
    Ok(parsed)
}

/// Validate a redirect URI (`http://` or `https://`, no control characters or userinfo).
pub(crate) fn validate_redirect_uri(raw: &str) -> Result<Url, Error> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::InvalidUrl {
            field: "redirect_uri".to_owned(),
            message: "redirect_uri must not contain control characters".to_owned(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidUrl {
            field: "redirect_uri".to_owned(),
            message: "redirect_uri must not be empty".to_owned(),
        });
    }
    let parsed = Url::parse(trimmed).map_err(|err| Error::InvalidUrl {
        field: "redirect_uri".to_owned(),
        message: err.to_string(),
    })?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(Error::InvalidUrl {
            field: "redirect_uri".to_owned(),
            message: format!("unsupported redirect_uri scheme `{}`", parsed.scheme()),
        });
    }
    if parsed.host_str().is_none() {
        return Err(Error::InvalidUrl {
            field: "redirect_uri".to_owned(),
            message: "redirect_uri must include a host".to_owned(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::InvalidUrl {
            field: "redirect_uri".to_owned(),
            message: "redirect_uri must not contain userinfo".to_owned(),
        });
    }
    if parsed.fragment().is_some() {
        return Err(Error::InvalidUrl {
            field: "redirect_uri".to_owned(),
            message: "redirect_uri must not contain a fragment".to_owned(),
        });
    }
    Ok(parsed)
}

/// Validate a single URL path segment (such as Azure `tenant`, Okta `auth_server_id`, or Facebook
/// Graph API version).
///
/// Only ASCII `[A-Za-z0-9._-]` is accepted, length `1..=128`, and `.` / `..` traversal is
/// forbidden.
pub(crate) fn validate_path_segment<'a>(segment: &'a str, field: &str) -> Result<&'a str, Error> {
    if segment.is_empty() || segment.len() > 128 {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "path segment must be between 1 and 128 bytes".to_owned(),
        });
    }
    if segment == "." || segment == ".." || segment.contains("..") {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "path segment must not contain traversal sequences".to_owned(),
        });
    }
    if !segment
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidUrl {
            field: field.to_owned(),
            message: "path segment contains disallowed characters".to_owned(),
        });
    }
    Ok(segment)
}

/// Validate a Discord CDN avatar file extension (ASCII alphanumeric, 1..=8 chars).
pub(crate) fn validate_extension<'a>(ext: &'a str, field: &str) -> Result<&'a str, Error> {
    if ext.is_empty() || ext.len() > 8 || !ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(Error::InvalidConfig {
            driver: "discord".to_owned(),
            message: format!("invalid `{field}` extension"),
        });
    }
    Ok(ext)
}

/// Strip ASCII control characters and truncate an untrusted error body to `max_bytes` UTF-8 bytes.
pub(crate) fn sanitize_error_body(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    sanitize_text(&text, MAX_ERROR_EXCERPT_BYTES)
}

pub(crate) fn sanitize_text(text: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_bytes));
    for ch in text.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if out.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        out.push(mapped);
    }
    out.trim().to_owned()
}
