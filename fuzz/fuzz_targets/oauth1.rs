//! OAuth 1.0a: RFC 5849 percent-encoding, HMAC-SHA1 signing, `Authorization` header building,
//! form-encoded token response parsing, and the Twitter three-legged flow against hostile
//! provider responses.
//!
//! Input layout: fields separated by `0x00`.
//! `[method, uri, consumer_secret, token_secret, param_key, param_value, response_1, response_2,
//! response_3, callback_token, callback_verifier]`.

#![no_main]

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use laravel_rust_socialite_providers_core::oauth1::{
    build_authorization_header, hmac_sha1_sign, parse_token_response, percent_encode,
};
use laravel_rust_socialite_providers_core::providers::TwitterProvider;
use laravel_rust_socialite_providers_core::{
    BoxFuture, Error, HttpRequest, HttpResponse, HttpTransport, OAuth1RequestToken, ProviderCredentials,
    SecretString,
};
use libfuzzer_sys::fuzz_target;

const CONSUMER_SECRET: &str = "fuzz-consumer-secret-value";
const STORED_SECRET: &str = "fuzz-stored-token-secret";

/// Every transport future in this harness is immediately ready, so one poll completes it.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

struct Replay(Mutex<Vec<Vec<u8>>>);

impl HttpTransport for Replay {
    fn send<'a>(&'a self, _request: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, Error>> {
        let next = self.0.lock().ok().and_then(|mut q| q.pop());
        Box::pin(async move {
            match next {
                Some(mut body) => {
                    // The first byte picks the status so error paths are exercised too.
                    let status = match body.first().copied() {
                        Some(b'4') => 400,
                        Some(b'5') => 500,
                        Some(b'3') => 302,
                        _ => 200,
                    };
                    if status != 200 {
                        body.remove(0);
                    }
                    Ok(HttpResponse { status, body })
                }
                None => Err(Error::Transport("exhausted".to_owned())),
            }
        })
    }
}

fn check_percent_encoding(input: &str) {
    let encoded = percent_encode(input);
    let bytes = encoded.as_bytes();
    let mut decoded = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            assert!(i + 2 < bytes.len(), "truncated escape in {encoded}");
            let hex = &encoded[i + 1..i + 3];
            assert!(
                hex.bytes()
                    .all(|h| h.is_ascii_digit() || (b'A'..=b'F').contains(&h)),
                "lowercase or invalid hex in {encoded}"
            );
            decoded.push(u8::from_str_radix(hex, 16).unwrap_or_default());
            i += 3;
        } else {
            assert!(
                b.is_ascii_alphanumeric() || b"-._~".contains(&b),
                "unencoded reserved byte {b:#x} in {encoded}"
            );
            decoded.push(b);
            i += 1;
        }
    }
    assert_eq!(decoded, input.as_bytes(), "percent-encoding must round-trip");
}

fn assert_no_secret(err: &Error) {
    let text = format!("{err} {err:?}");
    assert!(!text.contains(CONSUMER_SECRET), "consumer secret leaked: {text}");
    assert!(!text.contains(STORED_SECRET), "token secret leaked: {text}");
}

fuzz_target!(|data: &[u8]| {
    let fields: Vec<String> = data
        .split(|&b| b == 0)
        .map(|f| String::from_utf8_lossy(f).into_owned())
        .collect();
    let field = |i: usize| fields.get(i).map(String::as_str).unwrap_or("");

    for i in 0..fields.len().min(6) {
        check_percent_encoding(field(i));
    }

    // Signing never panics; a signature is always Base64 of a 20-byte SHA-1 MAC.
    let params = [
        ("oauth_consumer_key", "key"),
        ("oauth_nonce", "nonce"),
        (field(4), field(5)),
        ("oauth_signature", "ignored"),
    ];
    let token_secret = (!field(3).is_empty()).then(|| field(3));
    if let Ok(sig) = hmac_sha1_sign(field(0), field(1), &params, field(2), token_secret) {
        assert_eq!(sig.len(), 28, "HMAC-SHA1 Base64 length");
        // Same inputs, same signature.
        let again = hmac_sha1_sign(field(0), field(1), &params, field(2), token_secret);
        assert_eq!(again.ok().as_deref(), Some(sig.as_str()));
    }
    let header = build_authorization_header(&params);
    assert!(header.starts_with("OAuth "));
    assert!(!header.contains(['\r', '\n']), "header injection: {header}");

    // Token response parsing never panics and never returns an empty token.
    for i in 6..9 {
        if let Ok((token, secret, _confirmed)) = parse_token_response(field(i).as_bytes()) {
            assert!(token.as_deref() != Some(""));
            assert!(secret.as_ref().is_none_or(|s: &SecretString| !s.is_empty()));
        }
    }
    let _ = parse_token_response(data);

    // Full Twitter flow with fuzzed provider responses and callback values.
    let Ok(creds) = ProviderCredentials::new(
        "fuzz-consumer-key",
        CONSUMER_SECRET,
        "https://app.example.test/login/service/twitter/callback",
    ) else {
        return;
    };
    let mut queue: Vec<Vec<u8>> = (6..9).map(|i| field(i).as_bytes().to_vec()).collect();
    queue.reverse();
    let transport = Arc::new(Replay(Mutex::new(queue)));
    let Ok(twitter) = TwitterProvider::new(creds).with_transport(transport).build() else {
        return;
    };

    match block_on(twitter.request_token()) {
        Ok(auth) => {
            assert!(!auth.request_token.token.is_empty());
            assert!(!auth.request_token.token_secret.is_empty());
            let url = url::Url::parse(&auth.url).expect("authorization URL parses");
            assert_eq!(url.host_str(), Some("api.twitter.com"));
            let tokens: Vec<_> = url.query_pairs().filter(|(k, _)| k == "oauth_token").collect();
            assert_eq!(tokens.len(), 1);
            assert_eq!(tokens[0].1, auth.request_token.token.as_str());
            // Debug output must not depend on the secret at all.
            let mut other = auth.clone();
            other.request_token.token_secret = SecretString::new("different-secret");
            assert_eq!(format!("{auth:?}"), format!("{other:?}"));
        }
        Err(err) => assert_no_secret(&err),
    }

    let stored = OAuth1RequestToken {
        token: field(9).to_owned(),
        token_secret: SecretString::new(STORED_SECRET),
    };
    let callback_token = field(9);
    let callback_verifier = field(10);
    match block_on(twitter.user_from_callback(callback_token, callback_verifier, stored)) {
        Ok(user) => {
            assert!(!user.id.trim().is_empty());
            assert!(!user.token().is_empty());
            assert!(user.token_secret().is_some_and(|s| !s.is_empty()));
            let dbg = format!("{user:?}");
            assert!(!dbg.contains(CONSUMER_SECRET));
        }
        Err(err) => assert_no_secret(&err),
    }

    // A callback whose token differs from the stored one always fails before any request.
    let stored = OAuth1RequestToken {
        token: format!("{}x", field(9)),
        token_secret: SecretString::new(STORED_SECRET),
    };
    if !callback_token.trim().is_empty() && !callback_verifier.trim().is_empty() {
        assert!(matches!(
            block_on(twitter.user_from_callback(callback_token, callback_verifier, stored)),
            Err(Error::StateMismatch)
        ));
    }
});
