//! Provider token and userinfo responses: JSON parsing and user mapping for every built-in
//! driver, plus GitHub's `/user/emails` lookup, against hostile provider bodies.
//!
//! Input layout: the first byte picks the driver, the second the HTTP status pattern; the rest
//! is split on `0x00` into the token response, userinfo response and GitHub emails response.

#![no_main]

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use laravel_rust_socialite_providers_core::{
    BoxFuture, DriverConfig, Error, HttpRequest, HttpResponse, HttpTransport, SocialiteManager,
};
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};

const CLIENT_SECRET: &str = "fuzz-client-secret-value";
const CODE: &str = "fuzz-authorization-code";
const VERIFIER: &str = "fuzz-pkce-verifier-0123456789abcdefghijklmnopqrstuv";
const STATE: &str = "fuzz-state-value";
const DRIVERS: &[&str] = &[
    "azure",
    "discord",
    "facebook",
    "github",
    "gitlab",
    "google",
    "okta",
    "slack",
    "slack-openid",
    "twitch",
];

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

struct Replay {
    responses: Mutex<Vec<HttpResponse>>,
}

impl HttpTransport for Replay {
    fn send<'a>(&'a self, request: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, Error>> {
        // Requests never carry raw CR/LF in headers and Debug never shows the client secret.
        for (name, value) in &request.headers {
            assert!(!name.contains(['\r', '\n']) && !value.contains(['\r', '\n']));
        }
        assert!(!format!("{request:?}").contains(CLIENT_SECRET));
        let next = self.responses.lock().ok().and_then(|mut q| q.pop());
        Box::pin(async move { next.ok_or_else(|| Error::Transport("exhausted".to_owned())) })
    }
}

fn assert_no_secret(err: &Error) {
    let text = format!("{err} {err:?}");
    for secret in [CLIENT_SECRET, CODE, VERIFIER] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let driver = DRIVERS[data[0] as usize % DRIVERS.len()];
    let status_bits = data[1];
    let bodies: Vec<&[u8]> = data[2..].splitn(3, |&b| b == 0).collect();
    let body = |i: usize| bodies.get(i).copied().unwrap_or_default().to_vec();
    let status = |i: u8| {
        if status_bits & (1 << i) == 0 {
            200
        } else {
            400 + u16::from(i)
        }
    };

    // Map each body straight through the driver's mapper as well.
    let manager = SocialiteManager::with_transport(Arc::new(Replay {
        responses: Mutex::new(Vec::new()),
    }));
    let mut config = DriverConfig::new(
        "fuzz-client-id",
        CLIENT_SECRET,
        "https://app.example.test/login/service/fuzz/callback",
    );
    if driver == "okta" {
        config = config.with_option("base_url", "https://dev-1.okta.test");
    }
    manager.configure(driver, config.clone());
    let Ok(provider) = manager.oauth2(driver) else {
        return;
    };
    for i in 0..bodies.len() {
        if let Ok(Value::Object(raw)) = serde_json::from_slice::<Value>(&body(i)) {
            match provider.map_raw_user(raw) {
                Ok(profile) => {
                    assert!(!profile.id.trim().is_empty());
                    if profile.email.is_none() {
                        assert_eq!(profile.email_verified, None);
                    }
                }
                Err(err) => assert_no_secret(&err),
            }
        }
    }

    // Full code exchange with fuzzed token, userinfo and GitHub emails responses.
    let mut responses = vec![
        HttpResponse {
            status: status(0),
            body: body(0),
        },
        HttpResponse {
            status: status(1),
            body: body(1),
        },
        HttpResponse {
            status: status(2),
            body: body(2),
        },
    ];
    responses.reverse();
    let manager = SocialiteManager::with_transport(Arc::new(Replay {
        responses: Mutex::new(responses),
    }));
    manager.configure(driver, config);
    let Ok(provider) = manager.oauth2(driver) else {
        return;
    };
    let verifier = provider.uses_pkce().then_some(VERIFIER);
    match block_on(provider.exchange_code(CODE, Some(STATE), Some(STATE), verifier)) {
        Ok(user) => {
            assert!(!user.id.trim().is_empty());
            assert!(!user.token().is_empty());
            if user.email.is_none() {
                assert_eq!(user.email_verified, None);
            }
            if driver == "azure" {
                assert_eq!(user.email_verified, None, "Azure email is never verified");
            }
            // `raw` is provider-controlled and may repeat anything, so check the redacted fields
            // with it removed.
            let mut redacted = user.clone();
            redacted.raw = Map::new();
            let dbg = format!("{redacted:?}");
            assert!(dbg.contains("token: [REDACTED]"), "{dbg}");
        }
        Err(err) => assert_no_secret(&err),
    }

    // Refresh responses go through the same parser.
    let manager = SocialiteManager::with_transport(Arc::new(Replay {
        responses: Mutex::new(vec![HttpResponse {
            status: status(0),
            body: body(0),
        }]),
    }));
    let mut config = DriverConfig::new(
        "fuzz-client-id",
        CLIENT_SECRET,
        "https://app.example.test/login/service/fuzz/callback",
    );
    if driver == "okta" {
        config = config.with_option("base_url", "https://dev-1.okta.test");
    }
    manager.configure(driver, config);
    if let Ok(provider) = manager.oauth2(driver) {
        match block_on(provider.refresh_token("fuzz-refresh-token")) {
            Ok(token) => assert!(!token.access_token.is_empty()),
            Err(err) => {
                // The refresh request carries only the client secret and the refresh token.
                let text = format!("{err} {err:?}");
                assert!(!text.contains(CLIENT_SECRET), "{text}");
                assert!(!text.contains("fuzz-refresh-token"), "{text}");
            }
        }
    }
});
