//! The machine credential at run time (ADR-0016 stage 7): get a DPoP-bound access token from the identity provider with a signed client assertion, keep it for its short
//! life, and make a proof for each upstream request. The documents themselves are built by [`access_gate_gateway_core::machine`]; this file only does the I/O and keeps the state.
//!
//! One isolate holds one throw-away DPoP key (made on first use from the platform's secure random source, never stored or sent anywhere but as a public key in a proof) and the
//! token the provider bound to it. A new isolate starts again with a new key and a new token: nothing is shared between isolates and nothing is written anywhere. The token
//! lives five minutes at the provider; it is replaced when less than [`TOKEN_MIN_REMAINING_SECS`] remain.

use crate::config::UpstreamOidc;
use access_gate_gateway_core::machine::{
    parse_token_response, token_request_body, DpopKey, MachineKey, Token,
};
use anyhow::{anyhow, bail, Context, Result};
use std::cell::RefCell;
use std::rc::Rc;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

/// How long the token request may take before it is abandoned (milliseconds). The provider is in the same region of the platform; a stall must not hold an upload.
const TOKEN_TIMEOUT_MS: u32 = 10_000;

/// What this isolate holds.
struct State {
    /// The key the token is bound to.
    dpop: Rc<DpopKey>,
    /// The current token, once there is one.
    token: Option<Token>,
}

thread_local! {
    /// The isolate's DPoP key and token (a Worker isolate runs one thread, so a thread-local is enough).
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// Seconds since the epoch.
fn now_secs() -> u64 {
    // `Date.now()` is milliseconds as a floating-point number; truncating to whole seconds is what the documents want.
    (js_sys::Date::now() / 1000.0) as u64
}

/// `n` random bytes from the platform's secure source.
fn random(n: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; n];
    getrandom::getrandom(&mut bytes).map_err(|e| anyhow!("entropy unavailable: {e}"))?;
    Ok(bytes)
}

/// A fresh unique id for a document (96 random bits, hex).
fn jti() -> Result<String> {
    Ok(random(12)?.iter().map(|b| format!("{b:02x}")).collect())
}

/// The isolate's DPoP key, made on first use.
fn dpop_key() -> Result<Rc<DpopKey>> {
    if let Some(k) = STATE.with(|s| s.borrow().as_ref().map(|st| st.dpop.clone())) {
        return Ok(k);
    }
    // A random 32-byte value is a valid P-256 scalar except with probability about 2^-128; try a few times rather than fail the request on that.
    let key = (0..3)
        .find_map(|_| {
            random(32)
                .ok()
                .and_then(|b| DpopKey::from_secret_bytes(&b).ok())
        })
        .map(Rc::new)
        .context("could not make a DPoP key")?;
    STATE.with(|s| {
        *s.borrow_mut() = Some(State {
            dpop: key.clone(),
            token: None,
        })
    });
    Ok(key)
}

/// A usable token: the cached one, or a new one from the provider.
async fn token(oidc: &UpstreamOidc, dpop: &DpopKey) -> Result<Token> {
    // One clock reading for the whole decision; then the cached token, while it has enough life left.
    let now = now_secs();
    if let Some(t) = STATE.with(|s| s.borrow().as_ref().and_then(|st| st.token.clone())) {
        if t.usable_at(now) {
            return Ok(t);
        }
    }
    // Otherwise ask the provider; two requests racing here both ask, which is harmless (the later token replaces the earlier).
    let fresh = request_token(oidc, dpop, now).await?;
    // Keep it for the requests that follow in this isolate.
    STATE.with(|s| {
        if let Some(st) = s.borrow_mut().as_mut() {
            st.token = Some(fresh.clone());
        }
    });
    Ok(fresh)
}

/// One token request to the provider: a client-credentials grant, authenticated by a signed assertion, with a DPoP proof so the token is bound to this isolate's key.
async fn request_token(oidc: &UpstreamOidc, dpop: &DpopKey, now: u64) -> Result<Token> {
    // The long-lived key is parsed here, once per token request (about every four and a half minutes), so no parsed copy of it lives longer than the request.
    let key = MachineKey::from_jwk(&oidc.key_jwk)?;
    // The client assertion proves who we are; the proof shows which throw-away key the token must be bound to.
    let assertion = key.client_assertion(&oidc.client_id, &oidc.issuer, now, &jti()?)?;
    let proof = dpop.proof("POST", &oidc.token_url, None, now, &jti()?)?;
    // The request headers: a form body, JSON back, and the DPoP proof for the token request.
    let headers = web_sys::Headers::new().map_err(js)?;
    headers
        .set("content-type", "application/x-www-form-urlencoded")
        .map_err(js)?;
    headers.set("accept", "application/json").map_err(js)?;
    headers.set("dpop", &proof).map_err(js)?;
    // A Worker's own `fetch` sends no `User-Agent`, and the platform's edge rules refuse a request without one (a browser always sends one), so the token request names this software.
    headers
        .set(
            "user-agent",
            concat!("access-gate-gateway/", env!("CARGO_PKG_VERSION")),
        )
        .map_err(js)?;
    let init = web_sys::RequestInit::new();
    init.set_method("POST");
    init.set_headers(&headers);
    init.set_body(&wasm_bindgen::JsValue::from_str(&token_request_body(
        &oidc.client_id,
        &assertion,
        &oidc.scope,
    )));
    // The token endpoint never redirects; a redirect is an error, not something to follow with a credential.
    init.set_redirect(web_sys::RequestRedirect::Manual);
    init.set_signal(Some(&web_sys::AbortSignal::timeout_with_u32(
        TOKEN_TIMEOUT_MS,
    )));
    // The request, and the global scope that can send it (a Worker has no `window`).
    let request = web_sys::Request::new_with_str_and_init(&oidc.token_url, &init).map_err(js)?;
    let global: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
    let response: web_sys::Response = JsFuture::from(global.fetch_with_request(&request))
        .await
        .map_err(|_| anyhow!("the token endpoint could not be reached"))?
        .unchecked_into();
    // The status is only for the log; the body decides.
    let status = response.status();
    let text = JsFuture::from(response.text().map_err(js)?)
        .await
        .map_err(js)?
        .as_string()
        .unwrap_or_default();
    // The core reads the body and names only an error code from it; the status is added for the log.
    parse_token_response(&text, now).map_err(|e| {
        if status == 200 {
            e
        } else {
            anyhow!("token endpoint answered {status}: {e}")
        }
    })
}

/// Convert a JavaScript value to an error text.
fn js(e: wasm_bindgen::JsValue) -> anyhow::Error {
    anyhow!("{}", e.as_string().unwrap_or_else(|| format!("{e:?}")))
}

/// The two request headers for one upstream request: `Authorization: DPoP <token>` and the `DPoP` proof for exactly this method and URL.
///
/// # Errors
/// The token could not be had (the provider is unreachable or refused), or `url` is not an absolute http(s) URL.
pub async fn headers(oidc: &UpstreamOidc, method: &str, url: &str) -> Result<(String, String)> {
    // The isolate's key, then a token bound to it.
    let dpop = dpop_key()?;
    let t = token(oidc, &dpop).await?;
    // A proof per request: a new `jti` and time, the method, the address without its query, and the hash of this token.
    let proof = dpop.proof(method, url, Some(t.as_str()), now_secs(), &jti()?)?;
    if proof.is_empty() {
        bail!("empty proof");
    }
    Ok((format!("DPoP {}", t.as_str()), proof))
}
