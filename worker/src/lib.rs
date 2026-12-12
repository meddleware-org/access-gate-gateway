//! The access-gate gateway as a Cloudflare Worker: an I/O adapter on `access-gate-gateway-core`.
//!
//! Everything the gateway decides is the core's (`Gateway::handle`, the proof and signature checks, the
//! Sui reads, the header / path / config policy, the quota maths). This crate supplies only what a
//! Worker has and a server does not:
//!
//! | File | Role |
//! | --- | --- |
//! | `lib.rs` | the `fetch` / `scheduled` entry points, routing around the core (`/healthz`, CORS, 508) |
//! | `state.rs`, `do_state.rs` | `StateStore` over the region-sharded SQLite Durable Object `NonceRateState` |
//! | `upstream.rs` | `Upstream` over streamed `fetch`: byte cap, `FixedLengthStream`, public edge cache |
//! | `transport.rs` | the gRPC-web `Transport` over `fetch` |
//! | `config.rs`, `region.rs`, `cors.rs`, `json.rs`, `out.rs` | Worker-only variables, shard routing, CORS, body rendering, response assembly |
//! | `quota_guard.rs` | the `scheduled` quota guard |
//!
//! Parity target: `gateway-workers` (TypeScript), request for request. A panic cannot be caught on
//! wasm32 (it is a trap, answered by the runtime's generic 500 without the JSON/CORS shape), so the
//! request path is linted free of `unwrap`, `expect`, `panic!` and indexing (`[lints.clippy]`).
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

/// Worker-only variables on top of the shared configuration.
mod config;
/// The CORS grants every response carries.
mod cors;
// The `#[durable_object]` macro in this module generates a constructor and a `fetch` method that cannot carry a doc comment, so the doc lints are
// relaxed for it; every item written by hand in it is documented (check-docs measures that).
/// The Durable Object that holds nonces, rate windows and redemptions.
#[allow(missing_docs, clippy::missing_docs_in_private_items)]
mod do_state;
/// Test-only routes, compiled only with the `test-hooks` feature.
#[cfg(feature = "test-hooks")]
mod hooks;
/// Rendering of the gateway's own JSON answers.
mod json;
/// The machine credential presented to the upstream: the token request, the cached token and the per-request proof.
mod machine_cred;
/// The response type the Worker assembles before CORS is applied.
mod out;
/// The scheduled check of Workers usage against the plan's allowances.
mod quota_guard;
/// Which Durable Object shard a request uses.
mod region;
/// The `StateStore` over the Durable Object.
mod state;
/// The gRPC-web transport over `fetch`.
mod transport;
/// The upstream over streamed `fetch`.
mod upstream;

pub use do_state::NonceRateState;

use access_gate_gateway_core::chain::SuiRpc;
use access_gate_gateway_core::config::Env as CoreEnv;
use access_gate_gateway_core::gateway::{Gateway, JsonReply, Reply, RequestHead};
use access_gate_gateway_core::headers::{cors_allowed_origin, via_is_looped};
use access_gate_gateway_core::net::rate_key;
use config::WorkerConfig;
use out::{finish, Out};
use state::{Budgets, DoState};
use std::cell::RefCell;
use std::rc::Rc;
use transport::WorkerTransport;
use upstream::{ProxyRequest, WorkerUpstream};
use wasm_bindgen::JsValue;
use worker::{
    console_error, console_log, event, Context, Env, Result, ScheduleContext, ScheduledEvent,
};

/// Reads Worker `vars` and secrets (both are plain strings on `env`).
struct WorkerEnv<'a>(&'a Env);

impl CoreEnv for WorkerEnv<'_> {
    /// A variable or secret by name; one that is unset, or not a string, is `None`.
    fn get(&self, key: &str) -> Option<String> {
        js_sys::Reflect::get(self.0, &JsValue::from_str(key))
            .ok()
            .and_then(|v| v.as_string())
    }
}

/// Configuration and the Sui client, built once per isolate.
struct Shared {
    /// The configuration.
    cfg: WorkerConfig,
    /// The Sui client.
    chain: SuiRpc<WorkerTransport>,
}

thread_local! {
    /// The cached configuration and client for this isolate (a Worker isolate runs one thread, so a thread-local is enough).
    static SHARED: RefCell<Option<Rc<Shared>>> = const { RefCell::new(None) };
}

/// Build the shared configuration and client for this isolate from the environment.
fn shared(env: &Env) -> anyhow::Result<Rc<Shared>> {
    // Build once per isolate: later requests reuse the parsed configuration and the cache inside the chain client.
    if let Some(s) = SHARED.with(|c| c.borrow().clone()) {
        return Ok(s);
    }
    // Validated here, on the first request; a bad value is then a 500 for every request (fail closed) rather than a half-working gateway.
    let cfg = WorkerConfig::load(&WorkerEnv(env))?;
    let chain = SuiRpc::new(
        WorkerTransport {
            auth: cfg.core.sui_rpc_auth_header.clone(),
            // `fetch` takes the timeout as a 32-bit number of milliseconds.
            timeout_ms: u32::try_from(cfg.core.rpc_timeout_secs.saturating_mul(1000))
                .unwrap_or(u32::MAX),
        },
        cfg.core.sui_rpc_url.clone(),
        cfg.core.ownership_cache_ttl_ms,
        cfg.core.rpc_timeout_secs.saturating_mul(1000),
    );
    let s = Rc::new(Shared { cfg, chain });
    SHARED.with(|c| *c.borrow_mut() = Some(s.clone()));
    Ok(s)
}

/// A request header value, if present.
fn header(req: &web_sys::Request, name: &str) -> Option<String> {
    req.headers().get(name).ok().flatten()
}

/// `cf.continent` of the request (Cloudflare metadata; absent in some local setups).
fn continent(req: &web_sys::Request) -> Option<String> {
    let cf = js_sys::Reflect::get(req, &JsValue::from_str("cf")).ok()?;
    js_sys::Reflect::get(&cf, &JsValue::from_str("continent"))
        .ok()?
        .as_string()
}

/// The rate-limit key for the client Cloudflare observed (the only trustworthy source at the edge).
/// IPv6 clients are keyed by their /64; a request with no `CF-Connecting-IP` shares one `unknown`.
fn client_ip(req: &web_sys::Request) -> String {
    header(req, "cf-connecting-ip").map_or_else(|| "unknown".to_string(), |ip| rate_key(&ip))
}

/// Convert a gateway reply to the response type.
fn json_out(r: JsonReply) -> std::result::Result<Out, JsValue> {
    if let Some(d) = &r.diag {
        console_error!("{d}");
    }
    // A refusal leaves one line with its status and reason and no address, proof or IP (D166, FU-0034).
    if let Some(line) = json::denial_line(r.status, &r.body) {
        console_log!("{line}");
    }
    Out::json(r.status, json::render(&r.body), r.allow)
}

/// Everything except CORS decoration: the answer, and the allowed origins to decorate it with.
async fn route(
    req: &web_sys::Request,
    env: &Env,
    ctx: &Context,
    shared: &anyhow::Result<Rc<Shared>>,
) -> std::result::Result<Out, JsValue> {
    let url = worker::Url::parse(&req.url()).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let path = url.path().to_string();
    let method = req.method();

    // Answered first, before any configuration or state is touched, so the probe works even when the gateway is misconfigured.
    if path == "/healthz" {
        return Out::text(200, "ok");
    }
    // The browser sends OPTIONS before non-simple cross-origin requests; answering here (before any
    // auth or config work) keeps the auth path from returning 401 and aborting the real request.
    if method == "OPTIONS" {
        return Out::preflight();
    }
    // A request that already carries this gateway's own `Via` entry has looped back through it.
    if via_is_looped(&header(req, "via").unwrap_or_default()) {
        return Out::error(508, "loop detected");
    }
    let shared = match shared {
        Ok(s) => s.clone(),
        Err(e) => {
            // Fail closed; the detail goes to the Worker log only.
            console_error!("gateway misconfigured: {e}");
            return Out::error(500, "gateway misconfigured");
        }
    };
    let cfg = &shared.cfg;
    // The binding is part of the deployment; without it nothing can be rate limited or redeemed.
    let Ok(ns) = env.durable_object("NONCE_STATE") else {
        console_error!("gateway misconfigured: the NONCE_STATE Durable Object binding is missing");
        return Out::error(500, "gateway misconfigured");
    };

    // The fields of the request the shared pipeline reads.
    let head = RequestHead {
        method: method.clone(),
        path: path.clone(),
        authorization: header(req, "authorization"),
        x_access_proof: header(req, "x-access-proof"),
        via: header(req, "via"),
        client_ip: client_ip(req),
        // Read by `respond`, which answers an error as a problem document when asked; the shared pipeline does not use it.
        accept: header(req, "accept"),
    };
    let state = DoState {
        ns,
        // The shard is chosen by continent (or one global shard), so state stays near the caller.
        region: region::region_of(cfg.shard_global, continent(req).as_deref()),
        challenge_ttl_secs: cfg.core.challenge_ttl_secs,
        max_entries: cfg.core.nonce_max_entries,
        budgets: Budgets {
            challenge: cfg.core.challenge_rate_limit_per_min,
            public: cfg.public_rate_limit_per_min,
            gated_preauth: cfg.core.gated_preauth_rate_limit_per_min,
            address: cfg.core.rate_limit_per_min,
        },
        #[cfg(feature = "test-hooks")]
        fail: WorkerEnv(env).get("TEST_FAIL_STATE"),
    };
    // `ctx` lets the upstream keep working after the response is returned (cache writes).
    let upstream = WorkerUpstream { cfg, ctx };
    let gateway = Gateway {
        cfg: &cfg.core,
        state: &state,
        chain: &shared.chain,
        upstream: &upstream,
    };
    let proxy_req = ProxyRequest {
        // The request object is cloned because its body can be read only once.
        req: Clone::clone(req),
        path,
        // The query string is forwarded as it came, with its `?`.
        search: url.query().map(|q| format!("?{q}")).unwrap_or_default(),
    };
    match gateway.handle(&head, proxy_req).await {
        Reply::Json(r) => json_out(r),
        Reply::Upstream(out) => Ok(out),
    }
}

/// Handle one request: rate limits and verification are in the gateway, this only builds its ports.
async fn respond(req: web_sys::Request, env: Env, ctx: Context) -> Result<web_sys::Response> {
    // Read before the request is consumed: CORS is applied to every answer, errors included.
    let origin = header(&req, "origin");
    let shared = shared(&env);
    let accept = header(&req, "accept");
    let mut out = match route(&req, &env, &ctx, &shared).await {
        Ok(o) => o,
        Err(e) => {
            // Fail closed with a JSON body the browser can read (CORS is still applied below).
            console_error!("unhandled gateway error: {e:?}");
            Out::error(502, "bad gateway").map_err(|e| worker::Error::JsError(format!("{e:?}")))?
        }
    };
    // An error answer becomes a problem document when the client asked for one (FU-0278); every other answer is untouched.
    out.negotiate_problem(accept.as_deref());
    // With no valid configuration there is no allow list, so no origin is reflected.
    let allowed = shared.as_ref().ok().and_then(|s| {
        cors_allowed_origin(origin.as_deref(), &s.cfg.core.allowed_origins).map(str::to_string)
    });
    finish(out, allowed.as_deref()).map_err(|e| worker::Error::JsError(format!("{e:?}")))
}

/// The Worker entry point for HTTP requests.
#[event(fetch)]
async fn fetch(req: web_sys::Request, env: Env, ctx: Context) -> Result<web_sys::Response> {
    // A panic is a trap on wasm32; this at least writes the message to the Worker log first.
    console_error_panic_hook::set_once();
    #[cfg(feature = "test-hooks")]
    if let Some(r) = hooks::route(&req, &env).await {
        return r.map(Into::into);
    }
    respond(req, env, ctx).await
}

/// The scheduled entry point (the quota guard).
#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    quota_guard::run(&env).await;
}
