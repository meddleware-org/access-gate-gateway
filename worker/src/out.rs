//! What the Worker answers: one plain value (status, a mutable header map, a body) that every path
//! produces, so CORS and the `Vary` header are applied in exactly one place and every answer, error
//! paths included, goes through it.

use crate::cors::grants;
use wasm_bindgen::JsValue;

/// A response body.
pub enum Body {
    /// No body.
    Empty,
    /// A text body (the gateway's own JSON answers).
    Text(String),
    /// The upstream's body, passed through untouched (never buffered).
    Stream(web_sys::ReadableStream),
}

/// A response the Worker sends.
pub struct Out {
    /// The HTTP status.
    pub status: u16,
    /// The headers.
    pub headers: web_sys::Headers,
    /// The body.
    pub body: Body,
}

impl Out {
    /// A response with a status and a body and no headers yet.
    fn new(status: u16, body: Body) -> Result<Self, JsValue> {
        Ok(Self {
            status,
            headers: web_sys::Headers::new()?,
            body,
        })
    }

    /// A gateway answer: JSON with the TypeScript Worker's content type.
    pub fn json(status: u16, body: String, allow: Option<&str>) -> Result<Self, JsValue> {
        let out = Self::new(status, Body::Text(body))?;
        out.headers.set("content-type", "application/json")?;
        if let Some(a) = allow {
            out.headers.set("allow", a)?;
        }
        Ok(out)
    }

    /// `{"error": reason}`.
    pub fn error(status: u16, reason: &str) -> Result<Self, JsValue> {
        Self::json(
            status,
            crate::json::render(&serde_json::json!({ "error": reason })),
            None,
        )
    }

    /// Answer an error as an RFC 9457 problem document when the client sent `Accept: application/problem+json` (FU-0278, D178): the gateway's own JSON errors only (a status of
    /// 400 or more with the gateway's JSON body); an upstream's streamed body, a success and the health text are never touched. The legacy members stay as extensions, and the
    /// answer then varies by `Accept`, which it says. A request that does not ask gets the legacy body byte for byte, with no extra header (the differential run compares them).
    pub fn negotiate_problem(&mut self, accept: Option<&str>) {
        if !access_gate_gateway_core::problem::applies(self.status)
            || !access_gate_gateway_core::problem::accepts(accept)
        {
            return;
        }
        // Only the gateway's own JSON text: its content type is the TypeScript Worker's, and an upstream's body is a stream.
        let Body::Text(text) = &self.body else { return };
        if self.headers.get("content-type").ok().flatten().as_deref() != Some("application/json") {
            return;
        }
        let Ok(legacy) = serde_json::from_str::<serde_json::Value>(text) else {
            return;
        };
        let doc = access_gate_gateway_core::problem::document(self.status, &legacy);
        self.body = Body::Text(crate::json::render(&doc));
        // Header names and values here are fixed ASCII, so `set` cannot fail; a failure would only leave the legacy type on a problem body, which readers of JSON still parse.
        let _ = self.headers.set(
            "content-type",
            access_gate_gateway_core::problem::MEDIA_TYPE,
        );
        let _ = self.headers.append("vary", "Accept");
    }

    /// `/healthz`: the runtime's default text content type.
    pub fn text(status: u16, body: &str) -> Result<Self, JsValue> {
        Self::new(status, Body::Text(body.to_string()))
    }

    /// The CORS preflight answer (the grants are added by [`finish`]).
    pub fn preflight() -> Result<Self, JsValue> {
        Self::new(204, Body::Empty)
    }
}

/// Apply the CORS policy and build the response. Only the gateway's own policy applies: the upstream
/// response was already stripped of every `access-control-*` field (`drop_response_header`).
pub fn finish(out: Out, allowed_origin: Option<&str>) -> Result<web_sys::Response, JsValue> {
    if let Some(o) = allowed_origin {
        out.headers.set("access-control-allow-origin", o)?;
    }
    // The ACAO value depends on the request Origin, so any cache in front must key on it.
    out.headers.append("vary", "Origin")?;
    for (k, v) in grants() {
        out.headers.set(k, v)?;
    }
    let init = web_sys::ResponseInit::new();
    init.set_status(out.status);
    init.set_headers(&out.headers);
    match &out.body {
        Body::Empty => web_sys::Response::new_with_opt_str_and_init(None, &init),
        Body::Text(t) => web_sys::Response::new_with_opt_str_and_init(Some(t), &init),
        Body::Stream(s) => web_sys::Response::new_with_opt_readable_stream_and_init(Some(s), &init),
    }
}
