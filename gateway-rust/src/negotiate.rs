//! Answering the gateway's own errors as RFC 9457 problem documents when the client asks for them (FU-0278, workspace decision D178).
//!
//! Every error the gateway builds itself (the shared pipeline's answers, the layers around it, a refused forward) is made with [`json`], which keeps the legacy body on the
//! response. The outermost layer then calls [`negotiate`] once: a request that sent `Accept: application/problem+json` gets the problem document (the legacy members kept as
//! extensions, `Vary: Accept` added), and every other answer, including an upstream's own response, passes untouched. The rules are `access_gate_gateway_core::problem`'s.

use access_gate_gateway_core::problem;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::Value;

/// The legacy JSON body of a gateway-generated error, kept in the response's extensions (never sent) so [`negotiate`] can rebuild it as a problem document.
#[derive(Clone)]
pub struct GatewayBody(pub Value);

/// A gateway-generated JSON answer: the legacy body, marked as the gateway's own.
pub fn json(status: StatusCode, body: Value) -> Response {
    // The legacy body is sent as it is; a copy stays on the response for the outer layer.
    let mut res = (status, Json(body.clone())).into_response();
    // Never serialised: extensions stay inside the process.
    res.extensions_mut().insert(GatewayBody(body));
    res
}

/// Turn a gateway-generated error into a problem document when the request's `Accept` asked for one; any other response is returned as it is.
pub fn negotiate(accept: Option<&str>, mut res: Response) -> Response {
    let status = res.status();
    // A success is never a problem, and a request that did not ask keeps the legacy body.
    if !problem::applies(status.as_u16()) || !problem::accepts(accept) {
        return res;
    }
    // An upstream's response carries no marker, so it is never converted.
    let Some(GatewayBody(legacy)) = res.extensions_mut().remove::<GatewayBody>() else {
        return res;
    };
    // The new body is built from the legacy one the response carried, not read back from the stream.
    let mut out = (status, Json(problem::document(status.as_u16(), &legacy))).into_response();
    // The headers the answer already had (`Allow` on a 405) stay; the body headers are the new body's own.
    for (name, value) in res.headers() {
        if name != header::CONTENT_TYPE && name != header::CONTENT_LENGTH {
            out.headers_mut().append(name.clone(), value.clone());
        }
    }
    // The problem media type replaces `application/json` (RFC 9457 section 6.1).
    out.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(problem::MEDIA_TYPE),
    );
    // The answer now depends on the request's `Accept`.
    out.headers_mut()
        .append(header::VARY, HeaderValue::from_static("Accept"));
    out
}

/// Unit tests for the negotiation.
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Test helper: read a response body (small, so a low cap) and parse it.
    /// The JSON of a response body.
    async fn body_json(res: Response) -> Value {
        let bytes = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).expect("json")
    }

    /// A request that does not ask gets the legacy body and type, and no `Vary: Accept`.
    #[tokio::test]
    async fn legacy_unless_asked() {
        // Every way of not asking, including a zero weight: the body stays the legacy one and nothing varies.
        for accept in [
            None,
            Some("*/*"),
            Some("application/json"),
            Some("application/problem+json;q=0"),
        ] {
            // The same answer is built for each, so only the Accept header differs between the cases.
            let res = negotiate(
                accept,
                json(
                    StatusCode::CONFLICT,
                    json!({ "error": "busy", "code": "leased" }),
                ),
            );
            assert_eq!(
                res.headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some("application/json")
            );
            // No `Vary` is added to a legacy answer: the differential run against the TypeScript Worker compares headers.
            assert!(res.headers().get(header::VARY).is_none());
            assert_eq!(
                body_json(res).await,
                json!({ "error": "busy", "code": "leased" })
            );
        }
    }

    /// A request that asks gets the problem document with the legacy members kept, and the answer varies by `Accept`.
    #[tokio::test]
    async fn problem_when_asked() {
        // A 405 carries an `Allow` header, which must survive the conversion.
        let mut legacy = json(
            StatusCode::METHOD_NOT_ALLOWED,
            json!({ "error": "method not allowed" }),
        );
        legacy
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET"));
        // Asked for by name: the problem form.
        let res = negotiate(Some("application/problem+json"), legacy);
        // The status is the response's own and does not change.
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            res.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );
        // The answer now depends on the request's Accept, and says so.
        assert_eq!(
            res.headers()
                .get(header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept")
        );
        // The `Allow` header of the 405 is kept on the new response.
        assert_eq!(
            res.headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("GET")
        );
        // The standard members and the legacy member, nothing else.
        assert_eq!(
            body_json(res).await,
            json!({ "type": "about:blank", "title": "Method Not Allowed", "status": 405, "detail": "method not allowed", "error": "method not allowed" })
        );
    }

    /// A success and an upstream's own error (no marker) are never converted.
    #[tokio::test]
    async fn successes_and_upstream_answers_are_untouched() {
        // A success marked as the gateway's own is still not converted.
        let ok = negotiate(
            Some("application/problem+json"),
            json(StatusCode::OK, json!({ "nonce": "n", "expiresAt": 1 })),
        );
        assert_eq!(
            ok.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        // An upstream's own error carries no marker, so it passes untouched even when the client asked.
        let upstream = (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "from the upstream" })),
        )
            .into_response();
        let res = negotiate(Some("application/problem+json"), upstream);
        assert_eq!(
            res.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        // And its body is exactly what the upstream sent.
        assert_eq!(
            body_json(res).await,
            json!({ "error": "from the upstream" })
        );
    }
}
