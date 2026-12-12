//! RFC 9457 problem details for the gateway's own error answers (FU-0278, workspace decision D178).
//!
//! The gateway's error bodies (`{"error", "code"}`, and the challenge's `{"nonce", "expiresAt"}` refusals) belong to the versioned protocol
//! `access-gate-gateway:access:v3`, which clients in the field read, so they are not changed for everyone. A client that sends
//! `Accept: application/problem+json` gets the same facts as a problem document instead: `type` `about:blank`, `title` (the status phrase),
//! `status`, `detail` (the `error` sentence), and every member of the legacy body kept as an extension, so a reader of `error` and `code`
//! works with either form. A request without that Accept (including `*/*`) gets the legacy body, byte for byte. The legacy form is retired
//! with the next protocol version.

use serde_json::{Map, Value};

/// The media type of a problem document (RFC 9457 section 6.1).
pub const MEDIA_TYPE: &str = "application/problem+json";

/// The members the problem form defines itself; a legacy body member of the same name does not overwrite them.
const OWN_MEMBERS: [&str; 5] = ["type", "title", "status", "detail", "instance"];

/// Whether an `Accept` header asks for the problem form: it names `application/problem+json` itself (not `*/*` or `application/*`) with a
/// quality above zero. Anything unreadable is "no".
pub fn accepts(accept: Option<&str>) -> bool {
    // No header at all: the client did not ask.
    let Some(accept) = accept else { return false };
    // Each comma-separated media range: the type, then parameters (`q=0.5`, `charset=...`).
    accept.split(',').any(|range| {
        let mut parts = range.split(';');
        let media = parts.next().unwrap_or("").trim();
        // Media types compare without regard to case (RFC 9110); a wildcard range is deliberately not a request for this form, so an existing client keeps its body.
        if !media.eq_ignore_ascii_case(MEDIA_TYPE) {
            return false;
        }
        // `q=0` means "not acceptable"; a missing or unreadable weight counts as 1.
        !parts.any(|p| {
            let p = p.trim();
            let weight = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q="));
            weight.is_some_and(|w| w.trim().parse::<f32>().is_ok_and(|v| v <= 0.0))
        })
    })
}

/// The recommended HTTP status phrase, for `title` (RFC 9457 section 4.2.1: with `about:blank` the title is the status phrase).
fn phrase(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Content Too Large",
        414 => "URI Too Long",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        508 => "Loop Detected",
        _ => "Error",
    }
}

// A client or server error is a problem; a 2xx or 3xx never is, so the challenge's 200 answer is left alone.
/// Whether an answer with this status can be a problem document: a client or server error. A success is never converted.
pub fn applies(status: u16) -> bool {
    status >= 400
}

/// The problem document for an error answer: `type`, `title`, `status`, `detail` (from `error`), then every member of the legacy `body`.
pub fn document(status: u16, body: &Value) -> Value {
    // The standard members first, so a reader sees the problem before the extensions.
    let mut out = Map::new();
    out.insert("type".into(), Value::String("about:blank".into()));
    out.insert("title".into(), Value::String(phrase(status).into()));
    out.insert("status".into(), Value::from(status));
    // The sentence the person reads, once as the standard member.
    if let Some(sentence) = body.get("error").and_then(Value::as_str) {
        out.insert("detail".into(), Value::String(sentence.into()));
    }
    // The legacy members ride along unchanged (`error`, `code`, `nonce`, `expiresAt`), so a reader of the old form still finds them.
    if let Value::Object(legacy) = body {
        for (k, v) in legacy {
            if !OWN_MEMBERS.contains(&k.as_str()) {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    Value::Object(out)
}

/// Unit tests for the problem form.
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Only a request that names the problem media type itself, with a weight above zero, asks for it.
    #[test]
    fn accepts_only_the_named_type() {
        // Asked for by name, with or without parameters, a weight or other ranges in the list.
        assert!(accepts(Some("application/problem+json")));
        assert!(accepts(Some("Application/Problem+JSON; charset=utf-8")));
        assert!(accepts(Some(
            "application/json, application/problem+json;q=0.5"
        )));
        assert!(accepts(Some("text/html,application/problem+json")));
        // Not asked: no header, an empty one, a wildcard, the plain JSON type, a zero weight, and a type that merely starts the same.
        assert!(!accepts(None));
        assert!(!accepts(Some("")));
        assert!(!accepts(Some("*/*")));
        assert!(!accepts(Some("application/*")));
        assert!(!accepts(Some("application/json")));
        assert!(!accepts(Some("application/problem+json;q=0")));
        assert!(!accepts(Some(
            "application/problem+json ; q=0.0, application/json"
        )));
        assert!(!accepts(Some("application/problem+jsonx")));
    }

    /// The document carries the standard members and keeps every legacy member.
    #[test]
    fn document_keeps_the_legacy_members() {
        let d = document(409, &json!({ "error": "busy", "code": "leased" }));
        assert_eq!(
            d,
            json!({ "type": "about:blank", "title": "Conflict", "status": 409, "detail": "busy", "error": "busy", "code": "leased" })
        );
        // The challenge's members are extensions too, and the title follows the status.
        let c = document(
            429,
            &json!({ "error": "rate limit exceeded", "nonce": "n", "expiresAt": 5 }),
        );
        assert_eq!(c.get("nonce"), Some(&json!("n")));
        assert_eq!(c.get("expiresAt"), Some(&json!(5)));
        assert_eq!(c.get("title"), Some(&json!("Too Many Requests")));
    }

    /// A body that tries to set a standard member cannot: the status and type are the response's own.
    #[test]
    fn a_body_cannot_overwrite_the_standard_members() {
        let d = document(
            403,
            &json!({ "error": "no", "status": 200, "type": "https://evil.example/", "title": "x", "detail": "y", "instance": "z" }),
        );
        assert_eq!(d.get("status"), Some(&json!(403)));
        assert_eq!(d.get("type"), Some(&json!("about:blank")));
        assert_eq!(d.get("title"), Some(&json!("Forbidden")));
        assert_eq!(d.get("detail"), Some(&json!("no")));
        assert_eq!(d.get("instance"), None);
    }

    /// Only errors are converted; a body with no `error` still gets a valid document.
    #[test]
    fn applies_to_errors_only() {
        assert!(!applies(200));
        assert!(!applies(204));
        assert!(!applies(399));
        assert!(applies(400));
        assert!(applies(503));
        // An empty body still gives a valid document, and an unknown status the generic title.
        let d = document(500, &json!({}));
        assert_eq!(
            d,
            json!({ "type": "about:blank", "title": "Internal Server Error", "status": 500 })
        );
        assert_eq!(
            document(418, &json!("not an object")).get("title"),
            Some(&json!("Error"))
        );
    }
}
