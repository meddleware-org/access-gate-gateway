//! Rendering of the gateway's own JSON answers.
//!
//! The TypeScript Worker serialised `{ error, code }` and `{ nonce, expiresAt }` in that key order;
//! `serde_json::Value` objects are sorted alphabetically, so the body is rendered by hand to keep the
//! bytes identical (clients parse JSON, but a byte-for-byte match keeps the differential check strict).

use serde_json::Value;

/// Keys in the order the TypeScript Worker wrote them (`error`, `code`, `nonce`, `expiresAt`), after the problem form's own members (`type`, `title`, `status`, `detail`, which a legacy body
/// never has); any other key follows, sorted.
const KEY_ORDER: [&str; 8] = [
    "type",
    "title",
    "status",
    "detail",
    "error",
    "code",
    "nonce",
    "expiresAt",
];

/// `value` as compact JSON, with an object's keys in [`KEY_ORDER`] first.
pub fn render(value: &Value) -> String {
    // Only objects have key order; anything else renders as it is.
    let Value::Object(map) = value else {
        return value.to_string();
    };
    // Sort by position in `KEY_ORDER`, then alphabetically for keys that are not in it.
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_by(|a, b| {
        let rank = |k: &String| {
            KEY_ORDER
                .iter()
                .position(|o| *o == k)
                .unwrap_or(KEY_ORDER.len())
        };
        rank(a).cmp(&rank(b)).then_with(|| a.cmp(b))
    });
    let mut out = String::from("{");
    for (i, k) in keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        // Serialising the key as a JSON string handles the escaping.
        out.push_str(&Value::String((*k).clone()).to_string());
        out.push(':');
        if let Some(v) = map.get(*k) {
            out.push_str(&v.to_string());
        }
    }
    // The closing brace of the hand-rendered object.
    out.push('}');
    out
}

/// The statuses that are a refusal of the caller: no proof (401), a failed proof (403), a consume already redeemed or leased (409) and a rate limit (429).
const DENIAL_STATUSES: [u16; 4] = [401, 403, 409, 429];

/// The Workers Logs line for a refused request, or `None` for any other reply (FU-0034, D166).
///
/// It names the status and the reason code (`code` when the body has one, else the `error` text, both fixed strings the client sees anyway) and nothing else: no
/// address, proof, token, IP or path, so the log cannot become a list of wallets. A keyed hash of the claimed address would let repeated denials be
/// correlated; that needs the core to hand the claim up on a denial and is FU-0258.
pub fn denial_line(status: u16, body: &Value) -> Option<String> {
    // Everything that is not a refusal of the caller (a success, a 405, a 5xx with its own diagnostic) leaves no denial line.
    if !DENIAL_STATUSES.contains(&status) {
        return None;
    }
    // `code` is the stable machine reason (`redeemed`, `leased`); `error` is the client-visible sentence.
    let reason = body
        .get("code")
        .or_else(|| body.get("error"))
        .and_then(Value::as_str)
        .unwrap_or("unspecified");
    // The reason is rendered as a JSON string so a stray newline or quote cannot forge a second log line.
    Some(format!(
        "denied status={status} reason={}",
        Value::String(reason.to_string())
    ))
}

/// Unit tests for this module.
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Keys keep the typescript order.
    #[test]
    fn keys_keep_the_typescript_order() {
        assert_eq!(
            render(&json!({"code": "leased", "error": "busy"})),
            r#"{"error":"busy","code":"leased"}"#
        );
        assert_eq!(
            render(&json!({"expiresAt": 5, "nonce": "eu.ab"})),
            r#"{"nonce":"eu.ab","expiresAt":5}"#
        );
        assert_eq!(render(&json!({"error": "x"})), r#"{"error":"x"}"#);
    }

    /// Unknown keys follow sorted and strings are escaped.
    #[test]
    fn unknown_keys_follow_sorted_and_strings_are_escaped() {
        assert_eq!(
            render(&json!({"z": 1, "a": "q\"uote", "error": "e"})),
            r#"{"error":"e","a":"q\"uote","z":1}"#
        );
        assert_eq!(render(&json!([1, 2])), "[1,2]");
        assert_eq!(render(&json!({})), "{}");
    }

    /// A refusal is logged with its status and reason; nothing else is in the line.
    #[test]
    fn a_denial_line_names_status_and_reason_only() {
        // A plain error body logs its sentence.
        assert_eq!(
            denial_line(
                403,
                &json!({"error": "address does not hold the required access NFT"})
            )
            .as_deref(),
            Some(r#"denied status=403 reason="address does not hold the required access NFT""#)
        );
        // A coded reply logs the code, not the sentence.
        assert_eq!(
            denial_line(409, &json!({"error": "busy", "code": "leased"})).as_deref(),
            Some(r#"denied status=409 reason="leased""#)
        );
        assert_eq!(
            denial_line(401, &json!({})).as_deref(),
            Some(r#"denied status=401 reason="unspecified""#)
        );
        assert_eq!(
            denial_line(429, &json!({"error": "rate limit exceeded"})).as_deref(),
            Some(r#"denied status=429 reason="rate limit exceeded""#)
        );
    }

    /// Only refusals are logged: successes, 405, 5xx (logged elsewhere with their diagnostic) and redirects are not.
    #[test]
    fn other_replies_are_not_denials() {
        for status in [200, 204, 304, 405, 413, 500, 502, 503, 508] {
            assert_eq!(
                denial_line(status, &json!({"error": "x"})),
                None,
                "{status}"
            );
        }
    }

    /// A reason with a newline or quote stays on one line, escaped.
    #[test]
    fn the_reason_cannot_forge_a_second_line() {
        // The reason carries a newline and a quote: the line must stay one line.
        let line = denial_line(403, &json!({"error": "a\nfake line\" status=200"})).unwrap();
        // No raw newline, and the escaped form is present.
        assert!(!line.contains('\n'));
        assert!(line.contains(r#"\n"#));
    }
}
