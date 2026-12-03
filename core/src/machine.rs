//! The machine credential the Worker presents to a private origin (ADR-0016 stage 7; `docs/auth/IDP_MIGRATION.md`).
//!
//! The Worker is a *machine client* of the platform's identity provider: it proves who it is with a signed client assertion (`private_key_jwt`, RFC 7523 and OpenID
//! Connect Core §9), receives a short-lived access token that the provider bound to a throw-away key it holds (DPoP, RFC 9449), and presents that token to the origin
//! together with a fresh proof for each request. The origin (`relay-origin-proxy`) verifies both with the platform's identity contract.
//!
//! This module is the pure part: it builds and signs the documents and reads the token response. It does no I/O, takes the time and every random value as arguments, and
//! signs deterministically (RFC 6979), so every output is reproducible in a test. The adapter that sends the requests and keeps the token (the Worker) lives outside the core.
//!
//! | Document | Standard | Signed with |
//! | --- | --- | --- |
//! | client assertion (`iss` = `sub` = client id, `aud` = issuer, `jti`, `iat`, `exp` 60 s) | RFC 7523 §3 | the long-lived client key ([`MachineKey`], ES256) |
//! | DPoP proof (`jti`, `htm`, `htu`, `iat`, `ath` for a resource request) | RFC 9449 §4 | the throw-away key ([`DpopKey`], ES256) |
//!
//! Only ES256 (ECDSA P-256 with SHA-256, RFC 7518 §3.4) is implemented: it is what the realm's client and the identity contract's DPoP rules use.

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// How long a client assertion is valid, in seconds (the provider only needs it for the one request).
const ASSERTION_LIFETIME_SECS: u64 = 60;

/// A token is replaced when it has less than this many seconds left, so a request never starts with a token that expires on the way.
pub const TOKEN_MIN_REMAINING_SECS: u64 = 30;

/// Base64url without padding (RFC 7515 §2).
fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode unpadded base64url.
fn unb64(text: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(text.trim())
        .map_err(|_| anyhow!("not base64url"))
}

/// A compact JWS (RFC 7515 §7.1) over `header` and `claims`, signed ES256 with `key`: `base64url(header).base64url(claims).base64url(r || s)`.
fn sign_jws(key: &SigningKey, header: &Value, claims: &Value) -> Result<String> {
    // The signing input is the two encoded parts joined by a dot.
    let input = format!(
        "{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims.to_string().as_bytes())
    );
    // ECDSA with SHA-256; the signature is the 64-byte `r || s` form JWS wants (RFC 7518 §3.4), not DER.
    let signature: Signature = key.sign(input.as_bytes());
    Ok(format!("{input}.{}", b64(&signature.to_bytes())))
}

/// The public coordinates of `key` as a JWK `x` and `y`.
fn public_xy(key: &SigningKey) -> Result<(String, String)> {
    // The uncompressed SEC1 point is `0x04 || x || y`.
    let point = key.verifying_key().to_sec1_point(false);
    let x = point.x().ok_or_else(|| anyhow!("no x coordinate"))?;
    let y = point.y().ok_or_else(|| anyhow!("no y coordinate"))?;
    Ok((b64(x), b64(y)))
}

/// The RFC 7638 thumbprint of an EC P-256 key: SHA-256 over the JSON with exactly `crv`, `kty`, `x`, `y`, in that order, no whitespace, base64url.
fn thumbprint(x: &str, y: &str) -> String {
    // The members are in lexicographic order and carry no whitespace (RFC 7638 §3.2), written out by hand so the byte string is exact.
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    b64(&Sha256::digest(canonical.as_bytes()))
}

/// The Worker's long-lived key: it signs client assertions and nothing else. It comes from the Worker secret as a private JWK (RFC 7517).
pub struct MachineKey {
    /// The private key.
    key: SigningKey,
    /// Its key id, put in the assertion's header so the provider picks the right public key.
    kid: String,
}

impl MachineKey {
    /// Read a private EC P-256 JWK: `{"kty":"EC","crv":"P-256","kid":…,"x":…,"y":…,"d":…}`. The public half (`x`, `y`) must be the one `d` produces, which catches a
    /// mangled or mismatched secret at start-up, not at the first request.
    ///
    /// # Errors
    /// Not JSON, not an EC P-256 key, no `kid` or `d`, a `d` that is not a valid scalar, or coordinates that do not match it.
    pub fn from_jwk(text: &str) -> Result<Self> {
        let jwk: Value = serde_json::from_str(text).map_err(|_| anyhow!("the key is not JSON"))?;
        // One string member of the JWK.
        let member = |name: &str| {
            jwk.get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("the key has no `{name}`"))
        };
        if member("kty")? != "EC" || member("crv")? != "P-256" {
            bail!("the key must be an EC P-256 JWK");
        }
        let kid = member("kid")?.to_owned();
        if kid.is_empty() {
            bail!("the key's `kid` is empty");
        }
        let key = SigningKey::from_slice(&unb64(member("d")?)?)
            .map_err(|_| anyhow!("the key's `d` is not a valid P-256 scalar"))?;
        let (x, y) = public_xy(&key)?;
        if member("x")? != x || member("y")? != y {
            bail!("the key's `x` and `y` do not match its `d`");
        }
        Ok(Self { key, kid })
    }

    /// The key id.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// A client assertion for the token endpoint (RFC 7523 §3): `iss` and `sub` are the client id, `aud` the provider's issuer, valid for 60 seconds from `now`
    /// (seconds since the epoch), with `jti` as its unique id (the provider refuses a repeat).
    ///
    /// # Errors
    /// Only if signing fails, which a valid key does not.
    pub fn client_assertion(
        &self,
        client_id: &str,
        issuer: &str,
        now: u64,
        jti: &str,
    ) -> Result<String> {
        let header = json!({"alg": "ES256", "typ": "JWT", "kid": self.kid});
        let claims = json!({"iss": client_id, "sub": client_id, "aud": issuer, "jti": jti, "iat": now, "exp": now.saturating_add(ASSERTION_LIFETIME_SECS)});
        sign_jws(&self.key, &header, &claims)
    }
}

/// The throw-away key the access token is bound to (DPoP, RFC 9449). It is made once per running instance, never stored and never sent anywhere but as a public JWK in a proof.
pub struct DpopKey {
    /// The private key.
    key: SigningKey,
    /// The public coordinates, as they appear in a proof's `jwk` header.
    x: String,
    /// The public `y` coordinate.
    y: String,
}

impl DpopKey {
    /// Make the key from 32 random bytes (the caller draws them from the platform's secure random source).
    ///
    /// # Errors
    /// The bytes are not a valid P-256 scalar (zero or not below the group order: astronomically unlikely for random bytes; the caller may draw again).
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        let key = SigningKey::from_slice(bytes).map_err(|_| anyhow!("not a valid P-256 scalar"))?;
        let (x, y) = public_xy(&key)?;
        Ok(Self { key, x, y })
    }

    /// The RFC 7638 thumbprint of the public key: the value the provider writes into the token as `cnf.jkt` and the origin compares with the proof's key.
    pub fn thumbprint(&self) -> String {
        thumbprint(&self.x, &self.y)
    }

    /// A DPoP proof (RFC 9449 §4.2) for one request: `htm` is the HTTP method, `htu` the request URL without query or fragment (see [`dpop_htu`]), `now` the time and
    /// `jti` a unique id. Pass the access token as `access_token` for a resource request, so the proof carries its hash (`ath`); leave it `None` for the token request.
    ///
    /// # Errors
    /// `htu` is not an absolute `http`/`https` URL.
    pub fn proof(
        &self,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        now: u64,
        jti: &str,
    ) -> Result<String> {
        // The header carries the PUBLIC key, so the verifier can check the signature without a registry; it never carries `d`.
        let header = json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": {"kty": "EC", "crv": "P-256", "x": self.x, "y": self.y}});
        // The claims every proof has: a unique id, the method and address it is for, and the time it was made.
        let mut claims = json!({"jti": jti, "htm": method, "htu": dpop_htu(url)?, "iat": now});
        if let (Some(token), Some(map)) = (access_token, claims.as_object_mut()) {
            // `ath`: the hash of the access token, which ties the proof to this token (RFC 9449 §4.2).
            map.insert("ath".into(), json!(b64(&Sha256::digest(token.as_bytes()))));
        }
        // Signed with the throw-away key whose public half is in the header.
        sign_jws(&self.key, &header, &claims)
    }
}

/// The `htu` of a request: its URL without the query and the fragment (RFC 9449 §4.2), which must be an absolute `http` or `https` URL.
///
/// # Errors
/// The URL has no `http://` or `https://` scheme, no host, or contains a control character or space.
pub fn dpop_htu(url: &str) -> Result<String> {
    if url.chars().any(|c| c.is_control() || c == ' ') {
        bail!("the URL contains a control character or a space");
    }
    // Everything before the first `?` or `#`.
    let end = url.find(['?', '#']).unwrap_or(url.len());
    let base = url.get(..end).unwrap_or(url);
    let rest = base
        .strip_prefix("https://")
        .or_else(|| base.strip_prefix("http://"))
        .ok_or_else(|| anyhow!("the URL is not absolute http(s)"))?;
    if rest.is_empty() || rest.starts_with('/') {
        bail!("the URL has no host");
    }
    Ok(base.to_owned())
}

/// Percent-encode `text` for an `application/x-www-form-urlencoded` value (only unreserved characters stay as they are).
fn form_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // Work byte by byte, so a multi-byte character becomes several `%XX` escapes, as the form encoding requires.
    for byte in text.bytes() {
        // RFC 3986 unreserved characters are safe as they are.
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            // Everything else is escaped in upper-case hex.
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The body of the token request: a client-credentials grant with the signed assertion (`private_key_jwt`) for `scope`.
pub fn token_request_body(client_id: &str, assertion: &str, scope: &str) -> String {
    format!(
        "grant_type=client_credentials&client_id={}&client_assertion_type={}&client_assertion={}&scope={}",
        form_encode(client_id),
        form_encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        form_encode(assertion),
        form_encode(scope),
    )
}

/// An access token and the moment it stops being usable.
#[derive(Clone, PartialEq, Eq)]
pub struct Token {
    /// The compact JWT.
    access_token: String,
    /// Seconds since the epoch at which it expires.
    expires_at: u64,
}

impl std::fmt::Debug for Token {
    /// The token is a credential: only its expiry is shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("access_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Token {
    /// The compact JWT, for the `Authorization: DPoP` header and the proof's `ath`.
    pub fn as_str(&self) -> &str {
        &self.access_token
    }

    /// When it expires (seconds since the epoch).
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// True while at least [`TOKEN_MIN_REMAINING_SECS`] remain at `now`.
    pub fn usable_at(&self, now: u64) -> bool {
        self.expires_at > now.saturating_add(TOKEN_MIN_REMAINING_SECS)
    }
}

/// Read the provider's token response (RFC 6749 §5.1, RFC 9449 §5): it must be a `DPoP` token with an `expires_in`; anything else (a Bearer token would not be bound to
/// our key) is refused.
///
/// # Errors
/// Not JSON, an error response, no `access_token`, a `token_type` other than `DPoP`, or no usable `expires_in`.
pub fn parse_token_response(body: &str, now: u64) -> Result<Token> {
    // Parse first: a proxy's HTML error page or an empty body is not a token response.
    let v: Value =
        serde_json::from_str(body).map_err(|_| anyhow!("the token response is not JSON"))?;
    // An OAuth error response (RFC 6749 §5.2) is reported by its code alone.
    if let Some(error) = v.get("error").and_then(Value::as_str) {
        // Only the error code (a fixed vocabulary), never the free-text description, goes into the message.
        bail!("the provider refused the token request: {error}");
    }
    // The token itself, which must be present and non-empty.
    let access_token = v
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .context("the response has no access_token")?;
    // A Bearer token would not be bound to our key and would be useless (or worse, replayable) at the origin: refuse it.
    if !v
        .get("token_type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("DPoP"))
    {
        bail!("the token is not a DPoP token");
    }
    // Without a positive lifetime the cache could not know when to replace the token.
    let lifetime = v
        .get("expires_in")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .context("the response has no usable expires_in")?;
    Ok(Token {
        access_token: access_token.to_owned(),
        expires_at: now.saturating_add(lifetime),
    })
}

/// Unit tests for this module.
#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Verifier, VerifyingKey};

    /// A fixed private scalar (never a real key): the test key.
    const D: [u8; 32] = [7; 32];

    /// The private JWK of the test key, with the given `kid`.
    fn jwk_text(kid: &str) -> String {
        let key = SigningKey::from_slice(&D).unwrap();
        let (x, y) = public_xy(&key).unwrap();
        json!({"kty": "EC", "crv": "P-256", "kid": kid, "x": x, "y": y, "d": b64(&D)}).to_string()
    }

    /// Split a compact JWS into its decoded header and claims, after checking its ES256 signature against `key`.
    fn open(jws: &str, key: &SigningKey) -> (Value, Value) {
        let parts: Vec<&str> = jws.split('.').collect();
        assert_eq!(parts.len(), 3, "a compact JWS has three parts");
        let sig =
            Signature::from_slice(&unb64(parts[2]).unwrap()).expect("a 64-byte r||s signature");
        let verifying = VerifyingKey::from(key);
        verifying
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .expect("the signature verifies");
        (
            serde_json::from_slice(&unb64(parts[0]).unwrap()).unwrap(),
            serde_json::from_slice(&unb64(parts[1]).unwrap()).unwrap(),
        )
    }

    /// A private JWK is read, and a wrong or damaged one is refused with a reason.
    #[test]
    fn the_key_is_read_and_checked() {
        let k = MachineKey::from_jwk(&jwk_text("relay-worker-1")).unwrap();
        assert_eq!(k.kid(), "relay-worker-1");
        // Not JSON, not EC, no `d`, no kid, another curve, `x` of another key.
        assert!(MachineKey::from_jwk("nope").is_err());
        assert!(MachineKey::from_jwk(&jwk_text("k").replace("\"EC\"", "\"RSA\"")).is_err());
        assert!(MachineKey::from_jwk(&jwk_text("k").replace("P-256", "P-384")).is_err());
        assert!(MachineKey::from_jwk(&jwk_text("")).is_err());
        let mut v: Value = serde_json::from_str(&jwk_text("k")).unwrap();
        v.as_object_mut().unwrap().remove("d");
        assert!(MachineKey::from_jwk(&v.to_string()).is_err());
        v["d"] = json!(b64(&[8; 32]));
        assert!(
            MachineKey::from_jwk(&v.to_string()).is_err(),
            "x and y must match d"
        );
        v["d"] = json!(b64(&[0; 32]));
        assert!(
            MachineKey::from_jwk(&v.to_string()).is_err(),
            "zero is not a scalar"
        );
    }

    /// The Debug output of a key never contains it (the type has no Debug at all); the token's shows no value.
    #[test]
    fn a_token_never_prints_its_value() {
        let t = parse_token_response(
            r#"{"access_token":"SECRET.JWT.VALUE","token_type":"DPoP","expires_in":300}"#,
            1000,
        )
        .unwrap();
        assert!(!format!("{t:?}").contains("SECRET"));
    }

    /// The client assertion has the RFC 7523 claims, the key id and a valid ES256 signature.
    #[test]
    fn the_client_assertion_is_what_the_provider_expects() {
        let k = MachineKey::from_jwk(&jwk_text("relay-worker-1")).unwrap();
        let jws = k
            .client_assertion(
                "relay-worker",
                "https://idp.example/realms/x",
                1_800_000_000,
                "j-1",
            )
            .unwrap();
        let (header, claims) = open(&jws, &SigningKey::from_slice(&D).unwrap());
        assert_eq!(
            header,
            json!({"alg": "ES256", "typ": "JWT", "kid": "relay-worker-1"})
        );
        assert_eq!(
            claims,
            json!({"iss": "relay-worker", "sub": "relay-worker", "aud": "https://idp.example/realms/x", "jti": "j-1", "iat": 1_800_000_000u64, "exp": 1_800_000_060u64})
        );
    }

    /// Signing is deterministic (RFC 6979): the same inputs give the same assertion.
    #[test]
    fn signing_is_deterministic() {
        let k = MachineKey::from_jwk(&jwk_text("k")).unwrap();
        assert_eq!(
            k.client_assertion("c", "i", 5, "j").unwrap(),
            k.client_assertion("c", "i", 5, "j").unwrap()
        );
        assert_ne!(
            k.client_assertion("c", "i", 5, "j").unwrap(),
            k.client_assertion("c", "i", 5, "other").unwrap()
        );
    }

    /// A proof for the token request has no `ath`; one for a resource request has the hash of the token; the `htu` has no query.
    #[test]
    fn dpop_proofs_carry_what_rfc_9449_asks_for() {
        let key = DpopKey::from_secret_bytes(&[9; 32]).unwrap();
        let signer = SigningKey::from_slice(&[9; 32]).unwrap();
        let (h, c) = open(
            &key.proof("POST", "https://idp.example/token", None, 100, "p-1")
                .unwrap(),
            &signer,
        );
        assert_eq!(h["typ"], "dpop+jwt");
        assert_eq!(h["alg"], "ES256");
        assert_eq!(h["jwk"]["kty"], "EC");
        assert!(
            h["jwk"].get("d").is_none(),
            "the private part never appears"
        );
        assert_eq!(
            (c["htm"].as_str(), c["htu"].as_str(), c["iat"].as_u64()),
            (Some("POST"), Some("https://idp.example/token"), Some(100))
        );
        assert!(c.get("ath").is_none());
        let (_, c) = open(
            &key.proof(
                "PUT",
                "https://relay.example/v1/blobs?x=1#f",
                Some("tok.en.x"),
                101,
                "p-2",
            )
            .unwrap(),
            &signer,
        );
        assert_eq!(c["htu"], "https://relay.example/v1/blobs");
        assert_eq!(c["ath"], b64(&Sha256::digest(b"tok.en.x")));
    }

    /// The thumbprint is the RFC 7638 one, of the key that is in the proof's header.
    #[test]
    fn the_thumbprint_matches_the_proof_key() {
        let key = DpopKey::from_secret_bytes(&[9; 32]).unwrap();
        let (h, _) = open(
            &key.proof("GET", "https://r.example/", None, 1, "j")
                .unwrap(),
            &SigningKey::from_slice(&[9; 32]).unwrap(),
        );
        let expect = thumbprint(
            h["jwk"]["x"].as_str().unwrap(),
            h["jwk"]["y"].as_str().unwrap(),
        );
        assert_eq!(key.thumbprint(), expect);
        assert_eq!(
            key.thumbprint().len(),
            43,
            "a SHA-256 digest in unpadded base64url"
        );
    }

    /// RFC 7638 §3.1's example: the thumbprint of an RSA key is out of scope, but the canonical EC form is fixed by the same section's rules.
    #[test]
    fn the_thumbprint_input_is_the_canonical_form() {
        // Members in lexicographic order, no whitespace; hashing the string by hand gives the same value.
        assert_eq!(
            thumbprint("X", "Y"),
            b64(&Sha256::digest(
                br#"{"crv":"P-256","kty":"EC","x":"X","y":"Y"}"#
            ))
        );
    }

    /// `htu` drops query and fragment and refuses anything that is not an absolute http(s) URL.
    #[test]
    fn htu_is_the_url_without_query_and_fragment() {
        assert_eq!(
            dpop_htu("https://a.example/p/q?x=1#f").unwrap(),
            "https://a.example/p/q"
        );
        assert_eq!(
            dpop_htu("https://a.example?x=1").unwrap(),
            "https://a.example"
        );
        for bad in [
            "/relative",
            "ftp://a.example/x",
            "https://",
            "https:///x",
            "https://a.example/a b",
            "https://a.example/\u{7}",
        ] {
            assert!(dpop_htu(bad).is_err(), "{bad}");
        }
    }

    /// The token request is a client-credentials form with the assertion, percent-encoded.
    #[test]
    fn the_token_request_is_a_form() {
        let body = token_request_body("relay-worker", "a.b.c", "relay:upload");
        assert_eq!(
            body,
            "grant_type=client_credentials&client_id=relay-worker&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion=a.b.c&scope=relay%3Aupload"
        );
        assert_eq!(form_encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
    }

    /// A good response is read; every other shape is refused, and an error response names only its code.
    #[test]
    fn the_token_response_is_checked() {
        let t = parse_token_response(r#"{"access_token":"a.b.c","token_type":"DPoP","expires_in":300,"scope":"relay:upload"}"#, 1000).unwrap();
        assert_eq!((t.as_str(), t.expires_at()), ("a.b.c", 1300));
        assert!(t.usable_at(1000) && t.usable_at(1269) && !t.usable_at(1270) && !t.usable_at(5000));
        for bad in [
            "not json",
            r#"{"access_token":"a","token_type":"Bearer","expires_in":300}"#,
            r#"{"access_token":"","token_type":"DPoP","expires_in":300}"#,
            r#"{"token_type":"DPoP","expires_in":300}"#,
            r#"{"access_token":"a","token_type":"DPoP"}"#,
            r#"{"access_token":"a","token_type":"DPoP","expires_in":0}"#,
            r#"{"access_token":"a","token_type":"DPoP","expires_in":-5}"#,
        ] {
            assert!(parse_token_response(bad, 0).is_err(), "{bad}");
        }
        let e = parse_token_response(r#"{"error":"invalid_client","error_description":"Invalid client or Invalid client credentials"}"#, 0).unwrap_err().to_string();
        assert_eq!(e, "the provider refused the token request: invalid_client");
    }
}
