//! Worker configuration: the core's validated [`GatewayConfig`] plus the Worker-only variables.
//! All validation rules are the core's (`access_gate_gateway_core::config`); this file only reads the
//! variables that exist on Cloudflare alone.
//!
//! | Variable | Meaning | Default |
//! | --- | --- | --- |
//! | `NONCE_SHARD` | `region` (one Durable Object per continent) or `global` | `region` |
//! | `PUBLIC_RATE_LIMIT_PER_MIN` | per-IP budget for public paths (0 disables) | `120` |
//! | `PUBLIC_CACHE_TTL_SECS` | edge-cache TTL for public GETs (0 disables) | `60` |
//! | `QUOTA_GUARD_ENABLED` | the scheduled quota guard | `false` |
//! | `WORKERS_PLAN` | `free` or `paid` | `free` |
//! | `NONCE_BACKEND` | only `durable-object` is accepted (the KV backend is not carried over) | unset |
//! | `UPSTREAM_OIDC_KEY` | **secret**: the private ES256 JWK of the machine client; setting it turns the machine credential on (see below) | unset |
//! | `UPSTREAM_OIDC_TOKEN_URL` | the identity provider's token endpoint (https); required with the key | unset |
//! | `UPSTREAM_OIDC_ISSUER` | its issuer URL, the audience of the client assertion; required with the key | unset |
//! | `UPSTREAM_OIDC_CLIENT_ID` | the client id; required with the key | unset |
//! | `UPSTREAM_OIDC_SCOPE` | the scope asked for | `relay:upload` |
//! | `UPSTREAM_OIDC_OPTIONAL` | `true`: a failure to get a token is logged and the request goes without it (rollout only) | `false` |
//!
//! **The machine credential** (ADR-0016 stage 7): with `UPSTREAM_OIDC_KEY` set, every upstream request also carries `Authorization: DPoP <token>` and a `DPoP` proof
//! (see [`access_gate_gateway_core::machine`]), alongside `UPSTREAM_AUTH_HEADERS`. Without the key nothing changes. A key with a missing companion variable is a
//! configuration error (the Worker answers 500, fail closed), so a half-set credential never goes unnoticed.

use access_gate_gateway_core::config::{
    allow_insecure_http, boolean, check_scheme, int, required, Env, GatewayConfig,
};
use access_gate_gateway_core::machine::MachineKey;
use access_gate_gateway_core::quota::{parse_workers_plan, WorkersPlan};

/// The machine credential's settings (present only when `UPSTREAM_OIDC_KEY` is set).
#[derive(Clone)]
pub struct UpstreamOidc {
    /// The private JWK, validated at load (the runtime parses it again; the text is never logged).
    pub key_jwk: String,
    /// The provider's token endpoint.
    pub token_url: String,
    /// The provider's issuer URL: the `aud` of the client assertion.
    pub issuer: String,
    /// The client id (`iss` and `sub` of the assertion).
    pub client_id: String,
    /// The scope requested.
    pub scope: String,
    /// When true a failed token request is logged and the upstream call proceeds without the credential.
    pub optional: bool,
}

impl UpstreamOidc {
    /// Read the settings: `None` when `UPSTREAM_OIDC_KEY` is unset or blank, an error when it is set and anything else is missing or malformed.
    pub fn load(env: &dyn Env) -> anyhow::Result<Option<Self>> {
        let Some(key_jwk) = env
            .get("UPSTREAM_OIDC_KEY")
            .filter(|v| !v.trim().is_empty())
        else {
            return Ok(None);
        };
        // A bad key is found now, not at the first upload; the message never contains it.
        MachineKey::from_jwk(&key_jwk).map_err(|e| anyhow::anyhow!("UPSTREAM_OIDC_KEY: {e}"))?;
        let allow_http = allow_insecure_http(env)?;
        let token_url = required(env, "UPSTREAM_OIDC_TOKEN_URL")?;
        let issuer = required(env, "UPSTREAM_OIDC_ISSUER")?;
        check_scheme("UPSTREAM_OIDC_TOKEN_URL", &token_url, allow_http)?;
        check_scheme("UPSTREAM_OIDC_ISSUER", &issuer, allow_http)?;
        let scope = env
            .get("UPSTREAM_OIDC_SCOPE")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "relay:upload".into());
        // One scope value: a space would ask for several, which this client never does.
        if scope.contains(char::is_whitespace) {
            anyhow::bail!("UPSTREAM_OIDC_SCOPE must be one scope value");
        }
        Ok(Some(Self {
            key_jwk,
            token_url,
            issuer: issuer.trim_end_matches('/').to_string(),
            client_id: required(env, "UPSTREAM_OIDC_CLIENT_ID")?,
            scope,
            optional: boolean(env, "UPSTREAM_OIDC_OPTIONAL", false)?,
        }))
    }
}

/// Everything the Worker reads at startup.
#[derive(Clone)]
pub struct WorkerConfig {
    /// The configuration the decision and the platform-independent code read.
    pub core: GatewayConfig,
    /// `NONCE_SHARD=global`: one shard for everything.
    pub shard_global: bool,
    /// The public-path requests allowed per minute per client (0 disables).
    pub public_rate_limit_per_min: u32,
    /// How long a public response may be cached, in seconds.
    pub public_cache_ttl_secs: u64,
    /// Whether the quota guard is on (validated here so a typo fails at start-up).
    #[allow(dead_code)]
    // validated here so a typo fails at startup; the scheduled handler reads its own env
    pub quota_guard_enabled: bool,
    /// The Workers plan the quota guard assesses usage against.
    #[allow(dead_code)] // as above
    pub workers_plan: WorkersPlan,
    /// The machine credential presented to the upstream, when configured.
    pub upstream_oidc: Option<UpstreamOidc>,
}

impl WorkerConfig {
    /// Load and validate. Any missing or malformed variable is an error (the Worker then answers
    /// `500 gateway misconfigured` and logs the reason; the client learns nothing).
    pub fn load(env: &dyn Env) -> anyhow::Result<Self> {
        let core = GatewayConfig::from_env(env)?;
        match env.get("NONCE_BACKEND").as_deref() {
            None | Some("durable-object") => {}
            Some("kv") => anyhow::bail!(
                "NONCE_BACKEND=kv is not supported by the Rust Worker (Durable Objects only)"
            ),
            Some(_) => anyhow::bail!("NONCE_BACKEND must be durable-object"),
        }
        let shard_global = match env.get("NONCE_SHARD").as_deref() {
            None | Some("region") => false,
            Some("global") => true,
            Some(_) => anyhow::bail!("NONCE_SHARD must be one of region, global"),
        };
        Ok(Self {
            core,
            shard_global,
            public_rate_limit_per_min: int(env, "PUBLIC_RATE_LIMIT_PER_MIN", 120, 0, 1_000_000)?,
            public_cache_ttl_secs: int(env, "PUBLIC_CACHE_TTL_SECS", 60, 0, 86_400)?,
            quota_guard_enabled: boolean(env, "QUOTA_GUARD_ENABLED", false)?,
            workers_plan: parse_workers_plan(env.get("WORKERS_PLAN").as_deref())?,
            upstream_oidc: UpstreamOidc::load(env)?,
        })
    }
}

/// Unit tests for this module.
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// The smallest valid environment (reserved `.example` hosts).
    fn base() -> HashMap<&'static str, String> {
        HashMap::from([
            ("GATEWAY_ORIGIN", "https://gw.example".to_string()),
            ("NETWORK", "testnet".to_string()),
            ("UPSTREAM_URL", "https://relay.example".to_string()),
            ("SUI_RPC_URL", "https://rpc.example".to_string()),
            (
                "NFT_TYPE",
                "0x1::access_gate::SoulboundAccessNFT".to_string(),
            ),
            ("GATE_ID", "0x2".to_string()),
        ])
    }

    /// Load the Worker configuration from the base environment plus the overrides.
    fn load(extra: &[(&'static str, &str)]) -> anyhow::Result<WorkerConfig> {
        let mut env = base();
        for (k, v) in extra {
            env.insert(k, (*v).to_string());
        }
        WorkerConfig::load(&|k: &str| env.get(k).cloned())
    }

    /// Defaults match wrangler toml semantics.
    #[test]
    fn defaults_match_wrangler_toml_semantics() {
        let c = load(&[]).unwrap();
        assert!(!c.shard_global && !c.quota_guard_enabled && !c.core.single_use);
        assert_eq!(
            (c.public_rate_limit_per_min, c.public_cache_ttl_secs),
            (120, 60)
        );
        assert_eq!(c.workers_plan, WorkersPlan::Free);
    }

    /// Worker only variables are strict.
    #[test]
    fn worker_only_variables_are_strict() {
        for (k, v) in [
            ("NONCE_SHARD", "continent"),
            ("QUOTA_GUARD_ENABLED", "TRUE"),
            ("WORKERS_PLAN", "pro"),
            ("PUBLIC_RATE_LIMIT_PER_MIN", "-1"),
            ("PUBLIC_CACHE_TTL_SECS", "86401"),
            ("NONCE_BACKEND", "redis"),
        ] {
            assert!(load(&[(k, v)]).is_err(), "{k}={v}");
        }
        assert!(load(&[("NONCE_SHARD", "global")]).unwrap().shard_global);
        assert!(load(&[("NONCE_BACKEND", "durable-object")]).is_ok());
    }

    /// The kv backend is refused with a clear message.
    #[test]
    fn the_kv_backend_is_refused_with_a_clear_message() {
        let e = load(&[("NONCE_BACKEND", "kv")]).err().unwrap().to_string();
        assert!(e.contains("not supported"), "{e}");
    }

    /// A private JWK for the machine-credential tests (a fixed scalar that is never a real key).
    fn test_jwk() -> String {
        use p256::ecdsa::SigningKey;
        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let enc = |b: &[u8]| {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
            URL_SAFE_NO_PAD.encode(b)
        };
        serde_json::json!({"kty":"EC","crv":"P-256","kid":"k1","x":enc(point.x().unwrap()),"y":enc(point.y().unwrap()),"d":enc(&[7u8;32])}).to_string()
    }

    /// The machine credential is off without the key, on with it and its companions, and a half-set one is refused.
    #[test]
    fn the_machine_credential_is_all_or_nothing() {
        assert!(load(&[]).unwrap().upstream_oidc.is_none());
        assert!(load(&[("UPSTREAM_OIDC_KEY", "  ")])
            .unwrap()
            .upstream_oidc
            .is_none());
        let jwk = test_jwk();
        let full = [
            ("UPSTREAM_OIDC_KEY", jwk.as_str()),
            (
                "UPSTREAM_OIDC_TOKEN_URL",
                "https://idp.example/realms/x/protocol/openid-connect/token",
            ),
            ("UPSTREAM_OIDC_ISSUER", "https://idp.example/realms/x/"),
            ("UPSTREAM_OIDC_CLIENT_ID", "relay-worker"),
        ];
        let c = load(&full).unwrap().upstream_oidc.unwrap();
        // The issuer has no trailing slash (the provider names it without), the scope has its default, and a failure is not tolerated by default.
        assert_eq!(
            (c.issuer.as_str(), c.scope.as_str(), c.optional),
            ("https://idp.example/realms/x", "relay:upload", false)
        );
        // Each companion is required; none of the messages contains the key.
        for missing in [
            "UPSTREAM_OIDC_TOKEN_URL",
            "UPSTREAM_OIDC_ISSUER",
            "UPSTREAM_OIDC_CLIENT_ID",
        ] {
            let partial: Vec<_> = full
                .iter()
                .filter(|(k, _)| *k != missing)
                .copied()
                .collect();
            let e = load(&partial).err().unwrap().to_string();
            assert!(e.contains(missing) && !e.contains("\"d\""), "{e}");
        }
        // A bad key, an http token endpoint (without the opt-in) and a two-value scope are refused.
        let bad_key = [("UPSTREAM_OIDC_KEY", "{}"), full[1], full[2], full[3]];
        assert!(load(&bad_key)
            .err()
            .unwrap()
            .to_string()
            .starts_with("UPSTREAM_OIDC_KEY"));
        let http = [
            full[0],
            ("UPSTREAM_OIDC_TOKEN_URL", "http://idp.example/t"),
            full[2],
            full[3],
        ];
        assert!(load(&http).is_err());
        let mut two = full.to_vec();
        two.push(("UPSTREAM_OIDC_SCOPE", "a b"));
        assert!(load(&two).is_err());
        let mut optional = full.to_vec();
        optional.push(("UPSTREAM_OIDC_OPTIONAL", "true"));
        assert!(load(&optional).unwrap().upstream_oidc.unwrap().optional);
    }

    /// The core rules apply.
    #[test]
    fn the_core_rules_apply() {
        // Loopback http needs the explicit opt-in (stricter than the TypeScript Worker).
        assert!(load(&[("UPSTREAM_URL", "http://127.0.0.1:1")]).is_err());
        assert!(load(&[
            ("UPSTREAM_URL", "http://127.0.0.1:1"),
            ("ALLOW_INSECURE_HTTP", "1")
        ])
        .is_ok());
    }
}
