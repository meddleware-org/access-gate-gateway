//! The binary as the workflows run it: exit codes, output that never carries a value, the curl config
//! file's mode.

use std::process::{Command, Output};

/// A well-shaped client id.
const ID: &str = "0123456789abcdef0123456789abcdef.access";
/// A well-shaped client secret.
const SECRET: &str = "cfast_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKL";

/// Run the real binary with these arguments and `UPSTREAM_AUTH_HEADERS` set (or removed), so the test cannot inherit the caller's secret.
fn run(args: &[&str], upstream_auth: Option<&str>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_access-gate-gateway-ci"));
    c.args(args).env_remove("UPSTREAM_AUTH_HEADERS");
    if let Some(v) = upstream_auth {
        c.env("UPSTREAM_AUTH_HEADERS", v);
    }
    c.output().unwrap()
}

/// A valid `UPSTREAM_AUTH_HEADERS` value.
fn good() -> String {
    format!(
        r#"[{{"name":"CF-Access-Client-Id","value":"{ID}"}},{{"name":"CF-Access-Client-Secret","value":"{SECRET}"}}]"#
    )
}

/// The binary's standard output as text.
fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// A good secret passes and no value is printed.
#[test]
fn a_good_secret_passes_and_no_value_is_printed() {
    let o = run(&["check-upstream-auth"], Some(&good()));
    assert!(o.status.success(), "{}", text(&o));
    let out = text(&o);
    assert!(out.contains("2 header(s)") && out.contains("shape ok"));
    // The output is a public CI log: no value may appear in it.
    assert!(!out.contains(ID) && !out.contains(SECRET));
}

/// Bad values fail the deploy without echoing them.
#[test]
fn bad_values_fail_the_deploy_without_echoing_them() {
    for bad in [
        "",
        "not json with a secret-looking-value",
        r#"[{"name":"CF-Access-Client-Id","value":"hunter2"}]"#,
    ] {
        let o = run(&["check-upstream-auth"], Some(bad));
        assert_eq!(o.status.code(), Some(1), "{bad}");
        // Neither a short secret nor a whole bad input is repeated in an error.
        assert!(!text(&o).contains("hunter2") && !text(&o).contains("secret-looking-value"));
    }
    // No variable at all fails the same way.
    assert_eq!(run(&["check-upstream-auth"], None).status.code(), Some(1));
}

/// The curl config is private.
#[cfg(unix)]
#[test]
fn the_curl_config_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("access-gate-gateway-ci-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("curl.conf");
    let o = run(
        &[
            "check-upstream-auth",
            "--curl-config",
            path.to_str().unwrap(),
        ],
        Some(&good()),
    );
    assert!(o.status.success(), "{}", text(&o));
    let body = std::fs::read_to_string(&path).unwrap();
    assert!(body.contains(&format!("header = \"CF-Access-Client-Id: {ID}\"")));
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Origin probes are classified and reported.
#[test]
fn origin_probes_are_classified_and_reported() {
    let dir = std::env::temp_dir().join(format!("access-gate-gateway-ci-h-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let hdrs = dir.join("h.txt");
    std::fs::write(
        &hdrs,
        "HTTP/2 403\r\nserver: cloudflare\r\ncf-access-domain: o.example\r\n\r\n",
    )
    .unwrap();
    let h = hdrs.to_str().unwrap();
    let o = run(
        &["classify-origin", "--status", "403", "--headers", h],
        None,
    );
    assert!(o.status.success());
    assert!(text(&o).starts_with("locked "), "{}", text(&o));
    let o = run(&["classify-origin", "--status", "200"], None);
    assert!(text(&o).starts_with("open "));
    // The positive probe: a 403 from Access fails the deploy, a 200 passes.
    let o = run(
        &[
            "report-origin-check",
            "--url",
            "https://o.example/v1/tip-config",
            "--status",
            "403",
            "--headers",
            h,
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("::error::The origin rejected UPSTREAM_AUTH_HEADERS"));
    let o = run(
        &[
            "report-origin-check",
            "--url",
            "https://o.example/v1/tip-config",
            "--status",
            "200",
        ],
        None,
    );
    assert!(o.status.success());
    assert!(run(&["bogus"], None).status.code() == Some(1));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Run the real binary's `check-upstream-oidc` with `UPSTREAM_OIDC_KEY` set (or removed).
fn run_oidc(key: Option<&str>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_access-gate-gateway-ci"));
    c.arg("check-upstream-oidc").env_remove("UPSTREAM_OIDC_KEY");
    if let Some(v) = key {
        c.env("UPSTREAM_OIDC_KEY", v);
    }
    c.output().unwrap()
}

/// A private JWK made from a fixed scalar (never a real key): the public half is derived by the test.
fn test_jwk() -> String {
    // The public coordinates of the scalar 0x07 repeated 32 times, computed independently of the core (Python `cryptography`), so the check is not circular.
    let d = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
    let (x, y) = (
        "HhhTL9R1TALzBB2cdc6zO4P_2BrHzk_ogsyxyYvFiW4",
        "pGwxHE4v9A3ZajZT5uRURdMt_khuztdcepDGoYiBwKM",
    );
    format!(r#"{{"kty":"EC","crv":"P-256","kid":"k1","x":"{x}","y":"{y}","d":"{d}"}}"#)
}

/// Unset passes; a good key passes and only its id is printed; a damaged one fails without printing anything secret.
#[test]
fn the_oidc_key_check_prints_only_the_key_id() {
    assert!(run_oidc(None).status.success());
    assert!(run_oidc(Some("  ")).status.success());
    let good = run_oidc(Some(&test_jwk()));
    assert!(good.status.success(), "{}", text(&good));
    assert!(text(&good).contains("kid k1") && !text(&good).contains("BwcHBwcH"));
    for bad in ["nope", "{}", &test_jwk().replace("HhhTL", "AAAAA")] {
        let o = run_oidc(Some(bad));
        assert!(!o.status.success(), "{bad}");
        assert!(!text(&o).contains("BwcHBwcH"), "the key leaked");
    }
}
