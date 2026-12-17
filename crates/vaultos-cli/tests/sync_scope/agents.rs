//! A normal-only, already enrolled agent gets a single alias, and no implicit
//! environment authority as the owner adds new environments on either side.
use super::{admin, Device, Owner, Result, FIRST, LAST};
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use vaultos_client::Client;
use vaultos_core::agents::{Wildcards, ALL_SCOPES};

fn agent(d: &Device, token: &str, args: &[&str], input: &str) -> Result<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vaultos-agent"))
        .args(args)
        .current_dir(d.home.join("work"))
        .env("HOME", &d.home)
        .env("VAULTOS_DATA_DIR", &d.data)
        .env("VAULTOS_AGENT_TOKEN", token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if !input.is_empty() {
        writeln!(child.stdin.take().ok_or("missing stdin")?, "{input}")?;
    }
    drop(child.stdin.take());
    let end = Instant::now() + Duration::from_secs(15);
    while child.try_wait()?.is_none() {
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Agent command timed out".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output()?;
    for bytes in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(![token, FIRST, LAST, "Supplier", "SOURCE", "UNRELATED"]
            .iter()
            .any(|s| text.contains(s)));
    }
    Ok(out)
}

#[test]
fn agent_cli_and_api_follow_explicit_grants_and_disclose_only_the_alias() -> Result {
    let dir = tempfile::tempdir()?;
    let d = Device::unconfigured(dir.path(), "Agent");
    std::fs::create_dir(d.home.join("work"))?;
    d.put("Consumer", "HOST", FIRST);
    d.put("Supplier", "SOURCE", FIRST);
    d.put("Supplier", "UNRELATED", "synthetic-unrelated");
    let issued = {
        let mut s = d.store();
        let a = s.enrol_agent(
            "Builder",
            Some(&ALL_SCOPES.map(str::to_owned)),
            &["Consumer".into()],
            &[d.home
                .join("work")
                .canonicalize()?
                .to_string_lossy()
                .into_owned()],
            Wildcards::default(),
        )?;
        s.set_agent_run_commands(&a.id, &["/bin/sh -c".into()])?;
        a
    };
    let _owner = Owner::start(&d)?;
    let token = issued.token.expose();
    let cli = |args: &[&str]| agent(&d, token, args, "");
    let api = Client::with_token(d.data.clone(), Some(issued.token.clone()))
        .with_busy_wait(Duration::from_secs(3));
    let reveal = |key: &str, env: Option<&str>| {
        let mut body = json!({"project":"Consumer","key":key});
        if let Some(e) = env {
            body["environment"] = json!(e);
        }
        api.request("POST", "/reveal", Some(&body))
    };
    assert!(reveal("HOST", None)?["value"] == FIRST);
    for p in ["Supplier", "Consumer"] {
        for e in ["prod", "dev"] {
            admin(&d, &["env", "create", p, e], "");
        }
    }
    admin(&d, &["add", "Supplier", "SOURCE", "--env", "prod"], LAST);
    admin(&d, &["link", "Consumer", "ALIAS", "Supplier", "SOURCE"], "");
    assert!(!cli(&["keys", "Consumer", "--env", "dev"])?.status.success());
    assert!(reveal("ALIAS", Some("prod")).is_err());
    let normal = reveal("ALIAS", None)?;
    assert!(normal["linked"] == true && normal["value"] == FIRST);
    for response in [
        normal,
        api.request("GET", "/projects/Consumer/secrets", None)?,
        api.request("GET", "/search?q=", None)?,
        api.request("GET", "/compare", None)?,
        api.request("GET", "/projects", None)?,
        api.request("GET", "/whoami", None)?,
    ] {
        let encoded = response.to_string();
        for hidden in [
            "Supplier",
            "SOURCE",
            "UNRELATED",
            "synthetic-unrelated",
            "approval",
            "sourceProject",
            LAST,
            "\"prod\"",
        ] {
            assert!(!encoded.contains(hidden));
        }
    }
    assert!(api
        .request("GET", "/projects/Supplier/secrets", None)
        .is_err());
    for (route, body) in [
        (
            "/projects/Consumer/secrets",
            json!({"key":"ALIAS","value":"synthetic","link":{}}),
        ),
        (
            "/projects/Consumer/secrets",
            json!({"key":"ALIAS","value":"synthetic"}),
        ),
        (
            "/human/values",
            json!({"watchSeconds": 60, "refs":["vault://Consumer/HOST"]}),
        ),
        ("/human/watch", json!({"action":"fetch","token":"","id":""})),
        ("/human/admin", json!({})),
    ] {
        assert!(api.request("POST", route, Some(&body)).is_err());
    }
    let grant = |which: &str| {
        admin(
            &d,
            &["agents", "grant", "Builder", "--environments", which],
            "",
        )
    };
    grant("Consumer=dev");
    assert!(reveal("HOST", None).is_err());
    assert!(reveal("HOST", Some("dev")).is_err());
    assert!(reveal("ALIAS", Some("prod")).is_err());
    let list: Value = serde_json::from_slice(&cli(&["keys", "Consumer", "--env", "dev"])?.stdout)?;
    assert_eq!(list[0]["source"], "missing");
    assert!(agent(
        &d,
        token,
        &["add", "Consumer", "OWN", "--env", "dev"],
        FIRST
    )?
    .status
    .success());
    assert!(reveal("OWN", Some("dev"))?["value"] == FIRST);
    assert!(!agent(&d, token, &["add", "Consumer", "OWN"], LAST)?
        .status
        .success());
    std::fs::write(
        d.home.join("work/values.env"),
        "ENV_KEY=synthetic-agent-import\n",
    )?;
    assert!(cli(&["import", "Consumer", "values.env", "--env", "dev"])?
        .status
        .success());
    assert!(reveal("ENV_KEY", Some("dev"))?["value"] == "synthetic-agent-import");
    grant("Consumer=normal,dev");
    assert!(reveal("HOST", Some("dev"))?["origin"]["source"] == "fallback");
    assert!(reveal("ALIAS", Some("prod")).is_err());
    grant("Consumer=prod");
    let r = reveal("ALIAS", Some("prod"))?;
    assert!(r["value"] == LAST && r["origin"]["source"] == "override");
    assert!(reveal("HOST", Some("prod")).is_err());
    assert!(reveal("ALIAS", None).is_err());
    let out = cli(&[
        "inject", "Consumer", ".env", "--keys", "ALIAS", "--env", "prod",
    ])?;
    assert!(out.status.success());
    let injected: Value = serde_json::from_slice(&out.stdout)?;
    assert!(injected["origins"][0]["linked"] == true);
    assert!(std::fs::read_to_string(d.home.join("work/.env"))?.contains(LAST));
    assert!(!cli(&["inject", "Consumer", ".env", "--env", "dev"])?
        .status
        .success());
    let out = cli(&[
        "exec",
        "Consumer",
        "--env",
        "prod",
        "--keys",
        "ALIAS",
        "--",
        "/bin/sh",
        "-c",
        r#"printf '%s' "$ALIAS""#,
    ])?;
    assert!(
        out.status.success() && String::from_utf8(out.stdout)?.contains("<concealed by VaultOS>")
    );
    let out = cli(&[
        "run",
        "Consumer",
        "--env",
        "prod",
        "--keys",
        "ALIAS",
        "--",
        "/bin/sh",
        "-c",
        r#"printf '%s' "$ALIAS""#,
    ])?;
    assert!(
        out.status.success() && String::from_utf8(out.stdout)?.contains("<concealed by VaultOS>")
    );
    let revoked = admin(
        &d,
        &["agents", "grant", "Builder", "--remove-project", "Consumer"],
        "",
    );
    assert!(revoked.get("environmentGrants").is_none());
    admin(
        &d,
        &["agents", "grant", "Builder", "--add-project", "Consumer"],
        "",
    );
    assert!(reveal("ALIAS", Some("prod")).is_err());
    assert!(reveal("ALIAS", None)?["value"] == FIRST);

    // Whole exports disclose only the local alias when its source is
    // missing. Requiring the key still fails without editing the file.
    admin(&d, &["remove", "Supplier", "SOURCE", "--yes"], "");
    let whole = cli(&["inject", "Consumer", "subset.env", "--replace"])?;
    assert!(whole.status.success());
    let report: Value = serde_json::from_slice(&whole.stdout)?;
    assert!(report["skipped"][0]["key"] == "ALIAS" && report["skipped"][0]["linked"] == true);
    let file = d.home.join("work/subset.env");
    let previous = std::fs::read_to_string(&file)?;
    assert!(previous.contains("HOST") && !previous.contains("ALIAS"));
    let explicit = cli(&[
        "inject",
        "Consumer",
        "subset.env",
        "--keys",
        "ALIAS",
        "--replace",
    ])?;
    assert!(!explicit.status.success() && std::fs::read_to_string(file)? == previous);
    Ok(())
}
