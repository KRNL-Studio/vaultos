#[path = "agents.rs"]
mod agents;

// Real command processes, owner sockets and local remotes. Test only synthetic
// values, and never print the command output or the rendered bytes on failure.
use super::{group, Device, PASSWORD};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::Child;
use std::thread;
use std::time::{Duration, Instant};
use vaultos_core::model::HUMAN;
use vaultos_core::SecretString;
use vaultos_daemon::server::{run_embedded, Config, Handle};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const FIRST: &str = "synthetic-watch-first";
const LAST: &str = "synthetic-watch-final";

fn until(description: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(15);
    while !f() {
        assert!(Instant::now() < end, "Timed out waiting for {description}");
        thread::sleep(Duration::from_millis(30));
    }
}

struct Owner {
    handle: Handle,
    server: Option<thread::JoinHandle<vaultos_core::Result<()>>>,
}

impl Owner {
    fn start(device: &Device) -> Result<Self> {
        Self::with_confirmation(device, None)
    }

    fn with_confirmation(
        device: &Device,
        confirm: Option<vaultos_daemon::server::Confirm>,
    ) -> Result<Self> {
        let cfg = Config {
            data_dir: device.data.clone(),
            idle_lock: None,
            wait_for_owner: false,
            sync_repo: Some(device.repo.clone()),
            confirm,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(run_embedded(cfg, |h| tx.send(h).expect("ready")))
        });
        let handle = rx.recv_timeout(Duration::from_secs(10))?;
        handle.with_store(|s| s.unlock(&SecretString::new(PASSWORD), None))?;
        Ok(Self {
            handle,
            server: Some(server),
        })
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.handle.shutdown();
        if let Some(server) = self.server.take() {
            until("owner shutdown", || server.is_finished());
            server
                .join()
                .expect("owner thread")
                .expect("owner shutdown");
        }
    }
}

struct Watch(Option<Child>);

impl Drop for Watch {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Watch {
    fn start(d: &Device, reference: &str, seconds: &str, script: &str) -> Result<Self> {
        fs::write(d.home.join("input"), format!("{{{{ {reference} }}}}"))?;
        let mut child = d
            .command(&[
                "render",
                "input",
                "--watch",
                "-o",
                "config",
                "--ttl-seconds",
                seconds,
                "--debounce-ms",
                "450",
                "--",
                "/bin/sh",
                "-c",
                script,
            ])
            .spawn()?;
        writeln!(child.stdin.take().ok_or("no input")?, "{PASSWORD}")?;
        Ok(Self(Some(child)))
    }

    fn finish(mut self) -> Result<String> {
        let mut child = self.0.take().ok_or("no child")?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait()?.is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Watch did not stop".into());
            }
            thread::sleep(Duration::from_millis(25));
        }
        let out = child.wait_with_output()?;
        assert!(out.stdout.is_empty());
        let log = String::from_utf8(out.stderr)?;
        assert!(![FIRST, LAST, PASSWORD, "watchToken"]
            .iter()
            .any(|v| log.contains(v)));
        Ok(log)
    }
}

fn admin(d: &Device, args: &[&str], input: &str) -> Value {
    let out = d.run(args, input);
    assert!(out.status.success(), "command failed: {args:?}");
    serde_json::from_slice(&out.stdout).expect("valid command result")
}

fn check(d: &Device, expected: &str) {
    let path = d.home.join("config");
    until("complete rendered file", || {
        fs::read(&path).is_ok_and(|b| b == expected.as_bytes())
    });
    assert_eq!(
        fs::metadata(path).expect("rendered file").mode() & 0o7777,
        0o600
    );
}

#[test]
fn watch_coalesces_changes_keeps_the_last_good_render_masks_and_revokes() -> Result {
    let dir = tempfile::tempdir()?;
    let d = Device::unconfigured(dir.path(), "Watch");
    d.put("App", "HOST", FIRST);
    admin(&d, &["env", "create", "App", "prod"], "");
    admin(&d, &["edit", "App", "HOST", "--env", "prod"], FIRST);
    let _owner = Owner::start(&d)?;
    let watch = Watch::start(
        &d,
        "vault://App/HOST?env=prod",
        "120",
        "cat config; echo done >> reloads",
    )?;
    check(&d, FIRST);
    let log = d.home.join("reloads");
    until("initial reload", || log.exists());
    let path = d.home.join("config");
    let original = fs::metadata(&path)?.ino();
    let watches = admin(&d, &["watch", "list"], "");
    let id = watches["watches"][0]["id"].as_str().ok_or("no watch id")?;
    assert_eq!(watches["watches"][0]["references"], 1);
    assert!(!watches.to_string().contains("token"));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    d.put("App", "UNRELATED", LAST);
    until("permissions corrected", || {
        fs::metadata(&path).is_ok_and(|m| m.mode() & 0o777 == 0o600)
    });
    assert_eq!(fs::metadata(&path)?.ino(), original);
    admin(&d, &["remove", "App", "HOST", "--env", "prod"], "");
    thread::sleep(Duration::from_millis(1200));
    assert_eq!(fs::metadata(&path)?.ino(), original);
    check(&d, FIRST);
    for v in ["synthetic-change-1", "synthetic-change-2", LAST] {
        admin(&d, &["edit", "App", "HOST", "--env", "prod"], v);
    }
    check(&d, LAST);
    until("second reload", || {
        fs::read_to_string(&log).is_ok_and(|s| s.lines().count() >= 2)
    });
    assert_eq!(fs::read_to_string(&log)?.lines().count(), 2);
    admin(&d, &["watch", "stop", id], "");
    let messages = watch.finish()?;
    assert!(messages.contains("last good file") && messages.contains("Missing override"));
    assert!(messages.contains("<concealed by VaultOS>") && messages.contains("revoked"));
    assert_eq!(admin(&d, &["watch", "list"], "")["watches"], json!([]));
    Ok(())
}

#[test]
fn watch_stops_on_expiry_lock_and_a_changed_link_approval() -> Result {
    let dir = tempfile::tempdir()?;
    let d = Device::unconfigured(dir.path(), "Locks");
    d.put("App", "HOST", FIRST);
    d.put("Other", "SOURCE", FIRST);
    d.put("Other", "SECOND", LAST);
    admin(&d, &["link", "App", "ALIAS", "Other", "SOURCE"], "");
    let owner = Owner::start(&d)?;
    let reference = "vault://App/ALIAS";
    let expired = Watch::start(&d, reference, "1", "true")?;
    check(&d, FIRST);
    assert!(expired.finish()?.contains("expired"));
    let changed = Watch::start(&d, reference, "120", "true")?;
    until("authorization", || {
        admin(&d, &["watch", "list"], "")["watches"][0]["id"].is_string()
    });
    admin(
        &d,
        &["link", "App", "ALIAS", "Other", "SECOND", "--replace"],
        "",
    );
    assert!(changed.finish()?.contains("replaced"));
    check(&d, FIRST);
    let locked = Watch::start(
        &d,
        reference,
        "120",
        "touch started; sleep 30; touch forbidden",
    )?;
    check(&d, LAST);
    until("long reload", || d.home.join("started").exists());
    owner.handle.with_store(|s| s.lock());
    assert!(locked.finish()?.contains("locked"));
    assert!(!d.home.join("forbidden").exists());
    Ok(())
}

#[test]
fn watch_resolves_linked_overrides_after_sync_and_refuses_missing_sources() -> Result {
    let repo = group();
    let a = Device::join(repo.path(), "Owner", "owner", &[]);
    let b = Device::join(repo.path(), "Desktop", "owner", &[&a]);
    let c = Device::join(repo.path(), "Server", "agent-server", &[&a, &b]);
    a.put("Consumer", "HOST", "synthetic-base");
    a.put("Supplier", "PRIVATE", "synthetic-private");
    for p in ["Consumer", "Supplier"] {
        admin(&a, &["env", "create", p, "prod"], "");
    }
    admin(&a, &["edit", "Supplier", "PRIVATE", "--env", "prod"], FIRST);
    admin(
        &a,
        &["link", "Consumer", "SHARED", "Supplier", "PRIVATE"],
        "",
    );
    a.sync(&["scope", "set", "Supplier", "--devices", "Owner,Desktop"]);
    a.push();
    b.pull();
    c.pull();
    let reference = "vault://Consumer/SHARED?env=prod";
    let denied = c.run(&["read", reference], "");
    let missing = admin(&c, &["show", "Consumer", "SHARED"], "");
    assert!(missing["linked"] == true && missing["linkedTo"].is_null());
    assert!(!missing.to_string().contains("Supplier"));
    let available = admin(&b, &["show", "Consumer", "SHARED"], "");
    assert!(
        available["linkedTo"]["project"] == "Supplier" && available["linkedTo"]["key"] == "PRIVATE"
    );
    assert!(!denied.status.success() && denied.stdout.is_empty());
    assert!(String::from_utf8(denied.stderr)?.contains("unavailable on this device"));
    assert!(c.store().find_project("Supplier")?.is_none());
    let manifest = fs::read_to_string(a.repo.join(format!("manifests/{}.json", a.id)))?;
    for private in ["Consumer", "Supplier", "PRIVATE", "SHARED", "prod", FIRST] {
        assert!(!manifest.contains(&format!("\"{private}\"")));
    }
    let signed: Value = serde_json::from_str(&manifest)?;
    assert_eq!(signed["manifest"]["syncVersion"], "4.1");
    let owner = Owner::start(&b)?;
    let watch = Watch::start(&b, reference, "120", "true")?;
    check(&b, FIRST);
    admin(&a, &["rename", "Supplier", "PRIVATE", "RENAMED"], "");
    admin(&a, &["edit", "Supplier", "RENAMED", "--env", "prod"], LAST);
    a.push();
    assert_eq!(b.sync(&["now"])["ok"], true);
    check(&b, LAST);
    // A stale local source remains on the disk after a restriction. It cannot
    // keep a link working, and the old watch must end even if access returns.
    a.pull();
    a.sync(&["scope", "set", "Supplier", "--devices", "Owner"]);
    a.push();
    assert_eq!(b.sync(&["now"])["ok"], true);
    assert!(watch.finish()?.contains("revoked"));
    assert!(owner
        .handle
        .with_store(|s| s.find_project("Supplier"))?
        .is_some());
    let stale = b.run(&["read", reference], "");
    assert!(!stale.status.success() && stale.stdout.is_empty());
    assert!(String::from_utf8(stale.stderr)?.contains("unavailable on this device"));
    check(&b, LAST);
    a.pull();
    a.sync(&["scope", "set", "Supplier", "--devices", "Owner,Desktop"]);
    a.push();
    assert_eq!(b.sync(&["now"])["ok"], true);
    let restored = b.run(&["read", "-n", reference], "");
    assert!(restored.status.success() && restored.stdout == LAST.as_bytes());
    assert_eq!(admin(&b, &["watch", "list"], "")["watches"], json!([]));
    Ok(())
}

#[test]
fn removed_and_restored_source_recovers_without_copying() -> Result {
    let dir = tempfile::tempdir()?;
    let d = Device::unconfigured(dir.path(), "Recovery");
    d.put("App", "HOST", FIRST);
    d.put("Other", "SOURCE", FIRST);
    admin(&d, &["link", "App", "ALIAS", "Other", "SOURCE"], "");
    let owner = Owner::start(&d)?;
    let watch = Watch::start(&d, "vault://App/ALIAS", "120", "true")?;
    check(&d, FIRST);
    let warning = d.run(&["remove", "Other", "SOURCE"], "");
    assert!(!warning.status.success() && String::from_utf8(warning.stderr)?.contains("App/ALIAS"));
    admin(&d, &["remove", "Other", "SOURCE", "--yes"], "");
    thread::sleep(Duration::from_millis(1200));
    check(&d, FIRST);
    owner
        .handle
        .with_store(|s| s.restore_item("Other", "SOURCE", HUMAN))?;
    admin(&d, &["edit", "Other", "SOURCE"], LAST);
    check(&d, LAST);
    owner.handle.with_store(|s| s.lock());
    assert!(watch.finish()?.contains("last good file"));
    Ok(())
}

#[test]
fn human_commands_keep_a_review_and_export_bound_to_one_environment() -> Result {
    let dir = tempfile::tempdir()?;
    let d = Device::unconfigured(dir.path(), "Commands");
    d.put("App", "HOST", FIRST);
    for env in ["dev", "prod"] {
        admin(&d, &["env", "create", "App", env], "");
    }
    let reference = "vault://App/HOST";
    let host = ["read", "-n", reference];
    let read = |args: &[&str]| d.run(&[&host[..], args].concat(), "");
    let normal = read(&[]);
    assert!(normal.status.success() && normal.stdout == FIRST.as_bytes());
    assert!(!String::from_utf8(normal.stderr)?.contains("normal value"));
    let fallback = read(&["--env", "dev"]);
    assert!(fallback.status.success() && fallback.stdout == FIRST.as_bytes());
    assert!(String::from_utf8(fallback.stderr)?.contains("fallback to normal"));
    for args in [&["--env", "prod"][..], &["--env", "dev", "--strict"]] {
        let result = read(args);
        assert!(!result.status.success() && result.stdout.is_empty());
    }

    let input = d.home.join("review.env");
    fs::write(&input, format!("HOST={LAST}\n"))?;
    let import = ["import", "App", input.to_str().ok_or("invalid path")?];
    let preview = admin(
        &d,
        &[&import[..], &["--env", "prod", "--dry-run"]].concat(),
        "",
    );
    assert_eq!(preview["environment"], "prod");
    assert_eq!(preview["newKeys"], json!(["HOST"]));
    assert!(!preview.to_string().contains(LAST));
    let digest = preview["digest"].as_str().ok_or("missing digest")?;
    let apply = |env: &str| {
        d.run(
            &[&import[..], &["--env", env, "--expect", digest]].concat(),
            "",
        )
    };
    assert!(!apply("dev").status.success());
    assert!(apply("prod").status.success());
    assert!(read(&[]).stdout == FIRST.as_bytes());
    assert!(read(&["--env", "prod"]).stdout == LAST.as_bytes());
    let keys = admin(&d, &["keys", "App", "--env", "prod"], "");
    assert_eq!(keys[0]["source"], "override");
    assert_eq!(
        admin(&d, &["show", "App", "HOST", "--env", "dev"], "")["source"],
        "fallback"
    );

    let output = d.home.join("export.json");
    let inject = [
        "inject",
        "App",
        output.to_str().ok_or("invalid path")?,
        "json",
    ];
    let reply = admin(&d, &[&inject[..], &["--env", "prod"]].concat(), "");
    assert_eq!(reply["origins"][0]["source"], "override");
    assert!(!reply.to_string().contains(LAST));
    let exported = fs::read(&output)?;
    assert!(serde_json::from_slice::<Value>(&exported)?["HOST"] == LAST);
    let failed = d.run(&[&inject[..], &["--env", "dev", "--strict"]].concat(), "");
    assert!(!failed.status.success() && fs::read(&output)? == exported);
    let _owner = Owner::start(&d)?;
    let explicit = "vault://App/HOST?env=prod&strict=true";
    let online = d.run(&["read", "-n", explicit], "");
    assert!(online.status.success() && online.stdout == LAST.as_bytes());
    let conflict = d.run(&["read", explicit, "--env", "dev"], "");
    assert!(!conflict.status.success() && conflict.stdout.is_empty());
    fs::write(d.home.join("config.tmpl"), format!("{{{{ {reference} }}}}"))?;
    let rendered = d.run(&["render", "config.tmpl", "--env", "prod"], "");
    assert!(rendered.status.success() && rendered.stdout == LAST.as_bytes());
    let out = d.run(
        &[
            "run",
            "--project",
            "App",
            "--env",
            "prod",
            "--",
            "/bin/sh",
            "-c",
            r#"printf '%s' "$HOST""#,
        ],
        "",
    );
    assert!(
        out.status.success() && String::from_utf8(out.stdout)?.contains("<concealed by VaultOS>")
    );
    let notices = String::from_utf8(out.stderr)?;
    assert!(notices.contains("override") && !notices.contains(LAST));
    Ok(())
}

#[test]
fn watch_rejects_symlinks_and_ends_on_a_window_lock_or_signal() -> Result {
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir()?;
    let d = Device::unconfigured(dir.path(), "Signals");
    d.put("App", "HOST", FIRST);
    let owner = Owner::start(&d)?;
    let reference = "vault://App/HOST";
    let dest = d.home.join("config");
    let unrelated = d.home.join("other");
    fs::write(&unrelated, b"preserved")?;
    symlink(&unrelated, &dest)?;
    let rejected = Watch::start(&d, reference, "120", "true")?;
    assert!(rejected.finish()?.contains("Cannot watch this output file"));
    assert!(fs::read(&unrelated)? == b"preserved");
    fs::remove_file(&dest)?;
    let locked = Watch::start(&d, reference, "120", "true")?;
    check(&d, FIRST);
    owner.handle.end_watches();
    assert!(locked.finish()?.contains("revoked"));
    assert!(owner.handle.with_store(|s| s.is_unlocked()));
    fs::remove_file(&dest)?;
    let stopped = Watch::start(&d, reference, "120", "true")?;
    check(&d, FIRST);
    let pid = stopped.0.as_ref().ok_or("missing child")?.id();
    kill(Pid::from_raw(i32::try_from(pid)?), Signal::SIGTERM)?;
    assert!(!stopped.finish()?.contains("revoked"));
    assert_eq!(admin(&d, &["watch", "list"], "")["watches"], json!([]));
    check(&d, FIRST);
    Ok(())
}

#[test]
fn watch_cannot_expand_its_references_or_follow_a_link_changed_during_confirmation() -> Result {
    use std::sync::{mpsc, Arc, Mutex};
    use vaultos_client::Client;
    use vaultos_daemon::server::Confirm;

    let dir = tempfile::tempdir()?;
    let d = Device::unconfigured(dir.path(), "Confirmation");
    d.put("App", "HOST", FIRST);
    d.put("Other", "FIRST", FIRST);
    d.put("Other", "SECOND", LAST);
    admin(&d, &["link", "App", "ALIAS", "Other", "FIRST"], "");
    let (pending, prompt) = mpsc::channel();
    let (approve, answer) = mpsc::channel();
    let answer = Mutex::new(answer);
    let confirm = Confirm(Arc::new(move |reason| {
        pending.send(reason.to_owned()).ok()?;
        answer
            .lock()
            .ok()?
            .recv_timeout(Duration::from_secs(8))
            .ok()
    }));
    let _owner = Owner::with_confirmation(&d, Some(confirm))?;
    let client = Client::with_token(d.data.clone(), None);
    let body = json!({"watchSeconds":120,"refs":["vault://App/ALIAS"]});
    let change = thread::spawn(move || client.owner("POST", "/human/values", Some(&body)));
    let reason = prompt.recv_timeout(Duration::from_secs(8))?;
    assert!(reason.contains("watch for 120 seconds") && reason.contains("App"));
    admin(
        &d,
        &["link", "App", "ALIAS", "Other", "SECOND", "--replace"],
        "",
    );
    approve.send(true)?;
    until("response to changed approval", || change.is_finished());
    let result = change.join().map_err(|_| "owner request failed")?;
    assert!(result.is_err_and(|e| e.status == Some(409)));
    assert_eq!(admin(&d, &["watch", "list"], "")["watches"], json!([]));

    let client = Client::with_token(d.data.clone(), None);
    let body = json!({"watchSeconds":120,"refs":["vault://App/HOST"],"password":PASSWORD});
    let auth = client.owner("POST", "/human/values", Some(&body))?;
    let mut request = json!({"id":auth["watchId"],"token":auth["watchToken"],"action":"fetch"});
    let fetch = |params: &Value| client.owner("POST", "/human/watch", Some(params));
    let mut forged = request.clone();
    forged["refs"] = json!(["vault://App/ALIAS"]);
    assert!(fetch(&forged).is_err());
    forged = request.clone();
    forged["token"] = json!("invalid");
    assert!(fetch(&forged).is_err());
    assert!(fetch(&request)?["values"] == json!([FIRST]));
    request["action"] = json!("cancel");
    fetch(&request)?;
    request["action"] = json!("fetch");
    assert!(fetch(&request).is_err());
    Ok(())
}
