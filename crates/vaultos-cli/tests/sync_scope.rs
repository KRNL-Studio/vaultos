//! Real CLI, independent synthetic vaults, homes and checkouts, one local bare remote.
#[path = "support/terminal.rs"]
mod terminal;

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use vaultos_core::canon::canonical_json;
use vaultos_core::crypto::{b64, hkdf, hmac_sha256, sha256_hex, sign_ed25519, unb64_array};
use vaultos_core::secret::{Key32, SecretValue};
use vaultos_core::{KdfParams, SecretString, Store};

const PASSWORD: &str = "synthetic-scope-vault";

struct Device {
    home: PathBuf,
    data: PathBuf,
    repo: PathBuf,
    id: String,
    code: String,
}

impl Device {
    fn unconfigured(root: &Path, name: &str) -> Self {
        let home = root.join(name);
        std::fs::create_dir(&home).expect("home");
        let data = home.join("data");
        Store::new(&data)
            .expect("store")
            .create(&SecretString::new(PASSWORD), None, KdfParams::FLOOR)
            .expect("create");
        let repo = home.join("checkout");
        Self {
            home,
            data,
            repo,
            id: String::new(),
            code: String::new(),
        }
    }

    fn setup(root: &Path, name: &str) -> Self {
        let mut d = Self::unconfigured(root, name);
        let remote = root.join("remote.git");
        let joined = d.sync(&["setup", remote.to_str().expect("path"), name]);
        d.id = joined["identity"]["id"]
            .as_str()
            .expect("device id")
            .to_owned();
        d.code = joined["identity"]["code"]
            .as_str()
            .expect("code")
            .to_owned();
        d
    }

    fn join(root: &Path, name: &str, role: &str, peers: &[&Device]) -> Self {
        let d = Self::setup(root, name);
        if let Some(owner) = peers.first() {
            let request = d.sync(&[
                "pair",
                &owner.id,
                "--code",
                &owner.code,
                "--non-interactive",
            ]);
            assert_eq!(request["pending"], true);
            let accepted = owner.sync(&[
                "pair",
                &d.id,
                "--code",
                &d.code,
                "--role",
                role,
                "--non-interactive",
            ]);
            assert_eq!(accepted["delivered"], true);
            d.pull();
            for peer in &peers[1..] {
                peer.pull();
            }
        } else {
            d.push();
        }
        d
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vaultos"));
        command
            .env("VAULTOS_DATA_DIR", &self.data)
            .env("VAULTOS_SYNC_REPO", &self.repo)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.home)
            .env("XDG_DATA_HOME", &self.home)
            .env("XDG_CACHE_HOME", &self.home)
            .env("XDG_RUNTIME_DIR", &self.home)
            .env("XDG_STATE_HOME", &self.home)
            .env("VAULTOS_SYNC_NUDGE", "off")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .current_dir(&self.home);
        command
    }

    fn run(&self, args: &[&str], value: &str) -> Output {
        let mut child = self
            .command()
            .arg("--password-stdin")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start CLI");
        writeln!(child.stdin.take().expect("stdin"), "{PASSWORD}\n{value}").expect("send input");
        child.wait_with_output().expect("finish CLI")
    }

    fn sync(&self, args: &[&str]) -> Value {
        let out = self.run(&[&["sync"][..], args].concat(), "");
        assert!(
            out.status.success(),
            "{args:?} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("sync output")
    }

    fn push(&self) {
        assert_eq!(self.sync(&["push"])["delivered"], true);
    }

    fn pull(&self) {
        self.sync(&["pull"]);
    }

    fn put(&self, project: &str, key: &str, value: &str) {
        assert!(self.run(&["add", project, key], value).status.success());
    }

    fn read(&self, project: &str, key: &str, expected: &str) {
        let out = self.run(&["read", "-n", &format!("vault://{project}/{key}")], "");
        assert!(out.status.success() && out.stdout == expected.as_bytes());
    }

    fn store(&self) -> Store {
        let mut store = Store::new(&self.data).expect("store");
        store
            .unlock(&SecretString::new(PASSWORD), None)
            .expect("unlock");
        store
    }

    // Test actual age recipients independently of the sync engine's filtering.
    fn decryptable(&self, paths: &[PathBuf]) -> usize {
        let keys = self.store().sync_keys().expect("keys").expect("enrolled");
        let identity = keys.open()["ageIdentity"]
            .as_str()
            .expect("identity")
            .parse::<age::x25519::Identity>()
            .expect("age");
        paths
            .iter()
            .filter(|path| {
                age::decrypt(&identity, &std::fs::read(path).expect("ciphertext")).is_ok()
            })
            .count()
    }

    fn forge_membership(&self) {
        let path = self.repo.join(format!("manifests/{}.json", self.id));
        let mut signed: Value =
            serde_json::from_slice(&std::fs::read(&path).expect("manifest")).expect("json");
        let m = &mut signed["manifest"];
        m["counter"] = json!(m["counter"].as_u64().expect("counter") + 1);
        for scope in m["scopes"].as_object_mut().expect("scopes").values_mut() {
            scope["devices"] = json!("all");
        }
        let keys = self.store().sync_keys().expect("keys").expect("enrolled");
        let seed = Key32::from_bytes(
            unb64_array(keys.open()["signingSeed"].as_str().expect("seed"), "seed").expect("key"),
        );
        let mut msg = b"vaultos/v4/sync-manifest/4\0".to_vec();
        msg.extend_from_slice(canonical_json(m).as_bytes());
        signed["signature"] = json!(b64(&sign_ed25519(&seed, &msg)));
        std::fs::write(path, serde_json::to_vec(&signed).expect("encode")).expect("write");
        for args in [
            &["commit", "-qam", "synthetic unauthorized widening"][..],
            &["push", "-q", "origin", "HEAD:main"],
        ] {
            assert!(Command::new("git")
                .args(args)
                .current_dir(&self.repo)
                .env("HOME", &self.home)
                .env("GIT_ALLOW_PROTOCOL", "file")
                .status()
                .expect("git")
                .success());
        }
    }
}

fn group() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("temporary home");
    let root = dir.path();
    assert!(Command::new("git")
        .args(["init", "--bare", "-q", "-b", "main", "remote.git"])
        .current_dir(root)
        .env("HOME", root)
        .status()
        .expect("bare remote")
        .success());
    dir
}

#[test]
fn noninteractive_pairing_verifies_the_intended_group_and_restricts_before_admission() {
    let root = group();
    let root = root.path();
    let owner = Device::unconfigured(root, "Owner");
    let server = Device::unconfigured(root, "Server");
    let remote = root.join("remote.git");
    let url = remote.to_str().expect("url");
    let setup = ["pair", "--non-interactive", "--repo", url, "--label"];
    let failed = server.run(
        &[&["sync"][..], &setup, &["Server", "--code", "wrong"]].concat(),
        "",
    );
    assert!(!failed.status.success());
    assert!(server.store().sync_keys().expect("keys").is_none());
    assert!(!server.repo.join(".git").exists());

    let first = owner.sync(&[&setup[..], &["Owner"]].concat());
    assert_eq!(first["delivered"], true);
    assert_eq!(first["identity"]["role"], "owner");
    let code = first["identity"]["code"].as_str().expect("owner code");
    owner.put("Personal", "EXAMPLE", "synthetic-private");
    owner.put("Logins", "EXAMPLE", "synthetic-private");
    owner.put("Work", "EXAMPLE", "synthetic-shared");
    owner.push();
    let request = server.sync(&[&setup[..], &["Server", "--code", code]].concat());
    assert_eq!(request["pending"], true);
    let id = request["identity"]["id"].as_str().expect("request id");
    let peer = request["identity"]["code"].as_str().expect("request code");
    let verify = ["pair", id, "--non-interactive", "--code", peer];
    let missing = owner.run(&[&["sync"][..], &verify].concat(), "");
    assert!(!missing.status.success(), "the owner must choose a role");
    let flags = [
        "--role",
        "agent-server",
        "--restrict",
        "Personal",
        "--restrict",
        "Logins",
    ];
    let out = owner.sync(&[&verify[..], &flags].concat());
    assert_eq!(out["delivered"], true);
    assert_eq!(out["approval"]["role"], "agent-server");
    server.pull();
    server.read("Work", "EXAMPLE", "synthetic-shared");
    assert_eq!(server.store().list_projects().expect("projects").len(), 1);
    let records: Vec<_> = std::fs::read_dir(server.repo.join("records"))
        .expect("records")
        .map(|e| e.expect("entry").path())
        .collect();
    assert_eq!(records.len(), 3);
    assert_eq!(server.decryptable(&records), 1);
}

#[test]
fn scoped_devices_and_second_owner_round_trip_over_git() {
    let root = group();
    let root = root.path();
    let a = Device::join(root, "A", "owner", &[]);
    let other = Device::join(root, "Aprime", "owner", &[&a]);
    a.put("P", "SHARED", "synthetic-shared");
    for p in ["Logins", "Other"] {
        a.put(p, "PRIVATE", "synthetic-owner");
        assert_eq!(a.sync(&["scope", "show", p])["devices"], "all");
        a.sync(&["scope", "set", p, "--devices", "A,Aprime"]);
    }
    a.push();
    other.pull();
    let b = Device::join(root, "B", "agent-server", &[&a, &other]);
    let c = Device::join(root, "C", "agent-server", &[&a, &other, &b]);
    a.push();
    let records = || {
        std::fs::read_dir(a.repo.join("records"))
            .expect("records")
            .map(|f| f.expect("entry").path())
            .collect::<Vec<_>>()
    };
    assert_eq!(records().len(), 3);
    for server in [&b, &c] {
        server.pull();
        server.read("P", "SHARED", "synthetic-shared");
        assert_eq!(server.decryptable(&records()), 1);
        assert_eq!(server.store().list_projects().expect("projects").len(), 1);
    }
    b.put("P", "B_EDIT", "synthetic-b");
    b.push();
    a.pull();
    a.read("P", "B_EDIT", "synthetic-b");
    a.put("Logins", "PRIVATE", "synthetic-updated");
    a.push();
    other.pull();
    other.read("Logins", "PRIVATE", "synthetic-updated");
    other.put("Other", "PRIVATE", "synthetic-reply");
    other.push();
    for d in [&b, &c] {
        d.pull();
        d.push();
    }
    a.pull();
    a.read("Other", "PRIVATE", "synthetic-reply");
    assert_eq!(a.decryptable(&records()), 4);
    assert_eq!(other.decryptable(&records()), 4);
    assert_eq!(c.decryptable(&records()), 2);

    other.sync(&["scope", "set", "Other", "--devices", "Aprime"]);
    a.pull();
    assert_eq!(a.sync(&["scope", "show", "Other"])["changedBy"], other.id);
    assert_eq!(a.decryptable(&records()), 3);
    assert_eq!(other.decryptable(&records()), 4);
    assert!(!b
        .run(&["sync", "role", &b.id, "owner"], "")
        .status
        .success());
    assert!(!b
        .run(&["sync", "scope", "set", "P", "--devices", "B"], "")
        .status
        .success());
    let before = records();
    a.sync(&[
        "scope",
        "set",
        "P",
        "--devices",
        &format!("{},{}", a.id, b.id),
    ]);
    assert_eq!(c.decryptable(&before), 0);
    assert_eq!(b.decryptable(&before), 2);
    a.put("P", "AFTER", "synthetic-new");
    a.push();
    assert!(!c.run(&["sync", "push"], "").status.success());
    c.pull();
    c.read("P", "SHARED", "synthetic-shared");
    assert!(!c.run(&["read", "vault://P/AFTER"], "").status.success());
    assert_eq!(c.decryptable(&records()), 0);
    assert!(!c
        .run(&["sync", "scope", "set", "P", "--devices", "all"], "")
        .status
        .success());
    c.put("P", "SHARED", "synthetic-stale");
    c.push();
    b.pull();
    b.read("P", "SHARED", "synthetic-shared");
    b.read("P", "AFTER", "synthetic-new");
    c.forge_membership();
    let refused = a.run(&["sync", "accept-conflicts"], "");
    assert!(
        !refused.status.success() && String::from_utf8_lossy(&refused.stderr).contains("scope")
    );
    a.read("P", "SHARED", "synthetic-shared");
}

#[test]
fn pair_checks_both_codes_and_limits_private_projects_before_adding_the_first_recipient() {
    let dir = group();
    let root = dir.path();
    let a = Device::join(root, "Owner", "owner", &[]);
    a.put("Logins", "ONE", "synthetic-test-only");
    a.put("Work", "TWO", "synthetic-test-only");
    a.push();
    let server = Device::setup(root, "Server");
    let records = || {
        std::fs::read_dir(a.repo.join("records"))
            .expect("records")
            .map(|r| r.expect("entry").path())
            .collect::<Vec<_>>()
    };
    assert_eq!(server.decryptable(&records()), 0);
    assert!(!server.run(&["sync", "pair"], "incorrect").status.success());
    assert_eq!(a.sync(&["pending"])["pending"], json!([]));
    let request = server.run(&["sync", "pair"], &a.code);
    assert!(request.status.success());
    let request: Value = serde_json::from_slice(&request.stdout).expect("request");
    assert_eq!(request["pending"], true);
    assert_eq!(a.sync(&["pending"])["pending"][0]["id"], server.id);
    // Even a normal push by the owner while deciding shares no keys with the requester.
    a.push();
    assert_eq!(server.decryptable(&records()), 0);
    assert!(!server.run(&["sync", "pull"], "").status.success());
    let wrong = a.run(&["sync", "pair"], "a\nincorrect\n1");
    assert!(!wrong.status.success());
    assert_eq!(a.sync(&["scope", "show", "Logins"])["devices"], "all");
    assert_eq!(
        a.sync(&["devices"])["devices"]
            .as_array()
            .expect("list")
            .len(),
        1
    );
    let list = a.sync(&["scope", "list"]);
    let index = list["projects"]
        .as_array()
        .expect("projects")
        .iter()
        .position(|p| p["project"] == "Logins")
        .expect("Logins")
        + 1;
    let paired = a.run(&["sync", "pair"], &format!("a\n{}\n{index}", server.code));
    assert!(paired.status.success(), "guided pairing failed");
    let preview = String::from_utf8_lossy(&paired.stderr);
    assert!(
        preview.contains("Logins") && preview.contains("Work") && preview.contains("Enter to skip")
    );
    assert!(!preview.contains("synthetic-test-only"));
    let response: Value = serde_json::from_slice(&paired.stdout).expect("pairing result");
    assert_eq!(response["delivered"], true);
    assert_eq!(server.decryptable(&records()), 1);
    server.pull();
    server.read("Work", "TWO", "synthetic-test-only");
    assert!(server
        .store()
        .find_project("Logins")
        .expect("lookup")
        .is_none());
    assert_eq!(server.sync(&["identity"])["role"], "agent-server");

    // Look at every version of the private file in the local Git history,
    // not just today's checkout. A later rewrap could not undo an early leak.
    let private = a
        .store()
        .sync_records()
        .expect("records")
        .into_iter()
        .find(|r| r.project_name == "Logins")
        .expect("private record");
    let rel = format!(
        "records/{}.age",
        vaultos_sync::opaque(&format!("{}:{}", private.project_id, private.record.id))
    );
    let history = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .env("HOME", &a.home)
            .env("GIT_ALLOW_PROTOCOL", "file")
            .current_dir(&a.repo)
            .output()
            .expect("git");
        assert!(out.status.success());
        out.stdout
    };
    let revisions = String::from_utf8(history(&["log", "--format=%H", "--", &rel])).expect("log");
    assert!(revisions.lines().count() >= 2);
    let keys = server.store().sync_keys().expect("keys").expect("enrolled");
    let age = keys.open()["ageIdentity"]
        .as_str()
        .expect("identity")
        .parse::<age::x25519::Identity>()
        .expect("age");
    for rev in revisions.lines() {
        assert!(age::decrypt(&age, &history(&["show", &format!("{rev}:{rel}")])).is_err());
    }
    // A subsequent project still defaults to all. Enter alone accepts the
    // suggested review without changing this default for another server.
    a.put("New", "THREE", "synthetic-test-only");
    a.push();
    let next = Device::setup(root, "Next");
    next.sync(&["pair", &a.id, "--code", &a.code, "--non-interactive"]);
    server.sync(&["pending"]);
    assert!(!server
        .run(
            &["sync", "approve", &next.id, &next.code, "--role", "owner"],
            ""
        )
        .status
        .success());
    assert!(!server
        .run(
            &[
                "sync",
                "trust",
                next.repo
                    .join(format!("machines/{}.json", next.id))
                    .to_str()
                    .expect("path"),
                "--code",
                &next.code
            ],
            ""
        )
        .status
        .success());
    let paired = a.run(&["sync", "pair"], &format!("a\n{}\n", next.code));
    assert!(
        paired.status.success(),
        "skip should approve without new restrictions"
    );
    assert_eq!(next.decryptable(&records()), 2);
    assert_eq!(a.sync(&["scope", "show", "New"])["devices"], "all");
    next.pull();
    next.read("New", "THREE", "synthetic-test-only");
    a.sync(&["role", &next.id, "owner"]);
    next.pull();
    assert_eq!(next.sync(&["identity"])["role"], "owner");
    next.sync(&["role", &server.id, "owner"]);
    server.pull();
    assert_eq!(server.sync(&["identity"])["role"], "owner");
    a.sync(&["role", &server.id, "agent-server"]);
    server.pull();
    assert_eq!(server.sync(&["identity"])["role"], "agent-server");
}

#[test]
fn undelivered_and_discarded_access_changes_exit_nonzero_and_stay_visible() {
    let dir = group();
    let root = dir.path();
    let owner = Device::join(root, "Owner", "owner", &[]);
    let server = Device::join(root, "Server", "agent-server", &[&owner]);
    let remote = root.join("remote.git");
    let remote_url = remote.to_str().expect("remote").to_owned();
    let missing_url = root
        .join("unreachable.git")
        .to_str()
        .expect("missing")
        .to_owned();
    let git = |repo: &Path, home: &Path, args: &[&str]| {
        assert!(Command::new("git")
            .args(args)
            .current_dir(repo)
            .env("HOME", home)
            .env("GIT_ALLOW_PROTOCOL", "file")
            .status()
            .expect("git")
            .success());
    };
    let audits = |d: &Device| -> Vec<(String, String)> {
        d.store()
            .verify_audit()
            .expect("audit")
            .1
            .into_iter()
            .map(|e| (e.action, e.detail))
            .collect()
    };

    // Unreachable remote during removal: exits 2, reports pending and removed:false, no done audit.
    git(
        &owner.repo,
        &owner.home,
        &["remote", "set-url", "origin", &missing_url],
    );
    let untrust = owner.run(&["sync", "untrust", &server.id], "");
    assert_eq!(untrust.status.code(), Some(2), "{untrust:?}");
    let body: Value = serde_json::from_slice(&untrust.stdout).expect("untrust json");
    assert_eq!(body["removed"], false, "{body}");
    assert_eq!(body["delivered"], false, "{body}");
    assert_eq!(body["pending"], true, "{body}");
    assert_eq!(body["discarded"], false, "{body}");
    assert!(!audits(&owner)
        .iter()
        .any(|(a, _)| a == "sync_untrust" || a == "sync_discard"));

    // Restore remote and let the server win the push race so the removal is discarded.
    git(
        &owner.repo,
        &owner.home,
        &["remote", "set-url", "origin", &remote_url],
    );
    server.put("Shared", "COMPETING", "synthetic-only");
    server.push();
    let lost = owner.run(&["sync", "push"], "");
    assert!(!lost.status.success());
    assert!(String::from_utf8_lossy(&lost.stderr).contains("discarded"));
    assert!(audits(&owner)
        .iter()
        .any(|(a, d)| a == "sync_discard" && d.contains("remove") && d.contains(&server.id)));
    assert!(!audits(&owner).iter().any(|(a, _)| a == "sync_untrust"));

    // A later successful sync round must not clear CONTROL_DISCARDED.
    owner.pull();
    owner.put("Shared", "AFTER", "synthetic-only");
    let pushed = owner.sync(&["push"]);
    assert_eq!(pushed["delivered"], true);
    assert_eq!(pushed["discardedChanges"][0]["kind"], "remove");
    assert_eq!(pushed["discardedChanges"][0]["id"], server.id);
    let status = owner.run(&["sync", "status"], "");
    assert_eq!(status.status.code(), Some(2));
    let status_json: Value = serde_json::from_slice(&status.stdout).expect("status json");
    assert_eq!(status_json["state"], "CONTROL_DISCARDED", "{status_json}");
    assert_eq!(status_json["discardedChanges"][0]["id"], server.id);
    assert!(owner.sync(&["devices"])["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .any(|d| d["id"] == server.id));

    // Explicit dismissal publishes a signed Void replacement: exits 2 while
    // rejected, keeps the notice visible, and exits 0 + audits sync_dismiss on delivery.
    git(
        &owner.repo,
        &owner.home,
        &["config", "remote.origin.receivepack", "false"],
    );
    let pending_dismiss = owner.run(&["sync", "dismiss", &server.id], "");
    assert_eq!(
        pending_dismiss.status.code(),
        Some(2),
        "{pending_dismiss:?}"
    );
    let pending_dismiss_json: Value =
        serde_json::from_slice(&pending_dismiss.stdout).expect("dismiss json");
    assert_eq!(
        pending_dismiss_json["dismissed"], false,
        "{pending_dismiss_json}"
    );
    assert_eq!(
        pending_dismiss_json["dismissPending"], true,
        "{pending_dismiss_json}"
    );
    assert!(!audits(&owner).iter().any(|(a, _)| a == "sync_dismiss"));
    git(
        &owner.repo,
        &owner.home,
        &["config", "--unset", "remote.origin.receivepack"],
    );
    let dismissed = owner.sync(&["dismiss", &server.id]);
    assert_eq!(dismissed["dismissed"], server.id);
    assert_eq!(dismissed["dismissPending"], false);
    assert_eq!(dismissed["delivered"], true);
    assert!(audits(&owner)
        .iter()
        .any(|(a, d)| a == "sync_dismiss" && d == &server.id));
    let clean = owner.sync(&["status"]);
    assert_eq!(clean["state"], "IN_SYNC", "{clean}");

    // Role change: rejected delivery exits 2 with pending:true, then discard stays visible
    // until retried and delivered.
    git(
        &owner.repo,
        &owner.home,
        &["config", "remote.origin.receivepack", "false"],
    );
    let role = owner.run(&["sync", "role", &server.id, "owner"], "");
    assert_eq!(role.status.code(), Some(2), "{role:?}");
    let role_json: Value = serde_json::from_slice(&role.stdout).expect("role json");
    assert_eq!(role_json["delivered"], false, "{role_json}");
    assert_eq!(role_json["pending"], true, "{role_json}");
    assert_eq!(role_json["discarded"], false, "{role_json}");
    assert!(!audits(&owner).iter().any(|(a, _)| a == "sync_role"));
    git(
        &owner.repo,
        &owner.home,
        &["config", "--unset", "remote.origin.receivepack"],
    );
    server.pull();
    server.put("Shared", "COMPETING_TWO", "synthetic-only");
    server.push();
    assert!(!owner.run(&["sync", "push"], "").status.success());
    owner.pull();
    owner.push();
    let status = owner.run(&["sync", "status"], "");
    assert_eq!(status.status.code(), Some(2));
    let status_json: Value = serde_json::from_slice(&status.stdout).expect("status json");
    assert_eq!(status_json["state"], "CONTROL_DISCARDED", "{status_json}");
    assert_eq!(status_json["discardedChanges"][0]["kind"], "role");
    let retried = owner.sync(&["role", &server.id, "owner"]);
    assert_eq!(retried["delivered"], true);
    assert!(audits(&owner)
        .iter()
        .any(|(a, d)| a == "sync_role" && d.contains(&server.id)));
    assert_eq!(owner.sync(&["status"])["state"], "IN_SYNC");

    // Manual approve stages locally and exits 2 until delivered with sync push.
    let third = Device::setup(root, "Third");
    third.sync(&[
        "pair",
        &owner.id,
        "--code",
        &owner.code,
        "--non-interactive",
    ]);
    owner.pull();
    let approve = owner.run(&["sync", "approve", &third.id, &third.code], "");
    assert_eq!(approve.status.code(), Some(2), "{approve:?}");
    let approve_json: Value = serde_json::from_slice(&approve.stdout).expect("approve json");
    assert_eq!(approve_json["pending"], true);
    assert_eq!(approve_json["delivered"], false);
    assert!(!audits(&owner)
        .iter()
        .any(|(a, d)| a == "sync_trust" && d.contains(&third.id)));
    owner.push();
    assert!(audits(&owner)
        .iter()
        .any(|(a, d)| a == "sync_trust" && d.contains(&third.id)));
}

#[test]
fn cli_cancel_abandons_pending_change_and_allows_subsequent_sync() {
    let dir = group();
    let root = dir.path();
    let owner = Device::join(root, "Owner", "owner", &[]);
    let server = Device::join(root, "Server", "agent-server", &[&owner]);
    let remote = root.join("remote.git");
    let remote_url = remote.to_str().expect("remote").to_owned();
    let missing_url = root
        .join("unreachable.git")
        .to_str()
        .expect("missing")
        .to_owned();
    let git = |args: &[&str]| {
        assert!(Command::new("git")
            .args(args)
            .current_dir(&owner.repo)
            .env("HOME", &owner.home)
            .env("GIT_ALLOW_PROTOCOL", "file")
            .status()
            .expect("git")
            .success());
    };

    // Nothing pending yet -> cancel fails cleanly.
    assert!(!owner.run(&["sync", "cancel"], "").status.success());

    // Offline removal stays pending; canceling a prepared change while offline is refused.
    git(&["remote", "set-url", "origin", &missing_url]);
    let untrust = owner.run(&["sync", "untrust", &server.id], "");
    assert_eq!(untrust.status.code(), Some(2));
    let offline_cancel = owner.run(&["sync", "cancel"], "");
    assert!(!offline_cancel.status.success());
    assert!(
        String::from_utf8_lossy(&offline_cancel.stderr).contains("remote is unreachable"),
        "{}",
        String::from_utf8_lossy(&offline_cancel.stderr)
    );

    // Reconnecting lets sync cancel publish its signed Void replacement.
    // First prove a rejected Void push exits 2 with cancelPending:true and keeps the notice.
    git(&["remote", "set-url", "origin", &remote_url]);
    git(&["config", "remote.origin.receivepack", "false"]);
    let pending_cancel = owner.run(&["sync", "cancel"], "");
    assert_eq!(pending_cancel.status.code(), Some(2), "{pending_cancel:?}");
    let pending_json: Value = serde_json::from_slice(&pending_cancel.stdout).expect("cancel json");
    assert_eq!(pending_json["canceled"], false, "{pending_json}");
    assert_eq!(pending_json["cancelPending"], true, "{pending_json}");
    assert_eq!(pending_json["delivered"], false, "{pending_json}");
    assert_eq!(pending_json["remoteChecked"], true, "{pending_json}");
    let status = owner.run(&["sync", "status"], "");
    assert_eq!(status.status.code(), Some(2));
    let status_json: Value = serde_json::from_slice(&status.stdout).expect("status json");
    assert_eq!(status_json["state"], "CONTROL_PENDING", "{status_json}");
    assert_eq!(status_json["discardedChanges"][0]["id"], server.id);

    // Allowing pushes lets sync cancel deliver the Void and exit 0.
    git(&["config", "--unset", "remote.origin.receivepack"]);
    let canceled = owner.sync(&["cancel"]);
    assert_eq!(canceled["canceled"], true, "{canceled}");
    assert_eq!(canceled["cancelPending"], false, "{canceled}");
    assert_eq!(canceled["delivered"], true, "{canceled}");
    assert_eq!(canceled["change"]["kind"], "remove");
    assert_eq!(canceled["change"]["id"], server.id);
    assert_eq!(canceled["remoteChecked"], true);

    assert_eq!(owner.sync(&["status"])["state"], "IN_SYNC");
    owner.put("Shared", "AFTER_CANCEL", "synthetic-only");
    owner.push();
    server.pull();
    server.read("Shared", "AFTER_CANCEL", "synthetic-only");
    let (_, entries) = owner.store().verify_audit().expect("audit");
    assert!(entries
        .iter()
        .any(|e| e.action == "sync_cancel" && e.detail.contains(&server.id)));
}

/// Drive the CLI through a real controlling terminal while piping "y\n" to
/// stdin, proving piped input cannot answer the /dev/tty confirmation gate.
fn run_interactive_cli(
    device: &Device,
    args: &[&str],
    answer: &str,
    inspect: impl FnOnce(&str),
) -> Output {
    fn until(tty: &mut std::fs::File, prompt: &str) -> String {
        let mut bytes = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !bytes.ends_with(prompt.as_bytes()) {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("timed out waiting for terminal prompt");
            let mut fd = libc::pollfd {
                fd: tty.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let wait_ms = remaining.as_millis().min(15_000) as libc::c_int;
            // SAFETY: fd points to one initialized poll descriptor.
            assert_eq!(
                unsafe { libc::poll(&mut fd, 1, wait_ms) },
                1,
                "waiting for {prompt}; saw: {}",
                String::from_utf8_lossy(&bytes)
            );
            let mut buf = [0; 1024];
            let n = tty.read(&mut buf).expect("read tty");
            assert!(
                n > 0,
                "terminal closed before {prompt}; saw: {}",
                String::from_utf8_lossy(&bytes)
            );
            bytes.extend_from_slice(&buf[..n]);
        }
        String::from_utf8(bytes).expect("utf8 tty output")
    }

    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty writes two fresh descriptors. No name or settings requested.
    let (mut tty, terminal) = unsafe {
        use std::ptr::null_mut;
        assert_eq!(
            libc::openpty(&mut master, &mut slave, null_mut(), null_mut(), null_mut()),
            0
        );
        for fd in [master, slave] {
            assert_eq!(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        }
        (
            std::fs::File::from_raw_fd(master),
            std::fs::File::from_raw_fd(slave),
        )
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_vaultos"));
    command
        .args(args)
        .env("VAULTOS_DATA_DIR", &device.data)
        .env("VAULTOS_SYNC_REPO", &device.repo)
        .env("HOME", &device.home)
        .env("XDG_CONFIG_HOME", &device.home)
        .env("XDG_DATA_HOME", &device.home)
        .env("XDG_CACHE_HOME", &device.home)
        .env("XDG_RUNTIME_DIR", &device.home)
        .env("XDG_STATE_HOME", &device.home)
        .env("VAULTOS_SYNC_NUDGE", "off")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ALLOW_PROTOCOL", "file")
        .current_dir(&device.home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the child only performs system calls on its own descriptors
    // before exec. The parent keeps its terminal and session unchanged.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 || libc::ioctl(slave, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().expect("spawn interactive CLI");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"y\n")
        .expect("pipe decoy yes");
    until(&mut tty, "Master password: ");
    writeln!(tty, "{PASSWORD}").expect("send password");
    let details = until(&mut tty, "[y/N] ");
    inspect(&details);
    writeln!(tty, "{answer}").expect("send confirmation");
    // macOS blocks the session leader's exit until its terminal output is read.
    let drain = std::thread::spawn(move || {
        let mut buf = [0; 1024];
        while matches!(tty.read(&mut buf), Ok(n) if n > 0) {}
    });
    let mut stdout_pipe = child.stdout.take().expect("stdout");
    let mut stderr_pipe = child.stderr.take().expect("stderr");
    let read_out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let read_err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        match child.try_wait().expect("poll child") {
            Some(status) => break status,
            None if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            None => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("interactive CLI did not exit within 20s");
            }
        }
    };
    drop(terminal);
    drain.join().expect("drain tty");
    Output {
        status,
        stdout: read_out.join().expect("stdout"),
        stderr: read_err.join().expect("stderr"),
    }
}

#[test]
fn migration_confirmation_gates_on_explicit_yes_or_reviewed_owners_flag() {
    let dir = group();
    let root = dir.path();
    let a = Device::join(root, "OwnerA", "owner", &[]);
    let b = Device::join(root, "PeerB", "agent-server", &[&a]);
    let c = Device::join(root, "PeerC", "agent-server", &[&a, &b]);
    a.put("Private", "KEY", "synthetic-only");
    a.sync(&["scope", "set", "Private", "--devices", "OwnerA"]);
    a.push();
    b.pull();
    b.push();
    c.pull();
    c.push();
    a.pull();

    // Rewrite the disposable sync group into a verified format 3 snapshot.
    let git = |d: &Device, args: &[&str]| {
        assert!(Command::new("git")
            .args(args)
            .current_dir(&d.repo)
            .env("HOME", &d.home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .status()
            .expect("git")
            .success());
    };
    let mut trusted = serde_json::Map::new();
    let mut hashes = BTreeMap::new();
    for d in [&a, &b, &c] {
        let identity = d.sync(&["identity"]);
        let entry = json!({
            "id": identity["id"],
            "label": identity["label"],
            "signingPublicKey": identity["signingPublicKey"],
            "agePublicKey": identity["agePublicKey"],
        });
        trusted.insert(d.id.clone(), entry.clone());
        let manifest_path = a.repo.join(format!("manifests/{}.json", d.id));
        let mut signed: Value =
            serde_json::from_slice(&std::fs::read(&manifest_path).expect("manifest"))
                .expect("json");
        let m = signed["manifest"].as_object_mut().expect("manifest object");
        m.remove("authority");
        m.insert("syncVersion".into(), json!(3));
        let canonical = canonical_json(&signed["manifest"]);
        hashes.insert(d.id.clone(), sha256_hex(canonical.as_bytes()));
        let keys = d.store().sync_keys().expect("keys").expect("enrolled");
        let seed = Key32::from_bytes(
            unb64_array(keys.open()["signingSeed"].as_str().expect("seed"), "seed").expect("key"),
        );
        let mut msg = b"vaultos/v4/sync-manifest/3\0".to_vec();
        msg.extend_from_slice(canonical.as_bytes());
        signed["signature"] = json!(b64(&sign_ed25519(&seed, &msg)));
        std::fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&signed).expect("encode"),
        )
        .expect("write manifest");
        std::fs::write(
            a.repo.join(format!("machines/{}.json", d.id)),
            serde_json::to_vec_pretty(&entry).expect("encode"),
        )
        .expect("write machine");
    }
    git(&a, &["config", "user.name", "VaultOS Sync"]);
    git(&a, &["config", "user.email", "sync@vaultos.local"]);
    git(&a, &["rm", "-q", "devices.json"]);
    std::fs::write(
        a.repo.join("vaultos-sync.json"),
        b"{\"app\":\"VaultOS-Preview\",\"version\":3}\n",
    )
    .expect("marker");
    git(
        &a,
        &["add", "--", "vaultos-sync.json", "manifests", "machines"],
    );
    git(&a, &["commit", "-qm", "synthetic format 3 baseline"]);
    git(&a, &["push", "-q", "origin", "HEAD:main"]);
    for peer in [&b, &c] {
        git(peer, &["pull", "-q", "--ff-only", "origin", "main"]);
    }
    for d in [&a, &b, &c] {
        let mut store = d.store();
        let mut keys = store
            .sync_keys()
            .expect("keys")
            .expect("enrolled")
            .open()
            .clone();
        keys["group"] = Value::Null;
        keys["anchor"] = Value::Null;
        let seed = Key32::from_bytes(
            unb64_array(keys["signingSeed"].as_str().expect("seed"), "seed").expect("key"),
        );
        store
            .set_sync_keys(SecretValue::new(keys))
            .expect("legacy keys");
        store.set_sync_trust(trusted.clone()).expect("legacy trust");
        let idx_path = d.data.join(vaultos_sync::INDEX_FILE);
        let mut idx: Value =
            serde_json::from_slice(&std::fs::read(&idx_path).expect("index")).expect("json");
        let obj = idx.as_object_mut().expect("index object");
        obj.remove("authority");
        obj.remove("mac");
        obj.insert("syncVersion".into(), json!(3));
        for (id, seen) in obj["seenManifests"].as_object_mut().expect("seen") {
            seen["hash"] = json!(hashes[id]);
        }
        let mac_key = hkdf(seed.expose(), d.id.as_bytes(), b"vaultos/v4/sync-index/mac");
        let mac = b64(&hmac_sha256(&mac_key, canonical_json(&idx).as_bytes()));
        idx["mac"] = json!(mac);
        let mut bytes = serde_json::to_vec_pretty(&idx).expect("encode index");
        bytes.push(b'\n');
        std::fs::write(&idx_path, bytes).expect("write index");
    }

    // OwnerA initiates the migration to format 4.
    let migrated = a.sync(&["migrate"]);
    assert_eq!(migrated["delivered"], true, "{migrated}");
    let code = migrated["migrationCode"].as_str().expect("migration code");

    let pinned_group = |d: &Device| {
        d.store()
            .sync_keys()
            .expect("keys")
            .expect("enrolled")
            .open()["group"]
            .clone()
    };

    // Noninteractive (--password-stdin): missing --owners shows summary and refuses.
    let missing = b.run(&["sync", "migrate", "--code", code], "");
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.contains(&a.id) && stderr.contains("OwnerA"),
        "{stderr}"
    );
    assert!(stderr.contains("--owners"), "{stderr}");
    assert!(pinned_group(&b).is_null());

    // Noninteractive with wrong or extra --owners refuses and pins nothing.
    for wrong in [b.id.as_str(), &format!("{},{}", a.id, b.id)] {
        let bad = b.run(&["sync", "migrate", "--code", code, "--owners", wrong], "");
        assert!(!bad.status.success(), "{wrong}");
        assert!(pinned_group(&b).is_null(), "{wrong}");
    }

    // Noninteractive with exact reviewed --owners succeeds.
    let ok = b.sync(&["migrate", "--code", code, "--owners", &a.id]);
    assert_eq!(ok["confirmed"], true, "{ok}");
    assert_eq!(ok["role"], "agent-server");
    assert!(pinned_group(&b).is_string());

    // Interactive on /dev/tty: piped "y\n" on stdin cannot confirm; answering "n" refuses.
    let declined = run_interactive_cli(&c, &["sync", "migrate", "--code", code], "n", |prompt| {
        assert!(
            prompt.contains(&a.id) && prompt.contains("OwnerA"),
            "{prompt}"
        );
        assert!(
            prompt.contains("PeerC") && prompt.contains("agent-server"),
            "{prompt}"
        );
    });
    assert!(!declined.status.success());
    assert!(pinned_group(&c).is_null());

    // Answering "y" on /dev/tty confirms the migration.
    let accepted = run_interactive_cli(&c, &["sync", "migrate", "--code", code], "y", |prompt| {
        assert!(prompt.contains(&a.id), "{prompt}");
    });
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    let body: Value = serde_json::from_slice(&accepted.stdout).expect("json");
    assert_eq!(body["confirmed"], true, "{body}");
    assert_eq!(body["role"], "agent-server");
    assert!(pinned_group(&c).is_string());
}

#[test]
fn conflict_cli_requires_a_complete_current_review_then_pushes_the_signed_result() {
    let root = group();
    let a = Device::join(root.path(), "Laptop", "owner", &[]);
    let b = Device::join(root.path(), "Office", "owner", &[&a]);
    for key in ["LEFT", "RIGHT"] {
        a.put("Work", key, "synthetic-initial");
    }
    a.push();
    b.pull();
    for key in ["LEFT", "RIGHT", "NEW"] {
        a.put("Work", key, "synthetic-local");
        b.put("Work", key, "synthetic-other");
    }
    b.push();
    assert!(!a.run(&["sync", "pull"], "").status.success());
    let status = a.run(&["sync", "status"], "");
    assert_eq!(status.status.code(), Some(2));
    let info: Value = serde_json::from_slice(&status.stdout).expect("sync status");
    assert_eq!(info["state"], "CONFLICTS_PENDING");
    let text = a.run(&["sync", "conflicts"], "");
    let text = std::str::from_utf8(&text.stdout).expect("plain listing");
    assert!(text.contains("LEFT") && text.contains("Office") && text.contains("Value different"));
    assert!(text.contains("separate items") && text.contains("NEW_COPY"));
    assert!(!text.contains("synthetic-"));
    let list = a.sync(&["conflicts", "--json"]);
    assert!(!list.to_string().contains("synthetic-"));
    let rows = list["conflicts"].as_array().expect("rows");
    assert_eq!(rows.len(), 3);
    assert!(rows
        .iter()
        .any(|row| row["separateItems"] == true && row["local"]["key"] == "NEW"));
    let push = a.run(&["sync", "push"], "");
    assert!(!push.status.success());
    assert!(String::from_utf8_lossy(&push.stderr).contains("Concurrent changes need review"));
    b.pull();
    b.read("Work", "LEFT", "synthetic-other");
    b.read("Work", "RIGHT", "synthetic-other");
    b.read("Work", "NEW", "synthetic-other");
    let choice = |row: &Value| {
        let keep = if row["local"]["key"] == "LEFT" {
            "both"
        } else {
            "remote"
        };
        format!("{}={keep}", row["id"].as_str().expect("id"))
    };
    let (first, second, third) = (choice(&rows[0]), choice(&rows[1]), choice(&rows[2]));
    let digest = list["digest"].as_str().expect("digest");
    for invalid in [
        vec![],
        vec!["--non-interactive"],
        vec!["--choice", &first],
        vec!["--digest", digest, "--choice", &first],
        vec![
            "--digest", digest, "--choice", &first, "--choice", &first, "--choice", &third,
        ],
    ] {
        let args = [&["sync", "resolve"][..], &invalid].concat();
        assert!(!a.run(&args, "").status.success());
    }
    b.put("Work", "RIGHT", "synthetic-changed");
    b.push();
    let stale = a.run(
        &[
            "sync", "resolve", "--digest", digest, "--choice", &first, "--choice", &second,
            "--choice", &third,
        ],
        "",
    );
    assert!(!stale.status.success());
    let out: Value = serde_json::from_slice(&stale.stdout).expect("new review");
    assert_eq!(out["status"], "changed");
    a.read("Work", "LEFT", "synthetic-local");
    a.read("Work", "RIGHT", "synthetic-local");
    let review = &out["review"];
    let fresh = review["conflicts"].as_array().expect("new conflicts");
    assert_eq!(fresh.len(), 3);
    let saved = a.sync(&[
        "resolve",
        "--non-interactive",
        "--digest",
        review["digest"].as_str().expect("new digest"),
        "--choice",
        &choice(&fresh[0]),
        "--choice",
        &choice(&fresh[1]),
        "--choice",
        &choice(&fresh[2]),
    ]);
    assert_eq!(saved["status"], "saved");
    assert_eq!(saved["delivered"], true);
    assert_eq!(saved["resolved"], 3);
    b.pull();
    for peer in [&a, &b] {
        peer.read("Work", "LEFT", "synthetic-local");
        peer.read("Work", "LEFT_COPY", "synthetic-other");
        peer.read("Work", "RIGHT", "synthetic-changed");
        peer.read("Work", "NEW", "synthetic-other");
        assert_eq!(peer.sync(&["conflicts", "--json"])["conflicts"], json!([]));
    }
}

#[test]
fn conflict_cli_interactive_reveals_only_to_the_terminal_and_confirms_the_whole_set() {
    let root = group();
    let a = Device::join(root.path(), "Laptop", "owner", &[]);
    let b = Device::join(root.path(), "Office", "owner", &[&a]);
    a.put("Work", "FIRST", "synthetic-initial");
    a.put("Work", "SECOND", "synthetic-initial");
    a.push();
    b.pull();
    for key in ["FIRST", "SECOND"] {
        a.put("Work", key, "synthetic-this");
        b.put("Work", key, "synthetic-that");
    }
    b.push();
    let resolve = |review: fn(&mut terminal::Terminal)| {
        terminal::interact(a.command().args(["sync", "resolve"]), PASSWORD, review)
    };
    const PROMPT: &str = "or [q]uit? ";
    let cancel = resolve(|tty| {
        assert!(!tty.until(PROMPT).contains("synthetic-"));
        tty.reply("show remote");
        assert!(tty.until(PROMPT).contains("synthetic-that"));
        tty.reply("b");
        tty.until(PROMPT);
        tty.reply("r");
        let summary = tty.until("[y/N] ");
        assert!(summary.contains("FIRST") && summary.contains("SECOND"));
        tty.reply("");
    });
    assert!(!cancel.status.success());
    for output in [cancel.stdout, cancel.stderr] {
        assert!(!String::from_utf8_lossy(&output).contains("synthetic-"));
    }
    assert_eq!(
        a.sync(&["conflicts", "--json"])["conflicts"]
            .as_array()
            .expect("rows")
            .len(),
        2
    );
    // A reveal also checks the pair. If a peer moved during review, the
    // terminal must keep the first selection and ask about just the new pair.
    let mut changed = "";
    let refreshed = terminal::interact(a.command().args(["sync", "resolve"]), PASSWORD, |tty| {
        tty.until(PROMPT);
        tty.reply("l");
        let next = tty.until(PROMPT);
        changed = if next.contains("FIRST") {
            "FIRST"
        } else {
            "SECOND"
        };
        b.put("Work", changed, "synthetic-refreshed");
        b.push();
        tty.reply("show remote");
        let prompt = tty.until(PROMPT);
        assert!(prompt.contains("Kept choices for 1 unchanged") && prompt.contains(changed));
        assert!(!prompt.contains("synthetic-"));
        tty.reply("b");
        tty.until("[y/N] ");
        tty.reply("no");
    });
    assert!(!refreshed.status.success());
    assert!(!String::from_utf8_lossy(&refreshed.stdout).contains("synthetic-"));
    let confirmed = resolve(|tty| {
        tty.until(PROMPT);
        tty.reply("n");
        let summary = tty.until("[y/N] ");
        assert!(summary.contains("FIRST") && summary.contains("SECOND"));
        assert!(summary.contains("Value different"));
        tty.reply("yes");
    });
    assert!(confirmed.status.success());
    let saved: Value = serde_json::from_slice(&confirmed.stdout).expect("result");
    assert_eq!(saved["delivered"], true);
    b.pull();
    for key in ["FIRST", "SECOND"] {
        let value = if key == changed {
            "synthetic-refreshed"
        } else {
            "synthetic-that"
        };
        a.read("Work", key, value);
        b.read("Work", key, value);
    }
}
