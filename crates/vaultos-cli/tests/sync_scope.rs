//! Real CLI, independent synthetic vaults, homes and checkouts, one local bare remote.
#[path = "support/terminal.rs"]
mod terminal;

use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use vaultos_core::canon::canonical_json;
use vaultos_core::crypto::{b64, sign_ed25519, unb64_array};
use vaultos_core::secret::Key32;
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
fn conflict_cli_requires_a_complete_current_review_then_pushes_the_signed_result() {
    let root = group();
    let a = Device::join(root.path(), "Laptop", "owner", &[]);
    let b = Device::join(root.path(), "Office", "owner", &[&a]);
    for key in ["LEFT", "RIGHT"] {
        a.put("Work", key, "synthetic-initial");
    }
    a.push();
    b.pull();
    for key in ["LEFT", "RIGHT"] {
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
    assert!(!text.contains("synthetic-"));
    let list = a.sync(&["conflicts", "--json"]);
    assert!(!list.to_string().contains("synthetic-"));
    let rows = list["conflicts"].as_array().expect("rows");
    assert_eq!(rows.len(), 2);
    let choice = |row: &Value| {
        let keep = if row["local"]["key"] == "LEFT" {
            "both"
        } else {
            "remote"
        };
        format!("{}={keep}", row["id"].as_str().expect("id"))
    };
    let (first, second) = (choice(&rows[0]), choice(&rows[1]));
    let digest = list["digest"].as_str().expect("digest");
    for invalid in [
        vec![],
        vec!["--non-interactive"],
        vec!["--choice", &first],
        vec!["--digest", digest, "--choice", &first],
        vec!["--digest", digest, "--choice", &first, "--choice", &first],
    ] {
        let args = [&["sync", "resolve"][..], &invalid].concat();
        assert!(!a.run(&args, "").status.success());
    }
    b.put("Work", "RIGHT", "synthetic-changed");
    b.push();
    let stale = a.run(
        &[
            "sync", "resolve", "--digest", digest, "--choice", &first, "--choice", &second,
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
    assert_eq!(fresh.len(), 2);
    let saved = a.sync(&[
        "resolve",
        "--non-interactive",
        "--digest",
        review["digest"].as_str().expect("new digest"),
        "--choice",
        &choice(&fresh[0]),
        "--choice",
        &choice(&fresh[1]),
    ]);
    assert_eq!(saved["status"], "saved");
    assert_eq!(saved["delivered"], true);
    assert_eq!(saved["resolved"], 2);
    b.pull();
    for peer in [&a, &b] {
        peer.read("Work", "LEFT", "synthetic-local");
        peer.read("Work", "LEFT_COPY", "synthetic-other");
        peer.read("Work", "RIGHT", "synthetic-changed");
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
    let confirmed = resolve(|tty| {
        tty.until(PROMPT);
        tty.reply("n");
        let summary = tty.until("[y/N] ");
        assert!(summary.contains("FIRST") && summary.contains("SECOND"));
        tty.reply("yes");
    });
    assert!(confirmed.status.success());
    let saved: Value = serde_json::from_slice(&confirmed.stdout).expect("result");
    assert_eq!(saved["delivered"], true);
    b.pull();
    for key in ["FIRST", "SECOND"] {
        a.read("Work", key, "synthetic-that");
        b.read("Work", key, "synthetic-that");
    }
}
