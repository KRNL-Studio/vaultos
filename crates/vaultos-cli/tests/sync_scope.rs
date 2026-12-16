//! Real CLI, independent synthetic vaults, homes and checkouts, one local bare remote.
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
}

impl Device {
    fn join(root: &Path, name: &str, peers: &[&Device]) -> Self {
        let home = root.join(name);
        std::fs::create_dir(&home).expect("home");
        let data = home.join("data");
        Store::new(&data)
            .expect("store")
            .create(&SecretString::new(PASSWORD), None, KdfParams::FLOOR)
            .expect("create");
        let repo = home.join("checkout");
        let mut d = Self {
            home,
            data,
            repo,
            id: String::new(),
        };
        let remote = root.join("remote.git");
        let joined = d.sync(&["setup", remote.to_str().expect("path"), name]);
        d.id = joined["identity"]["id"]
            .as_str()
            .expect("device id")
            .to_owned();
        for peer in peers {
            d.trust(peer);
            peer.trust(&d);
        }
        d.push();
        for peer in peers {
            peer.pull();
        }
        d
    }

    fn trust(&self, other: &Device) {
        let file = other.repo.join(format!("machines/{}.json", other.id));
        self.sync(&["trust", file.to_str().expect("path")]);
    }

    fn run(&self, args: &[&str], value: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_vaultos"))
            .arg("--password-stdin")
            .args(args)
            .env("VAULTOS_DATA_DIR", &self.data)
            .env("VAULTOS_SYNC_REPO", &self.repo)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .current_dir(&self.home)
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
        let mut msg = b"vaultos/v4/sync-manifest/3\0".to_vec();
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

#[test]
fn scoped_devices_and_second_owner_round_trip_over_git() {
    let root = tempfile::tempdir().expect("temporary home");
    let root = root.path();
    assert!(Command::new("git")
        .args(["init", "--bare", "-q", "-b", "main", "remote.git"])
        .current_dir(root)
        .env("HOME", root)
        .status()
        .expect("bare remote")
        .success());
    let a = Device::join(root, "A", &[]);
    let other = Device::join(root, "Aprime", &[&a]);
    a.put("P", "SHARED", "synthetic-shared");
    for p in ["Logins", "Other"] {
        a.put(p, "PRIVATE", "synthetic-owner");
        assert_eq!(a.sync(&["scope", "show", p])["devices"], "all");
        a.sync(&["scope", "set", p, "--devices", "A,Aprime"]);
    }
    a.push();
    other.pull();
    let b = Device::join(root, "B", &[&a, &other]);
    let c = Device::join(root, "C", &[&a, &other, &b]);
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
