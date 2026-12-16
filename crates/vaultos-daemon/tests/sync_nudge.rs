//! Two real owners, each with a synthetic vault and an isolated home. The
//! only UDP endpoint allowed in either process is the selected loopback port.
use serde_json::{json, Value};
use std::net::{Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use vaultos_client::Client;
use vaultos_core::{KdfParams, SecretString, Store};
use vaultos_sync::Sync;

const PASSWORD: &str = "synthetic-notification-test";

struct Running {
    child: Child,
    owner: Client,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.owner.owner("POST", "/shutdown", None);
        let end = Instant::now() + Duration::from_secs(5);
        while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(25));
        }
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

impl Running {
    fn start(home: &Path, nudge: &str) -> Self {
        let data = home.join("data");
        let child = Command::new(env!("CARGO_BIN_EXE_vaultosd"))
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home)
            .env("XDG_DATA_HOME", home)
            .env("XDG_CACHE_HOME", home)
            .env("XDG_RUNTIME_DIR", home)
            .env("XDG_STATE_HOME", home)
            .env("VAULTOS_DATA_DIR", &data)
            .env("VAULTOS_SYNC_REPO", home.join("repo"))
            .env("VAULTOS_SYNC_NUDGE", nudge)
            .env("GIT_ALLOW_PROTOCOL", "file")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start synthetic daemon");
        let running = Self {
            child,
            owner: Client::with_token(data, None),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while running.owner.live(Duration::from_millis(200)).is_none() {
            assert!(Instant::now() < deadline, "synthetic daemon did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        running
            .owner
            .owner("POST", "/unlock", Some(&json!({"password": PASSWORD})))
            .expect("unlock");
        running
    }

    fn status(&self) -> Value {
        self.owner.owner("GET", "/status", None).expect("status")["sync"].take()
    }

    fn wait_for_round(&self, previous: &Value, timeout: u64) -> Value {
        let deadline = Instant::now() + Duration::from_secs(timeout);
        loop {
            let s = self.status();
            assert_ne!(s["halted"], true, "unexpected autosync refusal");
            if s["state"] == "OK" && &s["lastSyncAt"] != previous {
                return s;
            }
            assert!(
                Instant::now() < deadline,
                "the expected sync round never arrived"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn push(&self, name: &str) {
        self.owner
            .owner(
                "POST",
                "/human/admin",
                Some(&json!({
                    "password": PASSWORD, "command": {"set":{
                        "project": "Example", "key": name, "value":"synthetic-only", "edit": false
                    }}
                })),
            )
            .expect("write synthetic item");
        let sent = self.owner.owner("POST", "/sync", None).expect("sync");
        assert_eq!(sent["ok"], true);
        assert_eq!(sent["sent"], 1);
    }
}

fn setup(root: &Path, label: &str, remote: &Path) -> (PathBuf, Store, Sync, Value) {
    let home = root.join(label);
    let data = home.join("data");
    let mut store = Store::new(&data).expect("store");
    store
        .create(&SecretString::new(PASSWORD), None, KdfParams::FLOOR)
        .expect("vault");
    let sync = Sync::new(&data, &home.join("repo"));
    let setup = sync
        .setup(&mut store, remote.to_str().expect("path"), label)
        .expect("setup");
    (home, store, sync, setup["identity"].clone())
}

#[test]
fn a_verified_push_prompts_only_a_pull_and_a_missed_signal_falls_back_to_polling() {
    let root = tempfile::tempdir().expect("test directory");
    let remote = root.path().join("remote.git");
    assert!(Command::new("git")
        .args(["init", "--bare", "--quiet", "-b", "main"])
        .arg(&remote)
        .env("HOME", root.path())
        .env("GIT_ALLOW_PROTOCOL", "file")
        .status()
        .expect("init bare repo")
        .success());
    let (primary, mut a, sa, ia) = setup(root.path(), "primary", &remote);
    assert_eq!(sa.push_remote(&a, None).expect("start")["delivered"], true);
    let (server, mut b, sb, ib) = setup(root.path(), "server", &remote);
    sb.approve(
        &mut b,
        ia["id"].as_str().expect("id"),
        ia["code"].as_str().expect("code"),
    )
    .expect("pin owner");
    assert_eq!(sb.push_remote(&b, None).expect("submit")["pending"], true);
    sa.fetch().expect("fetch request");
    sa.approve(
        &mut a,
        ib["id"].as_str().expect("id"),
        ib["code"].as_str().expect("code"),
    )
    .expect("approve");
    assert_eq!(sa.push_remote(&a, None).expect("admit")["delivered"], true);
    sb.pull_remote(&mut b, false).expect("verify admission");
    b.update_settings(
        serde_json::Map::from_iter([("autoSync".into(), json!({"enabled":true}))]),
        "human",
    )
    .expect("enable synthetic autosync");
    drop(a);
    drop(b);

    let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("loopback")
        .local_addr()
        .expect("address");
    let receiver = Running::start(&server, &port.to_string());
    let first = receiver.wait_for_round(&Value::Null, 15);
    assert_eq!(first["intervalSeconds"], 30);
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback sender");
    for bad in [&[][..], &[0], &[1, 2], &[1; 1024]] {
        socket.send_to(bad, port).expect("bad frame");
    }
    std::thread::sleep(Duration::from_millis(400));
    let after_bad = receiver.status();
    assert_eq!(after_bad["lastAttemptAt"], first["lastAttemptAt"]);
    assert_eq!(after_bad["running"], false);
    let sender = Running::start(&primary, &port.to_string());
    let started = Instant::now();
    sender.push("IMMEDIATE");
    let received = receiver.wait_for_round(&first["lastSyncAt"], 10);
    assert!(started.elapsed() < Duration::from_secs(15));
    assert_eq!(received["received"]["added"], 1);
    assert_eq!(received["sent"], 0);
    assert_eq!(
        sa.git.head(),
        sb.git.head(),
        "notification must not push a reply"
    );
    drop(sender);

    // A burst of valid signals causes at most one further pull in the
    // following five seconds.
    for _ in 0..8 {
        socket.send_to(&[1], port).expect("notification");
    }
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(receiver.status()["lastSyncAt"], received["lastSyncAt"]);
    let coalesced = receiver.wait_for_round(&received["lastSyncAt"], 10);
    assert_eq!(coalesced["received"]["added"], 0);
    assert_eq!(sa.git.head(), sb.git.head());

    // No outgoing UDP on this push. A normal interval still fetches the
    // change, and receiving an earlier nudge did not postpone that poll.
    let sender = Running::start(&primary, "off");
    sender.push("POLL");
    let poll = receiver.wait_for_round(&coalesced["lastSyncAt"], 40);
    assert!(
        started.elapsed() >= Duration::from_secs(24),
        "unexpected early round"
    );
    assert_eq!(poll["received"]["added"], 1);
    drop(sender);

    // Anyone able to send the one-byte nudge could also send it when the
    // remote has been tampered with. The normal signed pull must still halt.
    let checkout = primary.join("repo");
    let git = |args: &[&str]| {
        let status = Command::new("git")
            .current_dir(&checkout)
            .env("HOME", &primary)
            .env("GIT_ALLOW_PROTOCOL", "file")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .status()
            .expect("git");
        assert!(status.success());
    };
    git(&["pull", "-q", "--ff-only", "origin", "main"]);
    let rel = format!("records/{}.age", "0".repeat(64));
    std::fs::write(checkout.join(&rel), b"unsigned").expect("unsigned file");
    git(&["add", "--", &rel]);
    git(&["commit", "-qm", "synthetic unsigned record"]);
    git(&["push", "-q", "origin", "HEAD:main"]);
    socket.send_to(&[1], port).expect("notification");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let s = receiver.status();
        if s["halted"] == true {
            assert_eq!(s["state"], "SIGNATURE_INVALID");
            assert_eq!(s["lastSyncAt"], poll["lastSyncAt"]);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "invalid data did not halt autosync"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(sa.git.head(), sb.git.head(), "no push after rejection");
    drop(receiver);
    let mut verified = Store::new(server.join("data")).expect("synthetic store");
    verified
        .unlock(&SecretString::new(PASSWORD), None)
        .expect("open test store");
    for key in ["IMMEDIATE", "POLL"] {
        assert!(verified.find_item("Example", key).expect("find").is_some());
    }
}
