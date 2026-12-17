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
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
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

    fn wait_for(&self, timeout: u64, done: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + Duration::from_secs(timeout);
        loop {
            let s = self.status();
            assert_ne!(s["halted"], true, "unexpected autosync refusal");
            if s["running"] == false && done(&s) {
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
    for (k, v) in [
        ("user.name", "VaultOS Sync"),
        ("user.email", "sync@vaultos.local"),
    ] {
        assert!(Command::new("git")
            .current_dir(sync.repo())
            .args(["config", k, v])
            .status()
            .expect("git config")
            .success());
    }
    (home, store, sync, setup["identity"].clone())
}

fn paired(root: &Path) -> [(PathBuf, Store, Sync); 2] {
    let remote = root.join("remote.git");
    assert!(Command::new("git")
        .args(["init", "--bare", "--quiet", "-b", "main"])
        .arg(&remote)
        .env("HOME", root)
        .env("GIT_ALLOW_PROTOCOL", "file")
        .status()
        .expect("init bare repo")
        .success());
    let (primary, mut a, sa, ia) = setup(root, "primary", &remote);
    assert_eq!(
        sa.push_remote(&mut a, None).expect("start")["delivered"],
        true
    );
    let (server, mut b, sb, ib) = setup(root, "server", &remote);
    sb.approve(
        &mut b,
        ia["id"].as_str().expect("id"),
        ia["code"].as_str().expect("code"),
    )
    .expect("pin owner");
    assert_eq!(
        sb.push_remote(&mut b, None).expect("submit")["pending"],
        true
    );
    sa.fetch().expect("fetch request");
    sa.approve(
        &mut a,
        ib["id"].as_str().expect("id"),
        ib["code"].as_str().expect("code"),
    )
    .expect("approve");
    assert_eq!(
        sa.push_remote(&mut a, None).expect("admit")["delivered"],
        true
    );
    sb.pull_remote(&mut b, false).expect("verify admission");
    b.update_settings(
        serde_json::Map::from_iter([("autoSync".into(), json!({"enabled":true}))]),
        "human",
    )
    .expect("enable synthetic autosync");
    [(primary, a, sa), (server, b, sb)]
}

#[test]
fn autosync_halts_after_viewing_a_conflict_until_the_owner_decides() {
    let root = tempfile::tempdir().expect("test directory");
    let [(_, mut a, sa), (server, mut b, sb)] = paired(root.path());
    let put = |store: &mut Store, value: &str| {
        store
            .set_item(
                "Example",
                &vaultos_core::Fields {
                    key: "KEY".into(),
                    value: Some(SecretString::new(value)),
                    ..Default::default()
                },
                "human",
            )
            .expect("write");
    };
    a.create_project("Example", "human").expect("project");
    put(&mut a, "base");
    sa.push_remote(&mut a, None).expect("publish base");
    sb.pull_remote(&mut b, false).expect("shared base");
    put(&mut b, "server edit");
    put(&mut a, "primary edit");
    sa.push_remote(&mut a, None).expect("publish edit");
    let review = sb.conflicts(&mut b).expect("view");
    assert_eq!(review.conflicts.len(), 1);
    drop(b);

    let receiver = Running::start(&server, "off");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status = receiver.status();
        if status["halted"] == true {
            assert_eq!(status["state"], "CONFLICTS_PENDING");
            assert_eq!(status["conflicts"], 1);
            break;
        }
        assert!(Instant::now() < deadline, "autosync did not halt");
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(receiver);
    sa.pull_remote(&mut a, false).expect("check peer");
    let value = |store: &mut Store| store.reveal("Example", "KEY", "human").expect("read").value;
    assert!(value(&mut a).expose() == "primary edit");
    let mut b = Store::new(server.join("data")).expect("store");
    b.unlock(&SecretString::new(PASSWORD), None)
        .expect("unlock");
    assert!(value(&mut b).expose() == "server edit");
    let review = sb.conflicts(&mut b).expect("refresh");
    let choice = vaultos_sync::ConflictChoice {
        id: review.conflicts[0].id.clone(),
        choice: vaultos_sync::Choice::Local,
    };
    let result = sb
        .resolve_conflicts(&mut b, &review.digest, &[choice])
        .expect("resolve");
    assert!(matches!(
        result,
        vaultos_sync::Resolution::Saved {
            delivered: true,
            ..
        }
    ));
    sa.pull_remote(&mut a, false)
        .expect("peer receives decision");
    assert!(value(&mut a).expose() == "server edit");
}

#[test]
fn a_nudge_cannot_hide_an_undelivered_push() {
    let root = tempfile::tempdir().expect("test directory");
    let [(_, mut a, sa), (server, mut b, sb)] = paired(root.path());
    // Fetches still work, but the first automatic push cannot reach its destination.
    assert!(Command::new("git")
        .current_dir(sb.repo())
        .args(["remote", "set-url", "--push", "origin"])
        .arg(root.path().join("missing.git"))
        .status()
        .expect("set synthetic push URL")
        .success());
    let put = |store: &mut Store, project: &str| {
        store.create_project(project, "human").expect("project");
        store
            .set_item(
                project,
                &vaultos_core::Fields {
                    key: "EXAMPLE".into(),
                    value: Some(vaultos_core::SecretString::new("synthetic-only")),
                    ..Default::default()
                },
                "human",
            )
            .expect("record");
    };
    put(&mut b, "Unsent");
    drop(b);
    let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("loopback")
        .local_addr()
        .expect("address");
    let receiver = Running::start(&server, &port.to_string());
    let failed = receiver.wait_for(15, |s| s["state"] == "PUSH_NOT_DELIVERED");
    assert!(failed["error"].is_string());
    assert!(failed["lastSyncAt"].is_null());
    assert_eq!(failed["sent"], 1);
    put(&mut a, "Incoming");
    assert_eq!(
        sa.push_remote(&mut a, None).expect("incoming push")["delivered"],
        true
    );
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("sender");
    socket.send_to(&[1], port).expect("nudge");
    let received = receiver.wait_for(10, |s| s["received"]["added"] == 1);
    for field in ["state", "error", "lastSyncAt", "lastAttemptAt", "sent"] {
        assert_eq!(received[field], failed[field], "{field}");
    }
    let divergence = sb.git.divergence().expect("divergence");
    assert_eq!(divergence.behind, 0);
    assert_eq!(divergence.ahead, 0);
    drop(receiver);
    let mut b_after = Store::new(server.join("data")).expect("b store");
    b_after
        .unlock(&SecretString::new(PASSWORD), None)
        .expect("unlock b");
    assert!(b_after
        .find_item("Unsent", "EXAMPLE")
        .expect("find unsent")
        .is_some());
    assert_eq!(
        sb.status(&mut b_after).expect("status")["outgoing"],
        1,
        "unsent edit stays queued for regeneration on the next push"
    );
}

#[test]
fn a_verified_push_prompts_only_a_pull_and_a_missed_signal_falls_back_to_polling() {
    let root = tempfile::tempdir().expect("test directory");
    let [(primary, a, sa), (server, b, sb)] = paired(root.path());
    drop(a);
    drop(b);

    let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("loopback")
        .local_addr()
        .expect("address");
    let receiver = Running::start(&server, &port.to_string());
    let first = receiver.wait_for(15, |s| s["state"] == "OK");
    assert_eq!(first["intervalSeconds"], 30);
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback sender");
    // A pull-only round no longer updates the last full attempt timestamp.
    // Observe fetches directly in the disposable checkout instead.
    let fetch_head = sb.repo().join(".git/FETCH_HEAD");
    std::fs::remove_file(&fetch_head).expect("clear previous fetch");
    for bad in [&[][..], &[0], &[1, 2], &[1; 1024]] {
        socket.send_to(bad, port).expect("bad frame");
    }
    std::thread::sleep(Duration::from_millis(400));
    let after_bad = receiver.status();
    assert!(!fetch_head.exists());
    assert_eq!(after_bad["running"], false);
    let sender = Running::start(&primary, &port.to_string());
    let started = Instant::now();
    sender.push("IMMEDIATE");
    let received = receiver.wait_for(10, |s| s["received"]["added"] == 1);
    assert!(fetch_head.exists());
    assert!(started.elapsed() < Duration::from_secs(15));
    assert_eq!(received["lastSyncAt"], first["lastSyncAt"]);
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
    assert_eq!(receiver.status()["received"], received["received"]);
    let coalesced = receiver.wait_for(10, |s| s["received"]["added"] == 0);
    assert_eq!(coalesced["lastSyncAt"], first["lastSyncAt"]);
    assert_eq!(sa.git.head(), sb.git.head());

    // No outgoing UDP on this push. A normal interval still fetches the
    // change, and receiving an earlier nudge did not postpone that poll.
    let sender = Running::start(&primary, "off");
    sender.push("POLL");
    let poll = receiver.wait_for(40, |s| s["lastSyncAt"] != first["lastSyncAt"]);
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
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .status()
            .expect("git");
        assert!(status.success());
    };
    let head_before_tamper = sb.git.head();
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
    let error = receiver
        .owner
        .owner("POST", "/remote/available", None)
        .expect_err("cannot request while halted");
    assert_eq!(error.status, Some(503));
    assert_eq!(
        sb.git.head(),
        head_before_tamper,
        "verify-before-move must leave HEAD untouched on rejection"
    );
    assert_eq!(
        sa.git.head(),
        sb.git.remote_head(),
        "no push after rejection"
    );
    drop(receiver);
    let mut verified = Store::new(server.join("data")).expect("synthetic store");
    verified
        .unlock(&SecretString::new(PASSWORD), None)
        .expect("open test store");
    for key in ["IMMEDIATE", "POLL"] {
        assert!(verified.find_item("Example", key).expect("find").is_some());
    }
}

/// The host can retain a rejected push and later use it as a merge parent.
/// Neither a manual pull nor a pull-only nudge may let that erase a newer
/// restriction, even though the merge contains the exact prepared commit.
fn replay_after_restriction(nudged: bool) {
    let root = tempfile::tempdir().expect("test directory");
    let remote = root.path().join("remote.git");
    let [(_, mut a, sa), (home, mut b, sb)] = paired(root.path());
    let owner = sa.identity(&a).expect("owner");
    let other = sb.identity(&b).expect("second owner");
    let other_id = other["id"].as_str().expect("id");
    sa.set_role(&mut a, other_id, vaultos_sync::Role::Owner)
        .expect("promote second owner");
    let (_, mut c, sc, server) = setup(root.path(), "excluded", &remote);
    sc.approve(
        &mut c,
        owner["id"].as_str().expect("id"),
        owner["code"].as_str().expect("code"),
    )
    .expect("pin sponsor");
    sc.push_remote(&mut c, None).expect("submit");
    let server_id = server["id"].as_str().expect("id");
    sa.approve(&mut a, server_id, server["code"].as_str().expect("code"))
        .expect("admit server");
    sa.push_remote(&mut a, None).expect("publish admission");
    a.create_project("Work", "human").expect("project");
    sa.push_remote(&mut a, None).expect("publish open project");
    sb.pull_remote(&mut b, false).expect("pull open project");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(sb.repo())
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
            ])
            .args(args)
            .output()
            .expect("git");
        assert!(out.status.success(), "synthetic Git command failed");
        String::from_utf8(out.stdout)
            .expect("git output")
            .trim()
            .to_owned()
    };
    git(&["config", "remote.origin.receivepack", "false"]);
    let failed = sb
        .set_role(&mut b, server_id, vaultos_sync::Role::Owner)
        .expect("rejected proposal");
    assert_eq!(failed["code"], "PUSH_REJECTED");
    let proposal = failed["sourceCommit"].as_str().expect("prepared commit");
    let mut manual = Some(b);
    let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("loopback")
        .local_addr()
        .expect("address");
    let receiver = nudged.then(|| {
        drop(manual.take());
        let running = Running::start(&home, &port.to_string());
        running.wait_for(15, |s| s["state"] == "PUSH_NOT_DELIVERED");
        running
    });
    git(&["config", "--unset", "remote.origin.receivepack"]);
    let owners = [
        owner["id"].as_str().expect("id").to_owned(),
        other_id.into(),
    ];
    assert_eq!(
        sa.scope_set(&mut a, "Work", &owners).expect("restrict")["delivered"],
        true
    );
    let restricted = sa.git.head().expect("restricted commit");
    if let Some(running) = &receiver {
        let before = running.status();
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("sender")
            .send_to(&[1], port)
            .expect("nudge");
        let after = running.wait_for(10, |_| sb.git.head().as_ref() == Some(&restricted));
        assert_eq!(after["lastAttemptAt"], before["lastAttemptAt"]);
    } else {
        sb.pull_remote(manual.as_mut().expect("manual owner"), false)
            .expect("pin restriction");
    }
    let index = || -> Value {
        serde_json::from_slice(
            &std::fs::read(home.join("data").join(vaultos_sync::INDEX_FILE)).expect("read index"),
        )
        .expect("index")
    };
    let pinned = index();
    let scopes = pinned["scopes"].as_object().expect("pinned scope");
    assert_eq!(scopes.len(), 1);
    let mut owners = owners;
    owners.sort();
    assert_eq!(
        scopes.values().next().expect("Work")["devices"]["only"],
        json!(owners)
    );

    // Construct a fast-forward merge in the disposable bare repository.
    let merge = git(&[
        "commit-tree",
        &format!("{proposal}^{{tree}}"),
        "-p",
        &restricted,
        "-p",
        proposal,
        "-m",
        "replay old tree",
    ]);
    git(&[
        "push",
        "--quiet",
        remote.to_str().expect("path"),
        &format!("{merge}:refs/heads/main"),
    ]);
    if let Some(running) = receiver {
        let refusal = running
            .owner
            .owner("POST", "/sync", None)
            .expect("full round");
        assert_eq!(refusal["state"], "SIGNATURE_INVALID");
        assert_eq!(refusal["halted"], true);
        assert!(refusal["error"]
            .as_str()
            .expect("reason")
            .contains("ROLLBACK"));
    } else {
        let store = manual.as_mut().expect("manual owner");
        let refusal = sb.pull_remote(store, false).expect_err("refuse rollback");
        assert_eq!(refusal.code, "SIGNATURE_INVALID");
        assert!(refusal.message.contains("ROLLBACK"));
    }
    let after = index();
    for key in ["authority", "scopes", "seenManifests"] {
        assert_eq!(after[key], pinned[key], "{key}");
    }
}

#[test]
fn a_late_merge_cannot_erase_a_restriction_pinned_by_a_manual_pull() {
    replay_after_restriction(false);
}

#[test]
fn a_full_round_rejects_a_late_merge_after_a_nudge_pins_a_restriction() {
    replay_after_restriction(true);
}

#[test]
fn autosync_keeps_a_discarded_removal_visible_across_successful_rounds() {
    let root = tempfile::tempdir().expect("test directory");
    let remote = root.path().join("remote.git");
    let missing = root.path().join("unreachable.git");
    let [(owner_home, mut owner, so), (_, mut peer, sp)] = paired(root.path());
    let peer_id = sp.identity(&peer).expect("peer")["id"]
        .as_str()
        .expect("id")
        .to_owned();
    owner
        .update_settings(
            serde_json::Map::from_iter([("autoSync".into(), json!({"enabled": true}))]),
            "human",
        )
        .expect("enable autosync");
    let git = |args: &[&str]| {
        assert!(Command::new("git")
            .current_dir(so.repo())
            .args(args)
            .status()
            .expect("git")
            .success());
    };
    git(&[
        "remote",
        "set-url",
        "origin",
        missing.to_str().expect("missing"),
    ]);
    let offline = so
        .untrust_remote(&mut owner, &peer_id)
        .expect("offline removal");
    assert_eq!(offline["removed"], false, "{offline}");
    assert_eq!(offline["pending"], true, "{offline}");
    git(&[
        "remote",
        "set-url",
        "origin",
        remote.to_str().expect("remote"),
    ]);
    peer.create_project("Competing", "human").expect("project");
    peer.set_item(
        "Competing",
        &vaultos_core::Fields {
            key: "EXAMPLE".into(),
            value: Some(vaultos_core::SecretString::new("synthetic-only")),
            ..Default::default()
        },
        "human",
    )
    .expect("item");
    assert_eq!(
        sp.push_remote(&mut peer, None).expect("peer push")["delivered"],
        true
    );
    drop(owner);
    let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("loopback")
        .local_addr()
        .expect("address");
    let running = Running::start(&owner_home, &port.to_string());
    // Automatic round observes the competing push and discards the pending removal.
    let first = running.wait_for(15, |s| s["state"] == "REMOTE_CHANGED");
    assert_eq!(first["discardedChanges"][0]["kind"], "remove", "{first}");
    assert_eq!(first["discardedChanges"][0]["id"], peer_id, "{first}");
    // A subsequent regular sync round succeeds on data, but keeps CONTROL_DISCARDED visible.
    let second = running.owner.owner("POST", "/sync", None).expect("round 2");
    assert_eq!(second["state"], "CONTROL_DISCARDED", "{second}");
    assert_eq!(second["discardedChanges"][0]["kind"], "remove");
    assert_eq!(second["discardedChanges"][0]["id"], peer_id);
    let status = running.status();
    assert_eq!(status["state"], "CONTROL_DISCARDED", "{status}");
    assert_eq!(status["discardedChanges"][0]["id"], peer_id);
    drop(running);
    let mut reopened = Store::new(owner_home.join("data")).expect("reopen");
    reopened
        .unlock(&SecretString::new(PASSWORD), None)
        .expect("unlock");
    let (_, entries) = reopened.verify_audit().expect("audit");
    assert!(entries
        .iter()
        .any(|e| e.action == "sync_discard" && e.detail.contains(&peer_id)));
    assert!(!entries.iter().any(|e| e.action == "sync_untrust"));
}

#[path = "sync_nudge/remote.rs"]
mod remote;
