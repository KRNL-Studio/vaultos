//! A broken optional stream must neither stall vault delivery nor look current.
use super::*;

#[test]
fn peer_checkout_damage_cannot_block_fast_forward_or_rebase() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut peer) = pair(root.path());
    peer.audit("SEED");
    peer.push();
    owner.pull();
    for kind in ["HEADER", "ORPHAN", "CHANGED", "MISSING"] {
        if matches!(kind, "CHANGED" | "MISSING") {
            owner.audit(kind);
            let _pending = owner
                .sync
                .stage_push(&owner.store, None)
                .expect("local commit");
            assert!(owner.sync.git.divergence().expect("ahead").ahead > 0);
        }
        tests::set(&mut peer.store, kind, "synthetic");
        peer.audit(kind);
        peer.push();
        match kind {
            "HEADER" => fs::write(owner.head_path(&peer), b"").expect("empty checkpoint"),
            "ORPHAN" => {
                let file = peer.newest(&peer);
                let path = owner
                    .sync
                    .dir("audit")
                    .join(file.file_name().expect("name"));
                assert!(!path.exists());
                fs::write(path, b"interrupted").expect("orphan");
            }
            "CHANGED" => fs::write(owner.newest(&peer), b"changed").expect("alter"),
            _ => fs::remove_file(owner.newest(&peer)).expect("delete"),
        }
        owner.pull();
        assert!(owner
            .store
            .find_item("Example", kind)
            .expect("lookup")
            .is_some());
        assert!(owner.page(&Query::default()).verified);
        owner.push();
        peer.pull();
    }
}

#[test]
fn folder_crash_before_the_checkpoint_regenerates_the_unclaimed_slot() {
    let root = tempfile::tempdir().expect("home");
    let repo = root.path().join("folder");
    let (store, sync, identity) = tests::device(root.path(), "owner", &repo, "Owner");
    let mut peer = Peer {
        store,
        sync,
        id: str_of(&identity, "id").into(),
        code: String::new(),
    };
    peer.audit("BEFORE");
    peer.sync.push_local(&peer.store).expect("first push");
    let head = peer.head_path(&peer);
    let state = peer.store.data_dir().join(activity::STATE_FILE);
    let prior = fs::read(&head).expect("old header");
    let pin = fs::read(&state).expect("old pin");
    peer.audit("WAITING");
    peer.sync.push_local(&peer.store).expect("new segment");
    let orphan = peer.newest(&peer);
    let cipher = fs::read(&orphan).expect("unclaimed");
    fs::write(&head, prior).expect("stop before header");
    fs::write(state, pin).expect("stop before pin");
    peer.audit("AFTER");
    assert!(peer
        .sync
        .push_local(&peer.store)
        .expect("retry")
        .activity_warning
        .is_none());
    let fresh = fs::read(orphan).expect("replacement");
    assert_ne!(fresh, cipher);
    let bytes = age::decrypt(&peer.age(), &fresh).expect("decrypt");
    let signed: SignedBatch = serde_json::from_slice(&bytes).expect("signed");
    assert_eq!(signed.batch.events.len(), 2);
    assert!(signed.verify(peer.store.activity_key().expect("key")));
}

fn report(reader: &Peer, device: &Peer) -> Value {
    let signed = read_json(&reader.sync.rel(&device.heartbeat()), MAX_SMALL).expect("heartbeat");
    let keys = device.sync.keys(&device.store).expect("keys");
    assert!(verify_signed(
        &keys.signing_public(),
        HEARTBEAT_CONTEXT,
        &signed["beat"],
        str_of(&signed, "signature")
    ));
    signed["beat"]["activity"].clone()
}

#[test]
fn heartbeat_reports_an_unlocked_broken_log_even_without_secret_pushes() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    server.audit("DELIVERED");
    server.push();
    owner.pull();
    let path = server.store.data_dir().join(vaultos_core::audit::FILE);
    let original = fs::read(&path).expect("log");
    let mut changed = original.clone();
    changed[0] = b'!';
    fs::write(&path, changed).expect("alter without closing the store");
    server.change_heartbeat("at", json!("2000-01-01T00:00:00Z"));
    server.poll();
    owner.pull();
    assert_eq!(report(&owner, &server)["failed"], true);
    assert!(owner
        .history_problem(&server)
        .message
        .contains("could not verify"));
    fs::write(path, original).expect("repair");
    server.audit("RECOVERED");
    server.push();
    owner.pull();
    assert_eq!(report(&owner, &server)["failed"], false);
    assert!(owner.page(&Query::default()).complete);
}

#[test]
fn a_server_recovers_a_damaged_pin_and_a_lost_commit_without_changing_ciphertexts() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    server.audit("FIRST");
    server.push();
    owner.pull();
    let state = server.store.data_dir().join(activity::STATE_FILE);
    fs::write(&state, b"corrupted").expect("damage server pin");
    server.audit("AFTER_PIN");
    server.push();
    owner.pull();
    assert!(owner
        .page(&Query::default())
        .entries
        .iter()
        .any(|e| e.keys == ["AFTER_PIN"]));
    let previous = server.sync.git.head().expect("previous");
    server.audit("UNPUSHED");
    let _pending = server
        .sync
        .stage_push(&server.store, None)
        .expect("local commit");
    let cipher = fs::read(server.newest(&server)).expect("unpushed segment");
    server.git(&["reset", "--hard", "--quiet", &previous]);
    server.audit("AFTER_LOSS");
    server.push();
    owner.pull();
    let page = owner.page(&Query::default());
    for key in ["UNPUSHED", "AFTER_LOSS"] {
        assert!(page.entries.iter().any(|e| e.keys == [key]), "{page:?}");
    }
    assert!(owner
        .sync
        .dir("audit")
        .read_dir()
        .expect("audit")
        .flatten()
        .any(|f| fs::read(f.path()).is_ok_and(|data| data == cipher)));
    server.push();
    owner.pull();
    assert!(owner.page(&Query::default()).complete);
}

#[test]
fn a_git_only_rollback_is_reported_then_repaired_from_the_pinned_commit() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    let base = server.sync.git.head().expect("base");
    let heartbeat = owner.sync.rel(&server.heartbeat());
    let original_beat = fs::read(&heartbeat).expect("old heartbeat");
    server.audit("DELIVERED");
    server.push();
    owner.pull();
    let live_beat = fs::read(&heartbeat).expect("new heartbeat");
    fs::write(&heartbeat, original_beat).expect("replay signed heartbeat");
    assert!(owner
        .history_problem(&server)
        .message
        .contains("rolled back"));
    fs::write(heartbeat, live_beat).expect("restore");
    let expected = fs::read(owner.newest(&server)).expect("received");
    // A remote writer changes only the optional tree, retaining the
    // latest signed heartbeat and every mandatory sync file.
    server.git(&[
        "restore",
        "--source",
        &base,
        "--staged",
        "--worktree",
        "--",
        "audit",
    ]);
    server.git(&["commit", "--quiet", "-m", "old activity tree"]);
    assert!(server.sync.git.push().ok);
    owner.pull();
    assert!(!owner.page(&Query::default()).verified);
    server.change_heartbeat("at", json!("2000-01-01T00:00:00Z"));
    server.poll();
    owner.pull();
    assert_eq!(fs::read(owner.newest(&server)).expect("restored"), expected);
    assert_eq!(report(&owner, &server)["failed"], true);
    server.push();
    owner.pull();
    assert!(owner.page(&Query::default()).complete);
}

#[test]
fn normal_automatic_writes_batch_and_expose_the_true_pending_watermark() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    let initial = server.audit_head(&server);
    for key in ["FIRST", "SECOND", "THIRD"] {
        server.audit(key);
        tests::set(&mut server.store, key, "synthetic");
        server.poll();
        owner.pull();
        assert!(owner
            .store
            .find_item("Example", key)
            .expect("lookup")
            .is_some());
        assert_eq!(owner.audit_head(&server), initial);
        let beat = report(&owner, &server);
        assert_eq!(
            beat["latest"],
            server.store.activity_head().expect("true tail").seq
        );
        assert_eq!(beat["revision"], initial["head"]["revision"]);
        assert_eq!(beat["failed"], false);
        let page = owner.page(&Query::default());
        let source = page
            .devices
            .iter()
            .find(|d| d.id == server.id)
            .expect("server");
        assert!(
            source.awaiting && source.problems.is_empty() && !page.complete,
            "{source:?}"
        );
    }
    server.change_heartbeat("at", json!("2000-01-01T00:00:00Z"));
    server.poll();
    owner.pull();
    let h = owner.audit_head(&server);
    assert_eq!(
        h["head"]["parts"].as_array().expect("parts").len(),
        initial["head"]["parts"].as_array().expect("parts").len() + 1
    );
    let page = owner.page(&Query::default());
    assert!(page.complete, "{:?}", page.devices);
    assert_eq!(
        page.entries
            .iter()
            .filter(|e| e.device_id == server.id && e.action == "reveal")
            .count(),
        3
    );
}

#[test]
fn a_round_limit_cannot_make_an_unsent_tail_look_verified() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    // Nine disjoint public ranges force the same eight-segment cutoff
    // as a large log, without thousands of slow debug signatures.
    for _ in 0..9 {
        server.audit("PUBLIC");
        server.store.set_activity_sharing(false).expect("pause");
        server.audit("HIDDEN");
        server.store.set_activity_sharing(true).expect("resume");
    }
    server.audit("TAIL");
    server.push();
    owner.pull();
    let beat = report(&owner, &server);
    let latest = server.store.activity_head().expect("latest").seq;
    assert_eq!(beat["latest"], latest);
    assert!(
        owner.audit_head(&server)["head"]["through"]["seq"]
            .as_u64()
            .expect("through")
            < latest
    );
    let page = owner.page(&Query::default());
    assert!(!page.verified && !page.complete);
    let source = page
        .devices
        .iter()
        .find(|s| s.id == server.id)
        .expect("server");
    assert!(source.awaiting && source.problems.is_empty(), "{source:?}");
    server.push();
    owner.pull();
    let page = owner.page(&Query::default());
    assert!(page.verified, "{:?}", page.devices);
    assert!(page.entries.iter().any(|r| r.keys == ["TAIL"]));
    assert_eq!(
        page.entries.iter().filter(|r| r.keys == ["PUBLIC"]).count(),
        9
    );
    assert!(!page.entries.iter().any(|r| r.keys == ["HIDDEN"]));
}

#[test]
fn removed_history_cannot_silently_disappear_with_the_receipt_file() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    server.audit("KEEP");
    server.push();
    owner.pull();
    owner
        .sync
        .untrust_remote(&mut owner.store, &server.id)
        .expect("remove");
    assert!(owner.index().activity_archive_expected);
    assert!(owner
        .page(&Query::default())
        .entries
        .iter()
        .any(|r| r.removed && r.keys == ["KEEP"]));
    fs::remove_file(owner.store.data_dir().join(activity::STATE_FILE)).expect("lost archive");
    for _ in 0..2 {
        let page = owner.page(&Query::default());
        assert!(!page.complete && !page.verified);
        assert!(page.devices[0]
            .problems
            .iter()
            .any(|p| p.message.contains("archive was lost")));
        owner.pull();
        owner.push();
    }
}

#[test]
fn an_active_pull_defers_verification_instead_of_reading_a_mixed_checkout() {
    let root = tempfile::tempdir().expect("home");
    let (owner, server) = pair(root.path());
    let hold = owner.sync.hold();
    let file = owner.head_path(&server);
    let bytes = fs::read(&file).expect("checkpoint");
    fs::write(&file, b"").expect("in progress");
    let page = owner.page(&Query::default());
    assert!(!page.complete && page.devices[0].awaiting);
    assert!(page.devices.iter().all(|d| d.problems.is_empty()));
    fs::write(file, bytes).expect("installed");
    drop(hold);
    assert!(owner.page(&Query::default()).verified);
}

#[test]
fn an_admitted_owner_rejects_backdated_new_ranges_and_expiries() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    server.audit("BEFORE");
    server.push();
    owner.pull();
    let original = server.audit_head(&server);
    let previous = original["head"]["through"]["seq"].as_u64().expect("seq");
    let before = original["head"]["parts"][0]["authority"].clone();
    let mut later = Peer::new(root.path(), "Later");
    later.request(&owner);
    owner.pull();
    owner
        .sync
        .approve_role(&mut owner.store, &later.id, &later.code, Role::Owner)
        .expect("owner");
    owner.push();
    later.pull();
    server.pull();
    server.audit("AFTER");
    server.push();
    later
        .sync
        .fetch_and_prepare(&later.store)
        .expect("fetch without accepting");
    let current = later.audit_head(&server);
    let keys = server.sync.keys(&server.store).expect("keys");
    let live = current["head"]["parts"]
        .as_array()
        .expect("parts")
        .last()
        .expect("range")["authority"]
        .clone();
    assert_ne!(before, live);
    for expiry in [false, true] {
        let mut forged = current.clone();
        let h = &mut forged["head"];
        if expiry {
            let end = previous + 1;
            h["expired"] = json!({"through":end,"authority":before});
            h["parts"] = Value::Array(
                (1..=activity::RETAIN as u64)
                    .map(|n| {
                        json!({
                            "first":end+n,"last":end+n,"digest":"a".repeat(64),"authority":live
                        })
                    })
                    .collect(),
            );
            h["through"]["seq"] = json!(end + activity::RETAIN as u64);
        } else {
            h["parts"]
                .as_array_mut()
                .expect("parts")
                .last_mut()
                .expect("newest")["authority"] = before.clone();
        }
        forged["signature"] = json!(keys.sign(b"vaultos/v4/sync-audit-head/1\0", h));
        write_json(&later.head_path(&server), &forged).expect("signed with a stale audience");
        let plan = later
            .sync
            .pull(&mut later.store, true, false)
            .expect("secrets still merge");
        assert!(
            plan.activity_warnings
                .iter()
                .any(|p| p.message.contains("membership")),
            "{:?}",
            plan.activity_warnings
        );
        assert!(later
            .history_problem(&server)
            .message
            .contains("membership"));
    }
    write_json(&later.head_path(&server), &current).expect("repair");
    later.pull();
    let page = later.page(&Query::default());
    assert!(page.entries.iter().any(|e| e.keys == ["AFTER"]));
    assert!(!page.entries.iter().any(|e| e.keys == ["BEFORE"]));
}

#[test]
fn delayed_delivery_does_not_alone_prove_skew_and_backup_keeps_healthy_segments() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    for key in ["GOOD", "BAD"] {
        server.audit(key);
        server.push();
    }
    let mut head = server.audit_head(&server);
    head["head"]["at"] = json!("2020-01-01T00:00:00Z");
    let keys = server.sync.keys(&server.store).expect("keys");
    head["signature"] = json!(keys.sign(b"vaultos/v4/sync-audit-head/1\0", &head["head"]));
    write_json(&server.head_path(&server), &head).expect("delayed");
    assert!(
        server
            .sync
            .git
            .commit_paths(
                &[format!("audit/{}.json", server.id)],
                "old checkpoint",
                &[]
            )
            .ok
    );
    assert!(server.sync.git.push().ok);
    owner.pull();
    let page = owner.page(&Query::default());
    assert!(page.verified && page.devices.iter().all(|d| !d.skew));
    let digest = sha256_hex(&fs::read(owner.newest(&server)).expect("segment"));
    let dir = owner.store.data_dir();
    let damaged = format!("{digest}.age");
    fs::write(dir.join(activity::CACHE_DIR).join(&damaged), b"damaged").expect("corrupt");
    let backup = root.path().join("backup");
    assert_eq!(
        activity::backup(dir, &backup).expect("preserve healthy files"),
        1
    );
    assert!(backup.join(activity::STATE_FILE).is_file());
    let cached = backup.join(activity::CACHE_DIR);
    assert!(!cached.join(damaged).exists());
    assert!(cached.read_dir().expect("cache").count() > 0);
    assert!(!owner.page(&Query::default()).verified);
}

#[test]
fn a_peer_without_activity_support_is_incomplete_instead_of_corrupt() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    // A newly admitted owner has never seen reports from this older writer.
    let mut later = Peer::new(root.path(), "Later");
    later.request(&owner);
    owner.pull();
    owner
        .sync
        .approve_role(&mut owner.store, &later.id, &later.code, Role::Owner)
        .expect("approve");
    owner.push();
    server.pull();
    for key in ["FIRST", "SECOND"] {
        tests::set(&mut server.store, key, "synthetic");
        server.push();
    }
    let keys = server.sync.keys(&server.store).expect("keys");
    let path = server.sync.rel(&server.heartbeat());
    let mut beat = read_json(&path, MAX_SMALL).expect("heartbeat");
    beat["beat"]
        .as_object_mut()
        .expect("beat")
        .remove("activity");
    beat["signature"] = json!(keys.sign(HEARTBEAT_CONTEXT, &beat["beat"]));
    write_json(&path, &beat).expect("old report");
    fs::remove_file(server.head_path(&server)).expect("no checkpoint");
    let commit = server.sync.git.commit_paths(
        &[server.heartbeat(), format!("audit/{}.json", server.id)],
        "old writer",
        &[],
    );
    assert!(commit.ok && server.sync.git.push().ok);
    later.pull();
    let page = later.page(&Query::default());
    let source = page
        .devices
        .iter()
        .find(|s| s.id == server.id)
        .expect("server");
    assert!(
        !page.complete && source.awaiting && source.problems.is_empty(),
        "{source:?}"
    );
}

#[test]
fn six_thousand_rows_stay_incomplete_until_the_last_batch_arrives() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    let before = server.store.activity_head().expect("baseline").seq;
    for _ in 0..6000 {
        server.audit("BULK");
    }
    for delivered in [2048, 4096, 6000] {
        server.push();
        owner.pull();
        assert_eq!(report(&owner, &server)["latest"], before + 6000);
        let page = owner.page(&Query::default());
        let source = page
            .devices
            .iter()
            .find(|s| s.id == server.id)
            .expect("source");
        assert_eq!(source.through, before + delivered);
        assert_eq!(source.awaiting, delivered < 6000);
        assert_eq!(page.complete, delivered == 6000);
        assert!(source.problems.is_empty());
    }
}
