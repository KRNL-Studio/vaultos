//! Interrupted writes, recovery boundaries and cross-device warnings.
use super::*;

#[test]
fn enrolling_a_new_identity_in_the_same_folder_preserves_the_old_archive() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    server.audit("OLD_DEVICE");
    server.push();
    owner.pull();
    let dir = owner.store.data_dir().to_owned();
    let state = fs::read(dir.join(activity::STATE_FILE)).expect("sealed receipts");
    let segment = fs::read_dir(dir.join(activity::CACHE_DIR))
        .expect("segments")
        .next()
        .expect("one segment")
        .expect("file");
    let bytes = fs::read(segment.path()).expect("original segment");
    drop(owner);
    for name in [vaultos_core::store::VAULT_FILE, vaultos_core::audit::FILE] {
        fs::rename(dir.join(name), root.path().join(name)).expect("save previous vault");
    }
    let (mut store, sync, _) = tests::device(
        root.path(),
        "Owner",
        &root.path().join("new-sync"),
        "New owner",
    );
    let backup = fs::read_dir(&dir)
        .expect("data")
        .flatten()
        .find(|f| {
            f.file_name()
                .to_string_lossy()
                .starts_with("activity-before-enrolment-")
        })
        .expect("archive")
        .path();
    assert_eq!(
        fs::read(backup.join(activity::STATE_FILE)).expect("old receipts"),
        state
    );
    assert_eq!(
        fs::read(backup.join(activity::CACHE_DIR).join(segment.file_name())).expect("old segment"),
        bytes
    );
    assert!(!dir.join(activity::STATE_FILE).exists());
    assert!(!dir.join(activity::CACHE_DIR).exists());
    store
        .audit("reveal", "Example/NEW_IDENTITY", "human")
        .expect("new log");
    assert!(sync
        .push_local(&store)
        .expect("new push")
        .activity_warning
        .is_none());
    let sealed = fs::read(dir.join(activity::STATE_FILE)).expect("new receipts");
    sync.init(&mut store, "New owner")
        .expect("existing identity");
    assert_eq!(
        fs::read(dir.join(activity::STATE_FILE)).expect("still here"),
        sealed
    );
    let page = sync.activity(&store, &Query::default()).expect("activity");
    assert!(page.verified);
    assert_eq!(page.devices.len(), 1);
    assert!(page.entries.iter().any(|e| e.keys == ["NEW_IDENTITY"]));
}

#[test]
fn interrupted_activity_round_recovers_before_a_divergent_pull_and_a_retry() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    for staged in [false, true] {
        let key = if staged { "STAGED" } else { "UNSTAGED" };
        let archive = server.store.data_dir().join(activity::STATE_FILE);
        let pin = fs::read(&archive).expect("pre-commit receipts");
        let previous = server.audit_head(&server);
        tests::set(&mut server.store, key, "synthetic");
        server.audit(key);
        let _pending = server
            .sync
            .stage_push(&server.store, None)
            .expect("local commits");
        // Leave the real signed checkpoint and segment on disk exactly as
        // at a crash before commit. The record commit remains unpushed.
        server.git(&[
            "reset",
            "--quiet",
            if staged { "--soft" } else { "--mixed" },
            "HEAD^",
        ]);
        fs::write(&archive, pin).expect("restore pre-commit pin");
        let orphan = server.newest(&server);
        let old_cipher = fs::read(&orphan).expect("uncommitted segment");
        assert_ne!(server.audit_head(&server), previous);
        assert!(server.sync.git.divergence().expect("ahead").ahead > 0);
        assert!(!server
            .sync
            .git
            .committed_files(&[format!("audit/{}.json", server.id)]));
        server.restart();
        owner.audit(key);
        owner.push();
        server.pull();
        assert_eq!(server.audit_head(&server), previous);
        assert!(!orphan.exists());
        assert!(!server.push()["activityWarning"].is_string());
        assert_ne!(fs::read(&orphan).expect("regenerated"), old_cipher);
        owner.pull();
        assert!(owner
            .store
            .find_item("Example", key)
            .expect("received")
            .is_some());
        let page = owner.page(&Query::default());
        assert!(page.verified, "{:?}", page.devices);
        assert_eq!(
            page.entries
                .iter()
                .filter(|e| e.device_id == server.id && e.action == "reveal" && e.keys == [key])
                .count(),
            1
        );
    }
}

#[test]
fn interrupted_partial_checkpoint_is_set_aside_without_adopting_stray_files() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    let header = server.head_path(&server);
    let stray = server.sync.dir("audit").join("other-file");
    fs::write(&stray, b"leave alone").expect("stray");
    fs::write(&header, b"incomplete").expect("bad checkpoint");
    server.git(&["add", "--", &format!("audit/{}.json", server.id)]);
    tests::set(&mut server.store, "RETRIED", "synthetic");
    server.audit("RETRIED");
    assert!(!server.push()["activityWarning"].is_string());
    owner.pull();
    assert!(owner
        .store
        .find_item("Example", "RETRIED")
        .expect("lookup")
        .is_some());
    assert!(owner.page(&Query::default()).verified);
    assert!(!stray.exists());
    assert!(!owner.sync.dir("audit").join("other-file").exists());
    let backup = fs::read_dir(server.store.data_dir())
        .expect("backups")
        .flatten()
        .find(|f| {
            f.file_name()
                .to_string_lossy()
                .starts_with("activity-interrupted-")
        })
        .expect("set aside");
    assert_eq!(
        fs::read(backup.path().join("other-file")).expect("stray preserved"),
        b"leave alone"
    );
    assert_eq!(
        fs::read(backup.path().join(header.file_name().expect("name"))).expect("preserved"),
        b"incomplete"
    );
}

#[test]
fn known_gaps_do_not_mask_simultaneous_damage_rollback_or_deletion() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    for key in ["ONE", "TWO"] {
        server.store.set_activity_sharing(false).expect("pause");
        server.audit("NEVER_SHARED");
        server.store.set_activity_sharing(true).expect("resume");
        server.audit(key);
        server.push();
        owner.pull();
    }
    let old = owner.audit_head(&server);
    let first = owner.newest(&server);
    server.audit("LATEST");
    server.push();
    owner.pull();
    let latest = owner.newest(&server);
    let head = owner.head_path(&server);
    let source = |peer: &Peer| {
        peer.page(&Query::default())
            .devices
            .into_iter()
            .find(|d| d.id == server.id)
            .expect("device")
    };
    assert_eq!(source(&owner).gaps.len(), 2);
    assert!(source(&owner).problems.is_empty());
    fs::write(&first, b"changed").expect("alter");
    fs::remove_file(&latest).expect("truncate");
    write_json(&head, &old).expect("roll back");
    let plan = owner
        .sync
        .pull(&mut owner.store, true, false)
        .expect("secret pull");
    assert_eq!(
        plan.activity_warnings.len(),
        3,
        "{:?}",
        plan.activity_warnings
    );
    for expected in ["rolled back", "Missing activity checkpoint"] {
        let device = source(&owner);
        assert_eq!(device.problems.len(), 3, "{device:?}");
        assert_eq!(device.gaps.len(), 2);
        assert!(device.problems.iter().all(|p| p.at.is_some()), "{device:?}");
        for message in [
            "Altered activity segment",
            "Missing or unreadable",
            expected,
        ] {
            assert!(
                device.problems.iter().any(|p| p.message.contains(message)),
                "{device:?}"
            );
        }
        assert!(!device
            .problem
            .expect("first failure")
            .message
            .contains("pause"));
        if head.exists() {
            fs::remove_file(&head).expect("delete");
        }
    }
    let page = owner.page(&Query::default());
    assert!(!page.verified);
    assert!(page.entries.iter().any(|r| r.keys == ["LATEST"]));
    assert!(!page.entries.iter().any(|r| r.keys == ["NEVER_SHARED"]));
}

#[test]
fn a_deleted_log_restarts_with_a_signed_boundary_and_continues_after_reopening() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    server.audit("PRESERVED");
    server.push();
    owner.pull();
    let accepted = owner.audit_head(&server)["head"]["through"].clone();
    let seq = accepted["seq"].as_u64().expect("seq");
    let log = server.store.data_dir().join(vaultos_core::audit::FILE);
    server.store.lock();
    fs::remove_file(&log).expect("lost log");
    let password = vaultos_core::SecretString::new("synthetic-sync-password");
    server.store.unlock(&password, None).expect("restart");
    for i in 0..40 {
        server.audit(&format!("AFTER_{i}"));
    }
    assert!(!server.push()["activityWarning"].is_string());
    owner.pull();
    let checkpoint = owner.audit_head(&server);
    let restart = &checkpoint["head"]["restarts"][0];
    assert_eq!(restart["previous"], accepted);
    assert_eq!(restart["start"]["seq"], 0);
    let issue = owner.history_problem(&server);
    assert!(issue.message.contains("restarted"), "{issue:?}");
    assert_eq!(issue.from, seq + 1);
    assert_eq!(issue.at.as_deref(), restart["at"].as_str());
    server.store.lock();
    server.store.unlock(&password, None).expect("reopen");
    server.audit("LAST");
    server.push();
    owner.pull();
    owner.restart();
    let mut query = Query {
        device: Some(server.id.clone()),
        action: Some("reveal".into()),
        limit: Some(10),
        ..Query::default()
    };
    let mut seen = Vec::new();
    loop {
        let page = owner.page(&query);
        assert!(!page.verified);
        seen.extend(page.entries);
        assert!(seen.len() <= 42);
        let Some(next) = page.next else { break };
        query.before = next;
    }
    assert_eq!(seen.len(), 42);
    assert_eq!(seen[0].keys, ["LAST"]);
    assert_eq!(
        seen[0].local_seq,
        Some(server.store.activity_head().expect("local").seq)
    );
    assert_eq!(seen[41].keys, ["PRESERVED"]);
    assert!(seen[41].local_seq.is_none());
    assert!(seen.windows(2).all(|w| w[0].seq > w[1].seq));
}

#[test]
fn a_restored_shorter_prefix_is_reported_even_before_the_next_event() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    let log = server.store.data_dir().join(vaultos_core::audit::FILE);
    server.audit("PREFIX");
    server.push();
    owner.pull();
    let before = fs::read(&log).expect("backup");
    server.audit("ACCEPTED");
    server.push();
    owner.pull();
    let seq = server.store.activity_head().expect("before").seq;
    server.store.lock();
    fs::write(&log, before).expect("restore");
    server
        .store
        .unlock(
            &vaultos_core::SecretString::new("synthetic-sync-password"),
            None,
        )
        .expect("reopen");
    assert!(!server.push()["activityWarning"].is_string());
    owner.pull();
    assert_eq!(owner.history_problem(&server).from, seq + 1);
    server.audit("NEXT");
    server.push();
    owner.pull();
    let page = owner.page(&Query::default());
    for key in ["PREFIX", "ACCEPTED", "NEXT"] {
        assert_eq!(
            page.entries.iter().filter(|row| row.keys == [key]).count(),
            1
        );
    }
    assert!(page
        .entries
        .iter()
        .any(|row| row.keys == ["NEXT"] && row.seq == seq + 1));
}

#[test]
fn already_committed_checkpoint_recovers_only_its_exact_missing_ciphertext() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    server.audit("ORPHAN");
    let _pending = server.sync.stage_push(&server.store, None).expect("stage");
    let file = server.newest(&server);
    let path = file
        .strip_prefix(server.sync.repo())
        .expect("relative path")
        .to_string_lossy()
        .into_owned();
    let commit = server.sync.git.commit_paths(
        &[],
        "old interrupted publication",
        std::slice::from_ref(&path),
    );
    assert!(commit.ok && commit.committed && file.exists());
    assert!(server.sync.git.push().ok);
    owner.pull();
    assert!(owner.history_problem(&server).message.contains("Missing"));
    server.audit("FOLLOWING");
    server.push();
    assert!(server.sync.git.committed_files(&[path]));
    owner.pull();
    let page = owner.page(&Query::default());
    assert!(page.verified, "{:?}", page.devices);
    for key in ["ORPHAN", "FOLLOWING"] {
        assert!(page.entries.iter().any(|r| r.keys == [key]));
    }
}

#[test]
fn losing_an_anchored_log_after_a_pause_warns_and_does_not_hide_the_new_chain() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    server.store.set_activity_sharing(false).expect("pause");
    for _ in 0..12 {
        server.audit("PRIVATE");
    }
    server.store.set_activity_sharing(true).expect("resume");
    server.audit("OLD");
    server.push();
    owner.pull();
    server.store.lock();
    fs::remove_file(server.store.data_dir().join(vaultos_core::audit::FILE))
        .expect("lost anchored log");
    server
        .store
        .unlock(
            &vaultos_core::SecretString::new("synthetic-sync-password"),
            None,
        )
        .expect("unlock");
    assert!(server.store.audit_problem().is_some());
    server.push();
    owner.pull();
    let blocked = owner.history_problem(&server);
    assert!(
        blocked.message.contains("could not verify") && blocked.at.is_some(),
        "{blocked:?}"
    );
    assert_eq!(server.push()["committed"], false);
    for key in ["START", "NEXT"] {
        server.audit(key);
        assert!(!server.push()["activityWarning"].is_string());
        owner.pull();
    }
    let page = owner.page(&Query::default());
    let source = page
        .devices
        .iter()
        .find(|s| s.id == server.id)
        .expect("server");
    assert_eq!(source.problems.len(), 1, "{source:?}");
    assert!(source.problems[0].message.contains("restarted"));
    assert_eq!(source.gaps.len(), 1);
    for key in ["OLD", "START", "NEXT"] {
        assert!(page.entries.iter().any(|row| row.keys == [key]));
    }
    assert!(!page.entries.iter().any(|row| row.keys == ["PRIVATE"]));
}

#[test]
fn repeated_secret_pushes_without_a_first_checkpoint_are_flagged() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, _) = pair(root.path());
    let mut peer = Peer::new(root.path(), "New server");
    peer.request(&owner);
    owner.pull();
    owner
        .sync
        .approve(&mut owner.store, &peer.id, &peer.code)
        .expect("approve");
    owner.push();
    peer.pull();
    let exclude = peer.sync.repo().join(".git/info/exclude");
    fs::create_dir_all(exclude.parent().expect("dir")).expect("info");
    fs::write(&exclude, b"/audit/*\n").expect("exclude activity");
    for key in ["FIRST", "SECOND"] {
        tests::set(&mut peer.store, key, "synthetic");
        assert!(peer.push()["activityWarning"].is_string());
        owner.pull();
        assert!(owner
            .store
            .find_item("Example", key)
            .expect("lookup")
            .is_some());
    }
    let problem = owner.history_problem(&peer);
    assert!(problem.message.contains("without an activity checkpoint") && problem.at.is_some());
    fs::write(exclude, b"").expect("repair");
    peer.push();
    owner.pull();
    let page = owner.page(&Query::default());
    let device = page.devices.iter().find(|d| d.id == peer.id).expect("peer");
    assert!(device.problems.is_empty() && !device.awaiting, "{device:?}");
}

#[test]
fn old_signed_windows_can_grow_without_reclassifying_expired_history_as_damage() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    fill_window(&mut server, 34);
    // Construct the original signed directory shape, from before per-part
    // anchors and the manifest counter. Neither endpoint has a newer pin.
    let mut old = server.audit_head(&server);
    let h = old["head"].as_object_mut().expect("header");
    h.remove("manifestCounter");
    let parts = h
        .get_mut("parts")
        .expect("parts")
        .as_array_mut()
        .expect("array");
    let mut files = vec![format!("audit/{}.json", server.id)];
    for part in parts.drain(..2) {
        let path = server.segment(&server, &part);
        fs::remove_file(&path).expect("expire");
        files.push(
            path.strip_prefix(server.sync.repo())
                .expect("relative path")
                .to_string_lossy()
                .into_owned(),
        );
    }
    for part in parts {
        part.as_object_mut().expect("part").remove("anchor");
    }
    let keys = server.sync.keys(&server.store).expect("keys");
    old["signature"] = json!(keys.sign(b"vaultos/v4/sync-audit-head/1\0", &old["head"]));
    write_json(&server.head_path(&server), &old).expect("legacy head");
    let commit = server
        .sync
        .git
        .commit_paths(&files, "legacy activity directory", &[]);
    assert!(commit.ok && commit.committed);
    assert!(server.sync.git.push().ok);
    for peer in [&server, &owner] {
        fs::remove_file(peer.store.data_dir().join(activity::STATE_FILE)).expect("no prior pin");
    }
    owner.pull();
    let page = owner.page(&Query::default());
    let source = page
        .devices
        .iter()
        .find(|d| d.id == server.id)
        .expect("server");
    assert!(
        source.problems.is_empty() && source.gaps.len() == 1,
        "{source:?}"
    );
    server.audit("UPGRADED");
    assert!(!server.push()["activityWarning"].is_string());
    let head = server.audit_head(&server);
    assert_eq!(
        head["head"]["parts"]
            .as_array()
            .expect("larger window")
            .len(),
        33
    );
    assert!(head["head"]["expired"]["through"].is_u64());
    owner.pull();
    let updated = owner.page(&Query::default());
    let device = updated
        .devices
        .iter()
        .find(|d| d.id == server.id)
        .expect("server");
    assert_eq!(device.gaps, source.gaps);
    assert!(device.problems.is_empty(), "{device:?}");
    assert!(updated.entries.iter().any(|e| e.keys == ["UPGRADED"]));
}
