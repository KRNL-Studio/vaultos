//! Stop the real writer at each durable boundary, then reopen on each side of the save.
use super::*;
use crate::journal::fault::interrupt;

fn fixture(root: &Path, git: bool) -> (Peer, Peer) {
    if git {
        return pair(root);
    }
    let repo = root.join("shared");
    let (mut a, sa, ia) = tests::device(root, "a", &repo, "A");
    let (mut b, sb, ib) = tests::device(root, "b", &repo, "B");
    sa.trust(&mut a, &ib, str_of(&ib, "code"), Role::Owner)
        .expect("admit");
    sb.trust(&mut b, &ia, str_of(&ia, "code"), Role::Owner)
        .expect("pin");
    let peer = |store, sync, id: &Value| Peer {
        store,
        sync,
        id: str_of(id, "id").to_owned(),
        code: str_of(id, "code").to_owned(),
    };
    (peer(a, sa, &ia), peer(b, sb, &ib))
}

fn push(peer: &mut Peer) {
    let result = peer.sync.push_remote(&mut peer.store, None).expect("push");
    assert_eq!(result["delivered"], peer.sync.git.is_repo(), "{result}");
}

fn prepare(root: &Path, git: bool, stale_tomb: bool) -> (Peer, Peer) {
    let (mut a, mut b) = fixture(root, git);
    for key in ["EDIT", "DELETE", "PEER"] {
        tests::set(&mut a.store, key, "synthetic-base");
    }
    if stale_tomb {
        a.store.create_project("Elsewhere", HUMAN).expect("project");
        for (src, dst) in [("Example", "Elsewhere"), ("Elsewhere", "Example")] {
            a.store.move_item(src, "EDIT", dst, HUMAN).expect("move");
        }
    }
    push(&mut a);
    b.pull();
    tests::set(&mut b.store, "PEER", "synthetic-peer");
    push(&mut b);
    // Looking at incoming changes advances the checkout without applying them.
    assert!(a.review().conflicts.is_empty());
    a.check_value("PEER", "synthetic-base");
    tests::set(&mut a.store, "EDIT", "synthetic-first");
    tests::set(&mut a.store, "ADD", "synthetic-new");
    a.delete("DELETE", true);
    (a, b)
}

fn reopen(a: &mut Peer) {
    a.store.lock();
    a.store = Store::new(a.store.data_dir()).expect("reopen");
    a.store
        .unlock(
            &vaultos_core::SecretString::new("synthetic-sync-password"),
            None,
        )
        .expect("unlock");
    a.restart();
}

fn change_both(a: &mut Peer) {
    tests::set(&mut a.store, "PEER", "synthetic-here");
    tests::set(&mut a.store, "EDIT", "synthetic-later");
}

fn exercise(a: &mut Peer, b: &mut Peer) {
    let git = a.sync.git.is_repo();
    let count = a.store.change_count();
    let review = a.review();
    assert_eq!(
        review.conflicts.len(),
        1,
        "only the genuine concurrent edit"
    );
    assert_eq!(review.conflicts[0].local.key, "PEER");
    assert!(!a.sync.journal_path().exists());

    for err in [
        a.sync
            .pull_remote(&mut a.store, false)
            .expect_err("must review"),
        a.sync
            .push_remote(&mut a.store, None)
            .expect_err("must review"),
    ] {
        assert_eq!((err.code, err.conflicts), ("CONFLICTS_PENDING", 1));
    }
    assert_eq!(a.store.change_count(), count);
    a.check_value("EDIT", "synthetic-later");
    a.check_value("PEER", "synthetic-here");
    b.check_value("PEER", "synthetic-peer");
    let result = a
        .sync
        .resolve_conflicts(
            &mut a.store,
            &review.digest,
            &select(&review, |_| Choice::Both),
        )
        .expect("decide on the complete signed pair");
    assert!(
        matches!(result, Resolution::Saved { delivered, .. } if delivered == git),
        "{result:?}"
    );
    a.pull();
    b.pull();
    for p in [a, b] {
        p.check_value("EDIT", "synthetic-later");
        p.check_value("PEER", "synthetic-here");
        p.check_value("PEER_COPY", "synthetic-peer");
        p.check_value("ADD", "synthetic-new");
        assert!(p
            .store
            .find_item("Example", "DELETE")
            .expect("find")
            .is_none());
        assert!(p.review().conflicts.is_empty());
        assert!(p
            .sync
            .verify_manifests(&p.store, false)
            .expect("verify")
            .is_empty());
    }
}

fn stopped_push(git: bool, stale_tomb: bool, step: &'static str, n: usize) {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = prepare(root.path(), git, stale_tomb);
    interrupt(step, n, || a.sync.push_remote(&mut a.store, None));
    reopen(&mut a);
    change_both(&mut a);
    // Exercise different first operations. All of them must recover before
    // comparing and none may let the new vault edit bypass a decision.
    let counter = a.index().last_push.expect("last push").counter;
    match step {
        "record" | "manifest" | "backup" => {
            let err = a
                .sync
                .push_remote(&mut a.store, None)
                .expect_err("conflict");
            assert_eq!((err.code, err.conflicts), ("CONFLICTS_PENDING", 1));
        }
        "remove" | "index" => {
            let err = a
                .sync
                .pull_remote(&mut a.store, false)
                .expect_err("conflict");
            assert_eq!((err.code, err.conflicts), ("CONFLICTS_PENDING", 1));
        }
        "tombstone" | "clear" => {
            let result = a
                .sync
                .resolve_conflicts(&mut a.store, "obsolete", &[])
                .expect("refresh");
            assert!(
                matches!(result, Resolution::Changed { review } if review.conflicts.len() == 1)
            );
        }
        _ => {}
    }
    if step == "manifest" {
        assert_eq!(
            a.index().last_push.expect("restored counter").counter,
            counter + 1
        );
    }
    exercise(&mut a, &mut b);
}

const WRITES: &[(&str, usize)] = &[
    ("preflight index", 1),
    ("journal", 1),
    ("record", 1),
    ("record", 2),
    ("remove", 1),
    ("tombstone", 1),
    ("manifest", 1),
    ("index", 1),
    ("clear", 1),
];

#[test]
fn old_tombstone_does_not_hide_the_current_record_during_recovery() {
    for &(step, n) in WRITES {
        stopped_push(true, true, step, n);
    }
}

#[test]
fn an_edit_after_viewing_incoming_changes_still_gets_a_decision() {
    for &(step, n) in WRITES {
        stopped_push(true, false, step, n);
    }
}

#[test]
fn no_git_head_is_needed_to_recover_an_interrupted_push() {
    for &(step, n) in WRITES.iter().chain(&[("backup", 1), ("backup", 2)]) {
        stopped_push(false, true, step, n);
    }
}

#[test]
fn signed_git_commits_do_not_lose_either_edit() {
    for step in ["commit", "heartbeat", "heartbeat commit"] {
        stopped_push(true, true, step, 1);
    }
}

#[test]
fn recovery_can_restart_after_every_restore_or_index_write() {
    for git in [true, false] {
        for (stop, recovery, nth) in [
            ("tombstone", "restore", 1),
            ("tombstone", "restore", 2),
            ("tombstone", "restore", 3),
            ("tombstone", "restore", 4),
            ("tombstone", "recovery verification", 1),
            ("manifest", "recovery verification", 1),
            ("manifest", "finish index", 1),
        ] {
            let root = tempfile::tempdir().expect("temporary home");
            let (mut a, mut b) = prepare(root.path(), git, true);
            interrupt(stop, 1, || a.sync.push_local(&a.store));
            reopen(&mut a);
            change_both(&mut a);
            interrupt(recovery, nth, || a.sync.conflicts(&mut a.store));
            assert!(a.sync.journal_path().exists());
            reopen(&mut a);
            exercise(&mut a, &mut b);
        }
    }
}

#[test]
fn keep_over_a_peer_deletion_then_interrupt_and_push_without_a_false_conflict() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    tests::set(&mut a.store, "KEY", "synthetic-base");
    a.push();
    b.pull();
    b.delete("KEY", true);
    tests::set(&mut a.store, "KEY", "synthetic-kept");
    b.push();
    let review = a.review();
    a.settle(&review, &select(&review, |_| Choice::Local));
    assert_eq!(a.sync.sync_files("tombstones").len(), 1);
    b.pull();
    b.check_value("KEY", "synthetic-kept");
    for &(step, nth) in &[("journal", 1), ("record", 1), ("manifest", 1)] {
        tests::set(&mut a.store, "KEY", "synthetic-intermediate");
        interrupt(step, nth, || a.sync.push_local(&a.store));
        reopen(&mut a);
        tests::set(&mut a.store, "KEY", "synthetic-newest");
        assert!(a.review().conflicts.is_empty());
        a.pull();
        a.push();
        b.pull();
        b.check_value("KEY", "synthetic-newest");
    }
    // The same recovery also runs ahead of a device change.
    tests::set(&mut a.store, "KEY", "synthetic-final");
    interrupt("record", 1, || a.sync.push_local(&a.store));
    reopen(&mut a);
    let removal = a
        .sync
        .untrust_remote(&mut a.store, &b.id)
        .expect("remove device");
    assert_eq!(removal["delivered"], true);
    a.check_value("KEY", "synthetic-final");
    a.push();
}

#[test]
fn legacy_journals_are_recovered_before_accepting_winners() {
    for git in [true, false] {
        let root = tempfile::tempdir().expect("temporary home");
        let (mut a, mut b) = prepare(root.path(), git, true);
        interrupt("tombstone", 1, || a.sync.push_local(&a.store));
        let keys = a.sync.keys(&a.store).expect("keys");
        let j = read_json(&a.sync.journal_path(), MAX_MANIFEST).expect("journal");
        let names = serde_json::from_value(j["names"].clone()).expect("names");
        a.sync
            .write_journal(&keys, &names, None)
            .expect("old journal");
        if !git {
            std::fs::remove_dir_all(a.sync.data_dir.join("sync-push")).expect("no legacy backups");
        }
        reopen(&mut a);
        change_both(&mut a);
        let outcome = a.sync.pull_remote(&mut a.store, true).expect("accept");
        let rows = outcome["conflicts"].as_array().expect("list");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["key"], "PEER");
        assert!(a.review().conflicts.is_empty());
        push(&mut a);
        b.pull();
        a.check_value("EDIT", "synthetic-later");
        b.check_value("EDIT", "synthetic-later");
    }
}

#[test]
fn a_signed_uncommitted_base_is_restored_instead_of_an_older_git_copy() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = prepare(root.path(), true, true);
    // A first, complete write failed to commit. HEAD still has the old
    // version, and the counter for the new signed bytes is already pinned.
    a.sync.push_local(&a.store).expect("signed local push");
    let signed = a.index().last_push.expect("signed counter").counter;
    tests::set(&mut a.store, "EDIT", "synthetic-second");
    interrupt("record", 1, || a.sync.push_local(&a.store));
    let copies = a.sync.data_dir.join("sync-push");
    assert_eq!(list_dir(&copies).len(), 1);
    reopen(&mut a);
    change_both(&mut a);
    interrupt("restore", 1, || a.sync.conflicts(&mut a.store));
    assert_eq!(a.index().last_push.expect("signed counter").counter, signed);
    assert!(a
        .sync
        .verify_manifests(&a.store, false)
        .expect("verify")
        .is_empty());
    reopen(&mut a);
    exercise(&mut a, &mut b);
    assert!(!copies.exists());
}

#[test]
fn a_bad_saved_copy_cannot_be_installed_or_signed() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = prepare(root.path(), false, false);
    interrupt("tombstone", 1, || a.sync.push_local(&a.store));
    let copies = a.sync.data_dir.join("sync-push");
    let path = copies.join(list_dir(&copies).first().expect("copy"));
    let original = read_regular(&path, MAX_SYNC_FILE).expect("original ciphertext");
    atomic_write(&path, b"damaged").expect("damage the saved copy");
    change_both(&mut a);
    let counter = a.index().last_push.expect("old counter").counter;
    for err in [
        a.sync
            .conflicts(&mut a.store)
            .expect_err("untrusted backup"),
        a.sync
            .push_remote(&mut a.store, None)
            .expect_err("untrusted backup"),
    ] {
        assert_eq!(err.code, "SIGNATURE_INVALID");
    }
    assert_eq!(a.index().last_push.expect("counter").counter, counter);
    assert!(a.sync.journal_path().exists());
    a.check_value("EDIT", "synthetic-later");
    atomic_write(&path, &original).expect("restore trusted copy");
    exercise(&mut a, &mut b);
}

#[test]
fn the_journal_cannot_undo_a_signed_snapshot_or_hide_later_tampering() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = prepare(root.path(), true, false);
    interrupt("manifest", 1, || a.sync.push_local(&a.store));
    let before = a.index().last_push.expect("old counter").counter;
    assert!(a
        .sync
        .verify_manifests(&a.store, true)
        .expect("pin signed push")
        .is_empty());
    let keys = a.sync.keys(&a.store).expect("keys");
    let signed = tests::manifest(&a.sync, &keys);
    let files = signed["files"].as_object().expect("files");
    let (name, _) = files
        .iter()
        .find(|(_, entry)| entry["counter"] == before + 1 && entry["by"] == a.id)
        .expect("newly signed file");
    let file = a.sync.rel(name);
    let original = read_regular(&file, MAX_SYNC_FILE).expect("signed ciphertext");
    atomic_write(&file, b"changed after signing").expect("damage");
    reopen(&mut a);
    change_both(&mut a);
    assert_eq!(
        a.sync.conflicts(&mut a.store).expect_err("integrity").code,
        "SIGNATURE_INVALID"
    );
    assert_eq!(a.index().seen_manifests[&a.id].counter, before + 1);
    assert!(a.sync.journal_path().exists());
    atomic_write(&file, &original).expect("restore signed ciphertext");
    exercise(&mut a, &mut b);
}

#[test]
fn a_shared_folder_can_advance_after_the_signature_before_the_index_write() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = prepare(root.path(), false, true);
    interrupt("manifest", 1, || a.sync.push_local(&a.store));
    // The other device can already verify and extend that snapshot. Its
    // unrelated new file must not prevent completion of our merge base.
    b.pull();
    tests::set(&mut b.store, "EXTRA", "synthetic-extra");
    push(&mut b);
    reopen(&mut a);
    change_both(&mut a);
    exercise(&mut a, &mut b);
    a.check_value("EXTRA", "synthetic-extra");
}

#[test]
fn legacy_folder_can_resume_removing_an_obsolete_deletion_marker() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = prepare(root.path(), false, true);
    let edit = a
        .store
        .sync_records()
        .expect("records")
        .into_iter()
        .find(|row| row.record.key == "EDIT")
        .expect("edit");
    let stem = opaque(&format!("{}:{}", edit.project_id, edit.record.id));
    let name = format!("tombstones/{stem}.age");
    let keys = a.sync.keys(&a.store).expect("keys");
    assert!(a.sync.rel(&name).is_file());
    a.sync
        .write_journal(&keys, &[name.clone()].into(), None)
        .expect("old journal");
    atomic_write(&a.sync.rel(&name), b"incomplete").expect("old interrupted tombstone");
    // The record was restored in the vault before the old push could finish.
    a.store
        .apply_sync(&SyncChanges {
            upsert: vec![edit],
            ..Default::default()
        })
        .expect("restored");
    change_both(&mut a);
    interrupt("remove tombstone", 1, || a.sync.conflicts(&mut a.store));
    reopen(&mut a);
    exercise(&mut a, &mut b);
}
