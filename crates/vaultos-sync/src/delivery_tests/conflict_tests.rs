//! Two or three independent vaults and checkouts, with a local bare Git remote.
use super::*;
use vaultos_core::model::HUMAN;

mod interrupted;

impl Peer {
    fn review(&mut self) -> ConflictReview {
        self.sync
            .conflicts(&mut self.store)
            .expect("verified comparison")
    }

    fn change(&mut self, key: &str, f: impl FnOnce(&mut Record)) {
        let mut row = self
            .store
            .sync_records()
            .expect("records")
            .into_iter()
            .find(|r| r.record.key == key)
            .expect("item");
        f(&mut row.record);
        row.record.rev += 1;
        row.hash = record_hash(&row.record);
        self.store
            .apply_sync(&SyncChanges {
                upsert: vec![row],
                ..Default::default()
            })
            .expect("edit");
    }

    fn delete(&mut self, key: &str, permanent: bool) {
        self.store
            .delete_item("Example", key, HUMAN)
            .expect("trash");
        if permanent {
            self.store.purge_item("Example", key, HUMAN).expect("purge");
        }
    }

    fn check_value(&mut self, key: &str, value: &str) {
        let got = self.store.reveal("Example", key, HUMAN).expect("reveal");
        assert!(got.value.expose() == value, "unexpected value for {key}");
    }

    fn settle(&mut self, review: &ConflictReview, choices: &[ConflictChoice]) {
        let count = self.store.change_count();
        let out = self
            .sync
            .resolve_conflicts(&mut self.store, &review.digest, choices)
            .expect("resolve");
        assert!(
            matches!(
                out,
                Resolution::Saved {
                    delivered: true,
                    ..
                }
            ),
            "{out:?}"
        );
        assert_eq!(self.store.change_count(), count + 1, "one vault save");
        assert!(self.review().conflicts.is_empty());
    }
}

fn select(review: &ConflictReview, choose: impl Fn(&str) -> Choice) -> Vec<ConflictChoice> {
    review
        .conflicts
        .iter()
        .map(|c| ConflictChoice {
            id: c.id.clone(),
            choice: choose(&c.local.key),
        })
        .collect()
}

#[test]
fn three_devices_verify_one_signed_batch_with_rename_copies_and_history() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    let mut c = Peer::new(root.path(), "Third");
    c.request(&a);
    a.pull();
    a.sync
        .approve(&mut a.store, &c.id, &c.code)
        .expect("admit third");
    a.push();
    b.pull();
    c.pull();
    for key in ["LEFT", "RIGHT", "BOTH", "BOTH_COPY", "NAME", "META"] {
        tests::set(&mut a.store, key, "synthetic-base");
    }
    a.store
        .add_attachment("Example", "BOTH", "example.txt", b"fixture", HUMAN)
        .expect("attachment bound to the original item");
    a.push();
    b.pull();
    c.pull();
    for key in ["LEFT", "RIGHT", "BOTH", "NAME"] {
        tests::set(&mut a.store, key, "synthetic-here");
        tests::set(&mut b.store, key, "synthetic-there");
    }
    tests::set(&mut b.store, "BOTH_COPY_2", "synthetic-incoming");
    b.change("NAME", |r| r.key = "RENAMED".into());
    a.change("META", |r| {
        r.note = "synthetic-private-note".into();
        r.updated_at = "2030-01-01T00:00:00.000Z".into();
    });
    b.change("META", |r| {
        r.password = "synthetic-password".into();
        r.fields.push(vaultos_core::model::Field {
            id: "field".into(),
            kind: "concealed".into(),
            value: "synthetic-hidden".into(),
            section: String::new(),
            label: "Secret field".into(),
            has_value: true,
        });
    });
    b.push();
    let before = a.store.sync_snapshot().expect("snapshot").to_owned();
    let head = a.index().last_push.expect("manifest").counter;
    let err = a
        .sync
        .pull_remote(&mut a.store, false)
        .expect_err("must halt");
    assert_eq!((err.code, err.conflicts), ("CONFLICTS_PENDING", 5));
    let review = a.review();
    assert_eq!(review.conflicts.len(), 5);
    assert!(!serde_json::to_string(&review)
        .expect("metadata")
        .contains("synthetic-"));
    let find = |key: &str| {
        review
            .conflicts
            .iter()
            .find(|r| r.local.key == key)
            .expect("conflict")
    };
    assert_eq!(find("BOTH").both_name, "BOTH_COPY_3");
    assert!(find("BOTH").copy_omits_attachments);
    assert!(!find("NAME").copy_omits_attachments);
    assert_eq!(find("NAME").remote.key, "RENAMED");
    assert!(find("NAME").differences.contains(&"Name"));
    let meta = find("META");
    assert_eq!(meta.local.device, "Owner");
    assert_eq!(meta.remote.device, "Peer");
    assert_eq!(meta.local.project, "Example");
    assert_eq!(meta.newer, Choice::Local);
    assert_eq!(
        (meta.value, meta.password, meta.concealed_fields),
        ("same", "different", "different")
    );
    assert!(meta.differences.contains(&"Note"));
    assert_eq!(meta.changed_custom_fields, ["Secret field"]);
    assert_eq!(find("LEFT").value, "different");
    let shown = a
        .sync
        .reveal_conflict(&mut a.store, &meta.id, Side::Remote)
        .expect("reveal");
    assert!(shown.open()["fields"][0]["value"] == "synthetic-hidden");
    let mut choices = select(&review, |name| match name {
        "BOTH" => Choice::Both,
        "RIGHT" | "NAME" => Choice::Remote,
        _ => Choice::Local,
    });
    assert!(a
        .sync
        .resolve_conflicts(&mut a.store, &review.digest, &choices[1..])
        .is_err());
    let id = choices[0].id.clone();
    choices[0].id = choices[1].id.clone();
    assert!(a
        .sync
        .resolve_conflicts(&mut a.store, &review.digest, &choices)
        .is_err());
    choices[0].id = id;
    assert_eq!(a.store.sync_snapshot().expect("snapshot"), before);
    a.settle(&review, &choices);
    assert!(a.index().last_push.expect("manifest").counter > head);
    b.pull();
    c.pull();
    for device in [&mut a, &mut b, &mut c] {
        device.check_value("LEFT", "synthetic-here");
        device.check_value("RIGHT", "synthetic-there");
        device.check_value("BOTH", "synthetic-here");
        device.check_value("BOTH_COPY", "synthetic-base");
        device.check_value("BOTH_COPY_2", "synthetic-incoming");
        device.check_value("BOTH_COPY_3", "synthetic-there");
        for (name, count) in [("BOTH", 1), ("BOTH_COPY_3", 0)] {
            let item = device
                .store
                .find_item("Example", name)
                .expect("lookup")
                .expect("resolved item");
            assert_eq!(item.attachments.len(), count);
        }
        device.check_value("RENAMED", "synthetic-there");
        assert!(device
            .store
            .find_item("Example", "NAME")
            .expect("lookup")
            .is_none());
        assert!(device
            .sync
            .verify_manifests(&device.store, true)
            .expect("verify")
            .is_empty());
    }
    assert_eq!(
        a.store.content_fingerprint().expect("local"),
        c.store.content_fingerprint().expect("peer")
    );
    for (name, value) in [("LEFT", "synthetic-there"), ("RENAMED", "synthetic-here")] {
        let entry = a
            .store
            .item_history("Example", name, HUMAN)
            .expect("history")
            .into_iter()
            .find(|e| e.restorable && e.entry.action == "conflict_version")
            .expect("loser");
        a.store
            .restore_version(&entry.entry.id, HUMAN)
            .expect("restore");
        a.check_value(name, value);
    }
}

#[test]
fn edit_delete_on_either_device_including_purges_and_keep_both() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    let keys = [
        "TRASH_HERE",
        "TRASH_THERE",
        "PURGE_HERE",
        "PURGE_THERE",
        "RECOVER_HERE",
        "RECOVER_THERE",
        "BOTH_TRASH",
        "BOTH_PURGE",
    ];
    for key in keys {
        tests::set(&mut a.store, key, "synthetic-base");
    }
    a.push();
    b.pull();
    for key in keys {
        let (remove, edit) = if key.ends_with("_HERE") {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        remove.delete(key, !key.contains("TRASH"));
        tests::set(&mut edit.store, key, "synthetic-edit");
    }
    b.push();
    let review = a.review();
    assert_eq!(review.conflicts.len(), keys.len());
    let choices = select(&review, |key| match key {
        "BOTH_TRASH" | "BOTH_PURGE" => Choice::Both,
        "TRASH_HERE" | "PURGE_HERE" | "RECOVER_THERE" => Choice::Local,
        _ => Choice::Remote,
    });
    let deleted = review
        .conflicts
        .iter()
        .find(|r| r.remote.state == "deleted")
        .expect("deleted");
    assert!(a
        .sync
        .reveal_conflict(&mut a.store, &deleted.id, Side::Remote)
        .is_err());
    a.settle(&review, &choices);
    b.pull();
    for d in [&mut a, &mut b] {
        for key in ["TRASH_HERE", "TRASH_THERE", "BOTH_TRASH"] {
            assert!(!d
                .store
                .find_item("Example", key)
                .expect("lookup")
                .expect("trash")
                .trashed_at
                .is_empty());
        }
        for key in ["PURGE_HERE", "PURGE_THERE", "BOTH_PURGE"] {
            assert!(d.store.find_item("Example", key).expect("lookup").is_none());
        }
        for key in [
            "RECOVER_HERE",
            "RECOVER_THERE",
            "BOTH_TRASH_COPY",
            "BOTH_PURGE_COPY",
        ] {
            d.check_value(key, "synthetic-edit");
        }
    }
    b.push();
    a.pull();
    assert_eq!(
        a.store.content_fingerprint().expect("local"),
        b.store.content_fingerprint().expect("peer")
    );
}

#[test]
fn stale_remote_or_vault_reissues_only_changed_pairs_and_cannot_apply_old_choices() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    for key in ["A", "B"] {
        tests::set(&mut a.store, key, "base");
    }
    a.push();
    b.pull();
    for key in ["A", "B"] {
        tests::set(&mut a.store, key, "left");
        tests::set(&mut b.store, key, "right");
    }
    b.push();
    let first = a.review();
    let choices = select(&first, |_| Choice::Both);
    let count = a.store.change_count();
    tests::set(&mut b.store, "B", "moved");
    b.push();
    let Resolution::Changed { review: second } = a
        .sync
        .resolve_conflicts(&mut a.store, &first.digest, &choices)
        .expect("refresh")
    else {
        panic!("accepted old remote")
    };
    assert_eq!(a.store.change_count(), count);
    let id = |r: &ConflictReview, key: &str| {
        r.conflicts
            .iter()
            .find(|c| c.local.key == key)
            .expect("conflict")
            .id
            .clone()
    };
    assert_eq!(id(&first, "A"), id(&second, "A"));
    assert_ne!(id(&first, "B"), id(&second, "B"));
    assert!(a
        .sync
        .reveal_conflict(&mut a.store, &id(&first, "B"), Side::Remote)
        .is_err());
    assert!(a
        .sync
        .resolve_conflicts(&mut a.store, &second.digest, &choices)
        .is_err());
    tests::set(&mut a.store, "A", "changed locally");
    let Resolution::Changed { review: third } = a
        .sync
        .resolve_conflicts(&mut a.store, &second.digest, &choices)
        .expect("refresh")
    else {
        panic!("accepted old vault")
    };
    assert_ne!(id(&second, "A"), id(&third, "A"));
    assert_eq!(id(&second, "B"), id(&third, "B"));
    tests::set(&mut a.store, "ELSEWHERE", "unrelated");
    let Resolution::Changed { review: fourth } = a
        .sync
        .resolve_conflicts(&mut a.store, &third.digest, &choices)
        .expect("refresh")
    else {
        panic!("accepted old vault")
    };
    assert_eq!(id(&fourth, "A"), id(&third, "A"));
    assert_eq!(id(&fourth, "B"), id(&third, "B"));
    assert_eq!(a.store.change_count(), count + 2);
    a.settle(&fourth, &select(&fourth, |_| Choice::Remote));
    a.check_value("B", "moved");
}

#[test]
fn a_server_cannot_apply_an_old_selection_after_losing_the_project() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut server) = pair(root.path());
    tests::set(&mut owner.store, "ITEM", "base");
    owner.push();
    server.pull();
    tests::set(&mut server.store, "ITEM", "local");
    tests::set(&mut owner.store, "ITEM", "remote");
    owner.push();
    let review = server.review();
    assert_eq!(review.conflicts.len(), 1);
    let choices = select(&review, |_| Choice::Local);
    let count = server.store.change_count();
    let scope = owner
        .sync
        .scope_set(&mut owner.store, "Example", &["Owner".to_owned()])
        .expect("restrict");
    assert_eq!(scope["delivered"], true);
    let Resolution::Changed { review: current } = server
        .sync
        .resolve_conflicts(&mut server.store, &review.digest, &choices)
        .expect("refresh")
    else {
        panic!("wrote excluded project")
    };
    assert!(current.conflicts.is_empty());
    assert!(server
        .sync
        .resolve_conflicts(&mut server.store, &current.digest, &choices)
        .is_err());
    assert!(server
        .sync
        .reveal_conflict(&mut server.store, &choices[0].id, Side::Remote)
        .is_err());
    assert_eq!(server.store.change_count(), count);
    server.push();
    owner.pull();
    owner.check_value("ITEM", "remote");
}

#[test]
fn restored_agent_version_stays_pending_with_its_original_attribution() {
    use vaultos_core::{agents::Wildcards, Fields, SecretString};
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    tests::set(&mut a.store, "KEY", "initial");
    a.push();
    b.pull();
    let agent = b
        .store
        .enrol_agent(
            "Builder",
            None,
            &["Example".to_owned()],
            &[],
            Wildcards::default(),
        )
        .expect("enroll");
    b.store
        .delegate("Example", "KEY", &agent.reference, true)
        .expect("delegate");
    b.store
        .set_item(
            "Example",
            &Fields {
                key: "KEY".into(),
                value: Some(SecretString::new("synthetic-pending")),
                ..Default::default()
            },
            &agent.reference,
        )
        .expect("edit");
    let pending = b.store.pending_reviews().expect("reviews").remove(0);
    assert!(pending.replaces_existing);
    tests::set(&mut a.store, "KEY", "local");
    b.push();
    let review = a.review();
    assert!(review.conflicts[0]
        .differences
        .contains(&"Injection approval"));
    a.settle(&review, &select(&review, |_| Choice::Local));
    assert!(a.store.pending_reviews().expect("current").is_empty());
    let version = a
        .store
        .item_history("Example", "KEY", HUMAN)
        .expect("history")
        .into_iter()
        .find(|v| v.entry.action == "conflict_version")
        .expect("loser");
    a.store
        .restore_version(&version.entry.id, HUMAN)
        .expect("restore");
    a.check_value("KEY", "synthetic-pending");
    let restored = a.store.pending_reviews().expect("pending").remove(0);
    assert!(restored.replaces_existing);
    assert_eq!(restored.device.as_deref(), Some("Peer"));
    assert_eq!(restored.agent.as_deref(), Some("Builder"));
    assert_eq!(restored.modified_by, agent.reference);
    assert_eq!(restored.updated_at, pending.updated_at);
    assert_ne!(restored.id, pending.id);
    assert!(a
        .store
        .env_values("Example", None, "test", HUMAN)
        .expect("env")
        .pairs
        .is_empty());
    assert!(a
        .store
        .find_item("Example", "KEY")
        .expect("find")
        .expect("key")
        .editable_by
        .is_empty());
}

#[test]
fn a_lock_or_late_local_save_aborts_the_whole_set_without_losing_selections() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    tests::set(&mut a.store, "KEY", "initial");
    a.push();
    b.pull();
    tests::set(&mut a.store, "KEY", "here");
    tests::set(&mut b.store, "KEY", "there");
    b.push();
    let before = a.review();
    let choices = select(&before, |_| Choice::Remote);
    let count = a.store.change_count();
    let error = a
        .sync
        .resolve_conflicts_if(&mut a.store, &before.digest, &choices, || false)
        .expect_err("locked");
    assert_eq!(error.code, "PAUSED_LOCKED");
    assert_eq!(a.store.change_count(), count);
    let mut other = Store::new(&a.sync.data_dir).expect("store");
    other
        .unlock(
            &vaultos_core::SecretString::new("synthetic-sync-password"),
            None,
        )
        .expect("unlock");
    let changed = a
        .sync
        .resolve_conflicts_if(&mut a.store, &before.digest, &choices, || {
            tests::set(&mut other, "OTHER", "save during confirmation");
            true
        })
        .expect("changed");
    let Resolution::Changed { review } = changed else {
        panic!("lost a concurrent save")
    };
    assert_ne!(before.digest, review.digest);
    assert_eq!(before.conflicts[0].id, review.conflicts[0].id);
    a.check_value("KEY", "here");
    a.check_value("OTHER", "save during confirmation");
    a.settle(&review, &choices);
    a.check_value("KEY", "there");
}

#[test]
fn repeated_pulls_retain_the_base_for_a_later_remote_delete() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    tests::set(&mut a.store, "KEY", "initial");
    a.push();
    b.pull();
    tests::set(&mut a.store, "KEY", "local");
    a.pull();
    a.pull();
    assert!(a.review().conflicts.is_empty());
    b.delete("KEY", true);
    b.push();
    let review = a.review();
    assert_eq!(review.conflicts.len(), 1);
    assert_eq!(review.conflicts[0].remote.state, "deleted");
    a.settle(&review, &select(&review, |_| Choice::Local));
    b.pull();
    b.check_value("KEY", "local");
}

#[test]
fn choices_cannot_deliver_a_separate_pending_access_change() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    tests::set(&mut owner.store, "KEY", "initial");
    owner.push();
    peer.pull();
    tests::set(&mut owner.store, "KEY", "local");
    tests::set(&mut peer.store, "KEY", "remote");
    peer.push();
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    assert_eq!(owner.review().conflicts.len(), 1);
    owner
        .sync
        .approve(&mut owner.store, &joining.id, &joining.code)
        .expect("stage device approval");
    let before = owner.review();
    let choices = select(&before, |_| Choice::Both);
    let saves = owner.store.change_count();
    let head = owner.sync.git.remote_head();
    let refused = owner
        .sync
        .resolve_conflicts(&mut owner.store, &before.digest, &choices)
        .expect_err("do not publish access changes");
    assert_eq!(refused.code, "CONTROL_PENDING");
    let status = owner.sync.status_remote(&mut owner.store).expect("status");
    assert_eq!(status["state"], "CONFLICTS_PENDING");
    assert_eq!(status["controlPending"], true);
    assert!(str_of(&status, "detail").contains("sync cancel"));
    assert_eq!(owner.store.change_count(), saves);
    assert_eq!(owner.sync.git.remote_head(), head);
    assert!(owner.index().control_pending());
    let refused = owner
        .sync
        .push_remote(&mut owner.store, None)
        .expect_err("a pending approval cannot carry an unresolved edit");
    assert_eq!((refused.code, refused.conflicts), ("CONFLICTS_PENDING", 1));
    assert!(owner.index().control_pending());
    assert_eq!(owner.sync.git.remote_head(), head);
    peer.pull();
    peer.check_value("KEY", "remote");
    assert!(!peer
        .sync
        .read_history()
        .expect("authority")
        .devices
        .contains_key(&joining.id));
    owner.sync.cancel_control(&mut owner.store).expect("cancel");
    let review = owner.review();
    owner.settle(&review, &choices);
    peer.pull();
    peer.check_value("KEY_COPY", "remote");
    assert!(!peer
        .sync
        .read_history()
        .expect("authority")
        .devices
        .contains_key(&joining.id));
}

#[test]
fn a_prepared_approval_can_be_canceled_but_cannot_be_retried_over_a_dispute() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    tests::set(&mut owner.store, "KEY", "base");
    owner.push();
    peer.pull();
    tests::set(&mut peer.store, "KEY", "remote");
    peer.push();
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    // The remote edit is one-sided until the vault gets its own edit.
    assert!(owner.review().conflicts.is_empty());
    owner.git(&["config", "remote.origin.receivepack", "false"]);
    let rejected = Action::Approve
        .run(&mut owner, &joining)
        .expect("prepare approval");
    assert_eq!(rejected["code"], "PUSH_REJECTED");
    tests::set(&mut owner.store, "KEY", "local");
    owner.restart();
    let head = owner.sync.git.remote_head();
    let err = owner
        .sync
        .push_remote(&mut owner.store, None)
        .expect_err("retry");
    assert_eq!(err.code, "CONFLICTS_PENDING");
    assert_eq!(owner.sync.git.remote_head(), head);
    // Cancellation can publish only the signed abandonment. Test both a
    // failed delivery and the resumed cancellation after a restart.
    let pending = owner.sync.cancel_control(&mut owner.store).expect("cancel");
    assert_eq!(pending["cancelPending"], true);
    owner.restart();
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    let err = owner
        .sync
        .push_remote(&mut owner.store, None)
        .expect_err("manual push");
    assert_eq!(err.code, "CONFLICTS_PENDING");
    let canceled = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("retry cancel");
    assert_eq!(canceled["canceled"], true);
    peer.pull();
    peer.check_value("KEY", "remote");
    assert!(!peer
        .sync
        .read_history()
        .expect("authority")
        .devices
        .contains_key(&joining.id));
    owner.check_value("KEY", "local");
    let review = owner.review();
    assert_eq!(review.conflicts.len(), 1);
    owner.settle(&review, &select(&review, |_| Choice::Remote));
    owner.check_value("KEY", "remote");
}

#[test]
fn delivery_failure_is_a_saved_decision_and_retry_does_not_duplicate_copies() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    tests::set(&mut a.store, "KEY", "initial");
    a.push();
    b.pull();
    tests::set(&mut a.store, "KEY", "local");
    tests::set(&mut b.store, "KEY", "remote");
    b.push();
    let before = a.review();
    let choices = select(&before, |_| Choice::Both);
    let saves = a.store.change_count();
    a.git(&["config", "remote.origin.receivepack", "false"]);
    let out = a
        .sync
        .resolve_conflicts(&mut a.store, &before.digest, &choices)
        .expect("save");
    assert!(matches!(
        out,
        Resolution::Saved {
            delivered: false,
            warning: Some(_),
            ..
        }
    ));
    assert_eq!(a.store.change_count(), saves + 1);
    a.check_value("KEY_COPY", "remote");
    a.git(&["config", "--unset", "remote.origin.receivepack"]);
    a.restart();
    let again = a
        .sync
        .resolve_conflicts(&mut a.store, &before.digest, &choices)
        .expect("refresh");
    assert!(matches!(again, Resolution::Changed { .. }));
    assert_eq!(a.store.change_count(), saves + 1);
    a.push();
    b.pull();
    b.check_value("KEY", "local");
    b.check_value("KEY_COPY", "remote");
    assert_eq!(b.store.list_items("Example").expect("items").len(), 2);
}

#[test]
fn viewing_or_refusing_a_pull_never_turns_a_conflict_into_a_push() {
    for view in [true, false] {
        let root = tempfile::tempdir().expect("temporary home");
        let (mut a, mut b) = pair(root.path());
        tests::set(&mut a.store, "KEY", "base");
        a.push();
        b.pull();
        tests::set(&mut a.store, "KEY", "local");
        tests::set(&mut b.store, "KEY", "remote");
        b.push();
        let head = b.sync.git.head();
        let saves = a.store.change_count();
        let counter = a.index().last_push.expect("counter").counter;
        let behind = a.sync.push_remote(&mut a.store, None).expect_err("behind");
        assert_eq!(behind.code, "BEHIND_REMOTE");
        if view {
            assert_eq!(a.review().conflicts.len(), 1);
        } else {
            let refused = a
                .sync
                .pull_remote(&mut a.store, false)
                .expect_err("conflict");
            assert_eq!(refused.code, "CONFLICTS_PENDING");
        }
        assert_eq!(a.sync.git.head(), head);
        a.restart();
        let refused = a
            .sync
            .push_remote(&mut a.store, None)
            .expect_err("must review");
        assert_eq!((refused.code, refused.conflicts), ("CONFLICTS_PENDING", 1));
        // The autosync staging API must also check at the point of writing.
        let Err(refusal) = a.sync.stage_push(&a.store, None) else {
            panic!("autosync staged an unresolved edit");
        };
        assert_eq!(refusal.code, "CONFLICTS_PENDING");
        assert_eq!(a.store.change_count(), saves);
        assert_eq!(a.index().last_push.expect("counter").counter, counter);
        assert_eq!(a.sync.git.head(), head);
        assert!(a.sync.unsent().expect("clean checkout").is_empty());
        a.check_value("KEY", "local");
        b.pull();
        b.check_value("KEY", "remote");
        let review = a.review();
        a.settle(&review, &select(&review, |_| Choice::Remote));
        a.check_value("KEY", "remote");
        b.pull();
        b.check_value("KEY", "remote");
    }
}

#[test]
fn accepting_equal_revision_local_winners_survives_a_restart_and_ordinary_push() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    tests::set(&mut a.store, "KEY", "base");
    a.push();
    b.pull();
    for (peer, time, value) in [
        (&mut a, "2026-05-02T00:00:00.000Z", "local"),
        (&mut b, "2026-05-01T00:00:00.000Z", "remote"),
    ] {
        peer.change("KEY", |r| {
            r.value = value.into();
            r.updated_at = time.into();
        });
    }
    b.push();
    let review = a.review();
    assert_eq!(review.conflicts[0].newer, Choice::Local);
    b.check_value("KEY", "remote");
    a.sync
        .pull_remote(&mut a.store, true)
        .expect("accept winners");
    a.restart();
    a.pull();
    assert!(a.review().conflicts.is_empty());
    a.push();
    b.pull();
    b.check_value("KEY", "local");
}

#[test]
fn independent_creations_can_be_resolved_alongside_an_edit_without_losing_either_id() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    tests::set(&mut a.store, "KEY", "base");
    tests::set(&mut a.store, "NEW_COPY", "reserved");
    a.push();
    b.pull();
    for (peer, value) in [(&mut a, "synthetic-here"), (&mut b, "synthetic-there")] {
        for key in ["KEY", "NEW", "KEEP_HERE", "KEEP_THERE"] {
            tests::set(&mut peer.store, key, value);
        }
    }
    b.store
        .add_attachment("Example", "NEW", "example.txt", b"fixture", HUMAN)
        .expect("bound to the second item");
    let item = |p: &Peer, key: &str| {
        p.store
            .find_item("Example", key)
            .expect("lookup")
            .expect("item")
    };
    let (here, there) = (item(&a, "NEW"), item(&b, "NEW"));
    b.push();
    let saves = a.store.change_count();
    let review = a.review();
    assert_eq!(review.conflicts.len(), 4);
    assert_eq!(
        review.conflicts.iter().filter(|c| c.separate_items).count(),
        3
    );
    let new = review
        .conflicts
        .iter()
        .find(|r| r.local.key == "NEW")
        .expect("named collision");
    assert!(new.separate_items && !new.copy_omits_attachments);
    assert_eq!(new.local.project, "Example");
    assert_eq!(new.both_name, "NEW_COPY_2");
    assert!(!json!(&review).to_string().contains("synthetic-"));
    for (side, value) in [
        (Side::Local, "synthetic-here"),
        (Side::Remote, "synthetic-there"),
    ] {
        let opened = a
            .sync
            .reveal_conflict(&mut a.store, &new.id, side)
            .expect("reveal selected side");
        assert!(opened.open()["value"] == value);
    }
    let err = a
        .sync
        .push_remote(&mut a.store, None)
        .expect_err("still undecided");
    assert_eq!((err.code, err.conflicts), ("CONFLICTS_PENDING", 4));
    assert_eq!(a.store.change_count(), saves);
    b.check_value("NEW", "synthetic-there");
    a.settle(
        &review,
        &select(&review, |key| match key {
            "NEW" => Choice::Both,
            "KEEP_HERE" => Choice::Local,
            _ => Choice::Remote,
        }),
    );
    b.pull();
    for peer in [&mut a, &mut b] {
        assert!(peer.review().conflicts.is_empty());
        peer.check_value("NEW", "synthetic-here");
        peer.check_value("NEW_COPY", "reserved");
        peer.check_value("NEW_COPY_2", "synthetic-there");
        assert_eq!(item(peer, "NEW").id, here.id);
        assert_eq!(item(peer, "NEW_COPY_2").id, there.id);
        assert_eq!(item(peer, "NEW_COPY_2").attachments.len(), 1);
        peer.check_value("KEY", "synthetic-there");
        peer.check_value("KEEP_HERE", "synthetic-here");
        peer.check_value("KEEP_THERE", "synthetic-there");
        assert_eq!(peer.store.list_trash(HUMAN).expect("trash").len(), 2);
    }
    for (key, value) in [
        ("KEEP_HERE_COPY", "synthetic-there"),
        ("KEEP_THERE_COPY", "synthetic-here"),
    ] {
        a.store
            .restore_item("Example", key, HUMAN)
            .expect("recover loser");
        a.check_value(key, value);
    }
}

#[test]
fn an_unrelated_rename_collision_names_the_project_and_key_before_confirmation() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    tests::set(&mut a.store, "KEY", "base");
    tests::set(&mut a.store, "OLD", "original");
    a.push();
    b.pull();
    tests::set(&mut a.store, "KEY", "synthetic-here");
    a.change("OLD", |r| r.key = "NEW".into());
    tests::set(&mut b.store, "KEY", "synthetic-there");
    tests::set(&mut b.store, "NEW", "synthetic-added");
    b.push();
    let saves = a.store.change_count();
    let error = a.sync.conflicts(&mut a.store).expect_err("name conflict");
    assert!(error.message.contains("Example") && error.message.contains("NEW"));
    assert!(error.message.contains("Rename") && !error.message.contains("synthetic-"));
    assert_eq!(a.store.change_count(), saves);
    a.change("NEW", |r| r.key = "NEW_HERE".into());
    let review = a.review();
    assert_eq!(review.conflicts.len(), 1);
    a.settle(&review, &select(&review, |_| Choice::Remote));
    b.pull();
    b.check_value("NEW", "synthetic-added");
    b.check_value("NEW_HERE", "original");
}

#[test]
fn a_current_holder_can_review_and_finish_an_incomplete_project_rotation() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    let mut c = Peer::new(root.path(), "Outside");
    c.request(&a);
    a.pull();
    a.sync
        .approve_role(&mut a.store, &c.id, &c.code, Role::Owner)
        .expect("second owner");
    a.push();
    b.pull();
    c.pull();
    tests::set(&mut a.store, "KEY", "base");
    a.sync
        .scope_set(&mut a.store, "Example", &["Owner".into(), "Peer".into()])
        .expect("initial audience");
    a.push();
    b.pull();
    c.pull();
    assert!(c.store.find_project("Example").expect("projects").is_none());
    let tag = a.sync.scope_show(&a.store, "Example").expect("scope")["tag"]
        .as_str()
        .expect("tag")
        .to_owned();
    tests::set(&mut b.store, "KEY", "local");
    tests::set(&mut a.store, "KEY", "remote");
    a.push();
    c.pull();
    let rotation = c
        .sync
        .scope_set(&mut c.store, &tag, &["Peer".into()])
        .expect("owner cannot rewrap");
    assert_eq!(rotation["pendingRotation"], 1);
    let review = b.review();
    assert_eq!(review.conflicts.len(), 1);
    assert_eq!(review.conflicts[0].remote.device, "Owner");
    assert!(c.review().conflicts.is_empty());
    assert!(c
        .sync
        .reveal_conflict(&mut c.store, &review.conflicts[0].id, Side::Remote)
        .is_err());
    b.settle(&review, &select(&review, |_| Choice::Both));
    b.check_value("KEY", "local");
    b.check_value("KEY_COPY", "remote");
    c.pull();
    assert_eq!(
        c.sync.scope_show(&c.store, &tag).expect("scope")["pendingRotation"],
        0
    );
    assert!(c.store.find_project("Example").expect("projects").is_none());
    assert!(c
        .sync
        .verify_manifests(&c.store, true)
        .expect("verify rotation")
        .is_empty());
}
