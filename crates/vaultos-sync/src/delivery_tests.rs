//! Independent synthetic vaults and checkouts sharing one local bare remote.

use super::*;

#[path = "activity/git_tests.rs"]
mod activity_tests;
#[path = "delivery_tests/approvals.rs"]
mod approvals;
#[path = "delivery_tests/handover.rs"]
mod handover;
#[path = "delivery_tests/product.rs"]
mod product;

struct Peer {
    store: Store,
    sync: Sync,
    id: String,
    code: String,
}

impl Peer {
    fn new(root: &Path, name: &str) -> Self {
        let repo = root.join(format!("checkout-{name}"));
        let remote = root.join("remote.git");
        git::prepare(&repo, remote.to_str().expect("path"), false).expect("checkout");
        let (store, sync, identity) = tests::device(root, name, &repo, name);
        Self {
            store,
            sync,
            id: str_of(&identity, "id").into(),
            code: str_of(&identity, "code").into(),
        }
    }

    fn push(&mut self) -> Value {
        let out = self.sync.push_remote(&mut self.store, None).expect("push");
        assert_eq!(out["delivered"], true, "{out}");
        out
    }

    fn pull(&mut self) {
        self.sync.pull_remote(&mut self.store, false).expect("pull");
    }

    fn request(&mut self, owner: &Self) {
        self.sync
            .approve(&mut self.store, &owner.id, &owner.code)
            .expect("pin owner");
        assert_eq!(self.push()["pending"], true);
    }

    fn heartbeat(&self) -> String {
        format!("peers/{}.json", self.id)
    }

    fn change_heartbeat(&self, field: &str, value: Value) {
        let path = self.sync.rel(&self.heartbeat());
        let mut signed = read_json(&path, MAX_SMALL).expect("report");
        signed["beat"][field] = value;
        let keys = self.sync.keys(&self.store).expect("keys");
        signed["signature"] = json!(keys.sign(HEARTBEAT_CONTEXT, &signed["beat"]));
        write_json(&path, &signed).expect("updated report");
    }
}

fn pair(root: &Path) -> (Peer, Peer) {
    assert!(std::process::Command::new("git")
        .args(["init", "--quiet", "--bare", "-b", "main"])
        .arg(root.join("remote.git"))
        .status()
        .expect("init")
        .success());
    let mut owner = Peer::new(root, "Owner");
    owner.push();
    let mut peer = Peer::new(root, "Peer");
    peer.request(&owner);
    owner.pull();
    owner
        .sync
        .approve(&mut owner.store, &peer.id, &peer.code)
        .expect("admit");
    owner.push();
    peer.pull();
    peer.push();
    owner.pull();
    (owner, peer)
}

#[test]
fn idle_polls_commit_only_changed_or_expired_heartbeats() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut a, mut b) = pair(root.path());
    let head = a.sync.git.head().expect("published");
    let keys = a.sync.keys(&a.store).expect("keys");
    let snapshot = tests::manifest(&a.sync, &keys);
    let report = a.sync.rel(&a.heartbeat());
    let previous = read_json(&report, MAX_SMALL).expect("report");
    for peer in [&mut a, &mut b] {
        peer.pull();
        assert_eq!(peer.push()["committed"], false);
        assert_eq!(peer.sync.git.head().as_ref(), Some(&head));
    }
    assert_eq!(read_json(&report, MAX_SMALL).expect("unchanged"), previous);
    // Freshness is measured from the last signed report, not the last poll.
    let minutes_ago = |minutes| {
        json!(vaultos_core::model::iso(
            time::OffsetDateTime::now_utc() - time::Duration::minutes(minutes)
        ))
    };
    let recent = minutes_ago(14);
    a.change_heartbeat("at", recent.clone());
    a.sync.publish_heartbeat(&a.store).expect("fresh");
    assert_eq!(
        read_json(&report, MAX_SMALL).expect("fresh")["beat"]["at"],
        recent
    );
    let expired = minutes_ago(16);
    a.change_heartbeat("at", expired.clone());
    a.sync.publish_heartbeat(&a.store).expect("expired");
    assert_ne!(
        read_json(&report, MAX_SMALL).expect("refreshed")["beat"]["at"],
        expired
    );
    // Simulate a previous signed report that advertised a now-lost address.
    a.change_heartbeat("nudge", json!("100.64.1.2:41739"));
    a.sync.publish_heartbeat(&a.store).expect("address changed");
    let updated = read_json(&report, MAX_SMALL).expect("updated");
    assert!(updated["beat"]["nudge"].is_null());
    assert!(verify_signed(
        &keys.signing_public(),
        HEARTBEAT_CONTEXT,
        &updated["beat"],
        str_of(&updated, "signature")
    ));

    // Make the last report stale without waiting for a real refresh interval.
    a.change_heartbeat("at", json!("2000-01-01T00:00:00.000Z"));
    assert!(
        a.sync
            .git
            .commit_paths(&[a.heartbeat()], "old heartbeat", &[])
            .ok
    );
    assert!(a.sync.git.push().ok);
    b.pull();
    assert!(b
        .sync
        .peer_problems(&b.store)
        .iter()
        .any(|p| p.contains("has not reported")));
    assert_eq!(a.push()["committed"], true);
    assert_eq!(tests::manifest(&a.sync, &keys), snapshot);
    b.pull();
    let peers = b.sync.read_peers(&b.store).expect("peers");
    assert_eq!(peers[0]["verified"], true);
    assert_eq!(peers[0]["ageHours"], 0.0);
    assert!(b.sync.peer_problems(&b.store).is_empty());
    assert_eq!(b.push()["committed"], false);
    assert_eq!(a.push()["committed"], false);
}

impl Peer {
    fn index(&self) -> Index {
        self.sync
            .read_index(&self.sync.keys(&self.store).expect("keys"))
            .expect("authenticated index")
    }

    fn pins(&self) -> Value {
        let mut idx = self.index();
        idx.transition = None;
        idx.discarded_changes.clear();
        idx.control_audit.clear();
        idx.mac = None;
        json!(idx)
    }

    fn commit_heartbeat(&self) {
        self.change_heartbeat("at", json!(now_iso()));
        let committed = self
            .sync
            .git
            .commit_paths(&[self.heartbeat()], "peer heartbeat", &[]);
        assert!(committed.ok && committed.committed, "{committed:?}");
    }

    fn git(&self, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(self.sync.repo())
            .status()
            .expect("git");
        assert!(status.success(), "{args:?}");
    }

    fn restart(&mut self) {
        let repo = self.sync.repo().to_owned();
        self.sync = Sync::new(self.store.data_dir(), &repo);
    }
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Pair,
    Approve,
    Scope,
    Role,
    Remove,
}

impl Action {
    fn run(self, owner: &mut Peer, target: &Peer) -> Result<Value> {
        match self {
            Action::Pair | Action::Approve => {
                let before = owner.pins();
                if matches!(self, Action::Pair) {
                    let reviewed = owner.sync.scope_list(&owner.store)?["projects"]
                        .as_array()
                        .expect("projects")
                        .iter()
                        .map(|p| str_of(p, "tag").to_owned())
                        .collect::<Vec<_>>();
                    owner.sync.pair_server(
                        &mut owner.store,
                        &target.id,
                        &target.code,
                        &reviewed,
                        &[],
                    )?;
                } else {
                    owner
                        .sync
                        .approve(&mut owner.store, &target.id, &target.code)?;
                }
                assert_eq!(owner.pins(), before, "staged approval advanced the pins");
                assert!(owner.index().transition.is_some());
                owner.sync.push_remote(&mut owner.store, None)
            }
            Action::Scope => owner
                .sync
                .scope_set(&mut owner.store, "Example", &["Owner".into()]),
            Action::Role => owner
                .sync
                .set_role(&mut owner.store, &target.id, Role::Owner),
            Action::Remove => {
                Ok(owner.sync.untrust_remote(&mut owner.store, &target.id)?["push"].take())
            }
        }
    }
}

fn race(action: Action) {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    tests::set(&mut owner.store, "EXAMPLE", "synthetic-only");
    owner.push();
    peer.pull();
    peer.push();
    owner.pull();
    let mut joining = None;
    if matches!(action, Action::Pair | Action::Approve) {
        let mut request = Peer::new(root.path(), "Joining");
        request.request(&owner);
        owner.pull();
        peer.pull();
        joining = Some(request);
    }
    let target = joining.as_ref().unwrap_or(&peer);
    let base = owner.sync.git.head();
    let pins = owner.pins();
    // Git calls the receive program only after the owner has finished
    // signing and committing. Publish the peer's real signed heartbeat
    // immediately before the bare repository advertises its new tip.
    peer.commit_heartbeat();
    let script = owner.sync.repo().join("competing-push.sh");
    std::fs::write(
        &script,
        r#"set -eu
git -C ../checkout-Peer push --quiet origin HEAD:main
exec git-receive-pack "$@"
"#,
    )
    .expect("write synthetic transport");
    owner.git(&[
        "config",
        "remote.origin.receivepack",
        "sh ./competing-push.sh",
    ]);
    let lost = action.run(&mut owner, target).expect("delivery receipt");
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    assert_eq!(lost["delivered"], false, "{action:?} {lost}");
    assert_eq!(lost["code"], "REMOTE_CHANGED", "{action:?} {lost}");
    assert!(str_of(&lost, "error").contains("run the change again"));
    assert_eq!(owner.sync.git.remote_head(), peer.sync.git.head());
    assert_eq!(owner.sync.git.head(), base, "live branch unchanged");
    assert_eq!(
        owner.pins(),
        pins,
        "all old pins and merge baselines survive"
    );
    assert!(owner.index().transition.is_none());
    assert!(script.is_file(), "an unrelated local file must survive");
    assert!(owner.sync.unsent().expect("clean checkout").is_empty());
    owner.pull();
    owner.push();
    let retried = action.run(&mut owner, target).expect("retry");
    assert_eq!(retried["delivered"], true, "{action:?} {retried}");
    assert!(owner.index().transition.is_none());
    let auth = owner.sync.read_history().expect("verified history");
    assert_eq!(owner.index().authority.as_deref(), Some(auth.head()));
    match action {
        Action::Pair | Action::Approve => {
            assert_eq!(auth.devices[&target.id].role, Role::AgentServer)
        }
        Action::Scope => {
            let scope = owner
                .sync
                .scope_show(&owner.store, "Example")
                .expect("scope");
            assert_eq!(scope["devices"], json!([owner.id]));
        }
        Action::Role => assert_eq!(auth.devices[&target.id].role, Role::Owner),
        Action::Remove => {
            assert!(auth.removed.contains_key(&target.id));
            assert!(owner.index().confirmed.contains(&target.id));
        }
    }
}

#[test]
fn guided_pair_recovers_from_a_competing_heartbeat() {
    race(Action::Pair);
}
#[test]
fn approval_recovers_from_a_competing_heartbeat() {
    race(Action::Approve);
}
#[test]
fn scope_rotation_recovers_from_a_competing_heartbeat() {
    race(Action::Scope);
}
#[test]
fn role_change_recovers_from_a_competing_heartbeat() {
    race(Action::Role);
}
#[test]
fn removal_recovers_from_a_competing_heartbeat() {
    race(Action::Remove);
}

#[test]
fn approval_fetches_again_after_review_and_discards_a_stale_uncommitted_change() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    owner.pull();
    peer.pull();
    let reviewed = owner.sync.scope_list(&owner.store).expect("review");
    assert_eq!(reviewed["projects"], json!([]));
    peer.commit_heartbeat();
    assert!(peer.sync.git.push().ok);
    owner
        .sync
        .pair_server(&mut owner.store, &joining.id, &joining.code, &[], &[])
        .expect("fresh approval");
    assert_eq!(
        owner.sync.git.head(),
        peer.sync.git.head(),
        "refetched before signing"
    );
    let pins = owner.pins();
    assert_eq!(
        owner
            .sync
            .status_remote(&mut owner.store)
            .expect("pending status")["state"],
        "CONTROL_PENDING"
    );
    peer.commit_heartbeat();
    assert!(peer.sync.git.push().ok);
    owner.restart();
    // A pull-only nudge between Trust and Push must not consume the
    // pending change or let the next Push claim it reached the remote.
    owner.pull();
    assert!(owner.index().transition.is_some());
    let error = owner
        .sync
        .push_remote(&mut owner.store, None)
        .expect_err("stale approval");
    assert_eq!(error.code, "REMOTE_CHANGED");
    assert_eq!(owner.pins(), pins);
    assert!(owner.index().transition.is_none());
    owner.pull();
    owner.push();
    let out = Action::Approve.run(&mut owner, &joining).expect("retry");
    assert_eq!(out["delivered"], true);
}

#[test]
fn an_open_project_created_during_the_pairing_prompt_requires_another_review() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    owner.pull();
    peer.pull();
    assert_eq!(
        owner.sync.scope_list(&owner.store).expect("review")["projects"],
        json!([])
    );
    tests::set(&mut peer.store, "EXAMPLE", "synthetic-only");
    peer.push();
    let error = owner
        .sync
        .pair_server(&mut owner.store, &joining.id, &joining.code, &[], &[])
        .expect_err("the reviewed audience grew");
    assert!(error.message.contains("Review the projects again"));
    assert!(!owner
        .sync
        .read_history()
        .expect("history")
        .devices
        .contains_key(&joining.id));
    assert!(owner.index().transition.is_none());
    owner.pull();
    assert_eq!(
        Action::Pair
            .run(&mut owner, &joining)
            .expect("review again")["delivered"],
        true
    );
}

#[test]
fn an_interrupted_trust_losing_to_a_heartbeat_keeps_the_vault_edit_and_old_pins() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    let identity = joining.sync.identity(&joining.store).expect("request");
    owner
        .sync
        .trust(
            &mut owner.store,
            &identity,
            &joining.code,
            Role::AgentServer,
        )
        .expect("trust signed request");
    let pins = owner.pins();
    tests::set(&mut owner.store, "WAITING", "synthetic-only");
    let staged = owner
        .sync
        .stage_push(&owner.store, None)
        .expect("committed");
    assert_eq!(staged.wrote.written, 1);
    assert_eq!(owner.pins(), pins);
    drop(staged);
    peer.pull();
    peer.commit_heartbeat();
    assert!(peer.sync.git.push().ok);
    owner.restart();
    let error = owner
        .sync
        .push_remote(&mut owner.store, None)
        .expect_err("lost race");
    assert_eq!(error.code, "REMOTE_CHANGED");
    assert_eq!(owner.pins(), pins);
    assert!(owner.index().transition.is_none());
    owner.pull();
    assert_eq!(owner.push()["written"], 1);
    assert!(!owner
        .sync
        .read_history()
        .expect("history")
        .devices
        .contains_key(&joining.id));
    owner
        .sync
        .trust(
            &mut owner.store,
            &identity,
            &joining.code,
            Role::AgentServer,
        )
        .expect("retry");
    owner.push();
    joining.pull();
    assert!(joining
        .store
        .find_item("Example", "WAITING")
        .expect("item")
        .is_some());
}

#[test]
fn a_committed_control_can_resume_or_recognize_delivery_after_an_interruption() {
    for delivered in [false, true] {
        let root = tempfile::tempdir().expect("temporary home");
        let (mut owner, mut peer) = pair(root.path());
        let mut joining = Peer::new(root.path(), "Joining");
        joining.request(&owner);
        owner
            .sync
            .approve(&mut owner.store, &joining.id, &joining.code)
            .expect("approve without an earlier fetch");
        let pins = owner.pins();
        let base = owner.sync.git.head().expect("base");
        let staged = owner.sync.stage_push(&owner.store, None).expect("commit");
        let commit = staged
            .commit
            .as_ref()
            .and_then(|c| c.sha.clone())
            .expect("tip");
        assert_eq!(owner.pins(), pins);
        assert_eq!(owner.sync.git.head().as_ref(), Some(&base));
        if delivered {
            // Stop after Git accepted the commit but before the index advanced.
            assert!(owner.sync.git.push_control(&base, &commit).ok);
            peer.pull();
            peer.commit_heartbeat();
            assert!(peer.sync.git.push().ok);
        }
        drop(staged);
        owner.restart();
        if delivered {
            owner.pull();
            assert_eq!(owner.sync.git.head(), peer.sync.git.head());
        } else {
            let out = owner.push();
            assert_eq!(out["sourceCommit"], commit);
        }
        assert!(owner.index().transition.is_none());
        assert_ne!(owner.pins(), pins);
        joining.pull();
        owner.pull();
        owner.push();
    }
}

#[test]
fn a_pending_approval_preserves_local_changes_and_a_delivered_one_rejects_rollback() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, _) = pair(root.path());
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    owner
        .sync
        .approve(&mut owner.store, &joining.id, &joining.code)
        .expect("approve");
    let base = owner.sync.git.head().expect("base");
    let pins = owner.pins();
    let staged = owner.sync.stage_push(&owner.store, None).expect("commit");
    owner.change_heartbeat("at", json!("2000-01-01T00:00:00.000Z"));
    let blocked = owner.sync.deliver(&staged);
    assert_eq!(blocked["code"], "LOCAL_SYNC_REPO_DIRTY");
    assert_eq!(owner.sync.git.remote_head(), Some(base.clone()));
    assert_eq!(
        owner.sync.unsent().expect("local edit"),
        [owner.heartbeat()]
    );
    assert_eq!(owner.pins(), pins);
    owner.git(&["restore", "--", &owner.heartbeat()]);
    owner.restart();
    owner.push();
    let delivered = owner.pins();
    assert_ne!(delivered, pins);
    owner.git(&["restore", "--source", &base, "--", AUTHORITY]);
    let refused = owner.sync.devices(&owner.store).expect_err("rollback");
    assert_eq!(refused.code, "SIGNATURE_INVALID");
    assert!(refused.message.contains("ROLLBACK"));
    assert_eq!(owner.pins(), delivered);
}

#[test]
fn an_old_prepared_index_must_cover_each_live_pin_even_without_a_lost_race_marker() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, peer) = pair(root.path());
    owner.git(&["config", "remote.origin.receivepack", "false"]);
    let pending = Action::Role.run(&mut owner, &peer).expect("proposal");
    let commit = str_of(&pending, "sourceCommit");
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    let base = owner.sync.git.head().expect("base");
    assert!(owner.sync.git.push_control(&base, commit).ok);

    // Simulate an older client that kept the proposal live while advancing
    // one pin. Each case must fail even though Git confirms the exact commit.
    let keys = owner.sync.keys(&owner.store).expect("keys");
    let original = owner.index();
    let staged_head = original
        .transition
        .as_ref()
        .expect("transition")
        .control_history()
        .expect("staged history")
        .head()
        .to_owned();
    let prev_head = owner
        .sync
        .read_history()
        .expect("live history")
        .head()
        .to_owned();
    for pin in [
        "history",
        "counter",
        "hash",
        "missing",
        "scope",
        "abandoned",
        "abandoned_replay",
    ] {
        let mut live = original.clone();
        let seen = live.seen_manifests.get_mut(&peer.id).expect("peer");
        match pin {
            "history" => live.authority = Some("a".repeat(64)),
            "counter" => seen.counter += 1,
            "hash" => seen.hash = "b".repeat(64),
            "missing" => {
                live.seen_manifests.insert("c".repeat(16), Seen::default());
            }
            "scope" => live
                .scopes
                .advance(
                    &"d".repeat(64),
                    &owner.id,
                    scope::Devices::Only(BTreeSet::from([owner.id.clone()])),
                )
                .expect("scope"),
            "abandoned" => live.abandoned_heads.push(control::AbandonedHead {
                head: "e".repeat(64),
                previous: prev_head.clone(),
            }),
            "abandoned_replay" => live.abandoned_heads.push(control::AbandonedHead {
                head: staged_head.clone(),
                previous: prev_head.clone(),
            }),
            _ => unreachable!(),
        }
        owner.sync.write_index(&keys, &mut live).expect("pin");
        let refusal = owner
            .sync
            .reconcile_control(&keys, control::Intent::Observe)
            .expect_err("reject stale staged pins");
        assert_eq!(refusal.code, "SIGNATURE_INVALID", "{pin}");
        assert!(refusal.message.contains("ROLLBACK"), "{pin}");
        assert_eq!(owner.index().mac, live.mac, "{pin}");
        assert_eq!(owner.sync.git.head().as_ref(), Some(&base));
    }
}

impl Peer {
    fn audit_actions(&self) -> Vec<(String, String)> {
        self.store
            .verify_audit()
            .expect("audit")
            .1
            .into_iter()
            .map(|e| (e.action, e.detail))
            .collect()
    }
}

#[test]
fn undelivered_removal_and_other_changes_audit_only_on_delivery_and_keep_discards_visible() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    let remote = root.path().join("remote.git");
    let remote_url = remote.to_str().expect("remote path").to_owned();
    let missing = root.path().join("unreachable.git");
    let missing_url = missing.to_str().expect("missing path").to_owned();

    // 1. Removal with an unreachable remote reports pending, writes no done audit,
    //    and stays visible after a competing push discards it and normal sync resumes.
    owner.git(&["remote", "set-url", "origin", &missing_url]);
    let offline = owner
        .sync
        .untrust_remote(&mut owner.store, &peer.id)
        .expect("offline removal");
    assert_eq!(offline["removed"], false, "{offline}");
    assert_eq!(offline["delivered"], false, "{offline}");
    assert_eq!(offline["pending"], true, "{offline}");
    assert_eq!(offline["discarded"], false, "{offline}");
    assert_eq!(offline["push"]["code"], "REMOTE_UNREACHABLE", "{offline}");
    assert!(offline["fetchError"].is_string(), "{offline}");
    assert!(!owner
        .audit_actions()
        .iter()
        .any(|(a, _)| a == "sync_untrust" || a == "sync_discard"));
    assert!(owner
        .sync
        .read_history()
        .expect("history")
        .devices
        .contains_key(&peer.id));

    owner.git(&["remote", "set-url", "origin", &remote_url]);
    peer.commit_heartbeat();
    assert!(peer.sync.git.push().ok);
    let err = owner
        .sync
        .push_remote(&mut owner.store, None)
        .expect_err("discarded removal");
    assert_eq!(err.code, "REMOTE_CHANGED");
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_discard" && d.contains("remove") && d.contains(&peer.id)));
    assert!(!owner
        .audit_actions()
        .iter()
        .any(|(a, _)| a == "sync_untrust"));
    assert!(owner
        .sync
        .read_history()
        .expect("history")
        .devices
        .contains_key(&peer.id));

    // A normal successful sync round must not clear the discard notice.
    owner.pull();
    tests::set(&mut owner.store, "AFTER_DISCARD", "synthetic-only");
    let synced = owner.push();
    assert_eq!(synced["discardedChanges"][0]["kind"], "remove");
    assert_eq!(synced["discardedChanges"][0]["id"], peer.id);
    let status = owner.sync.status_remote(&mut owner.store).expect("status");
    assert_eq!(status["state"], "CONTROL_DISCARDED", "{status}");
    assert_eq!(status["discardedChanges"][0]["id"], peer.id);

    // 2. Scope change rejected while remote fails delivery, then discarded and dismissed.
    owner.git(&["config", "remote.origin.receivepack", "false"]);
    let scope_pending = owner
        .sync
        .scope_set(&mut owner.store, "Example", &["Owner".into()])
        .expect("pending scope");
    assert_eq!(scope_pending["delivered"], false, "{scope_pending}");
    assert_eq!(scope_pending["pending"], true, "{scope_pending}");
    assert_eq!(scope_pending["discarded"], false, "{scope_pending}");
    assert!(!owner.audit_actions().iter().any(|(a, _)| a == "sync_scope"));
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    peer.pull();
    peer.commit_heartbeat();
    assert!(peer.sync.git.push().ok);
    let pulled = owner
        .sync
        .pull_remote(&mut owner.store, false)
        .expect("pull observes discard");
    assert_eq!(
        pulled["discardedChanges"]
            .as_array()
            .expect("discards")
            .len(),
        2
    );
    assert_eq!(
        owner
            .sync
            .push_remote(&mut owner.store, None)
            .expect_err("clear superseded scope")
            .code,
        "REMOTE_CHANGED"
    );
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_discard" && d.contains("scope")));
    assert!(!owner.audit_actions().iter().any(|(a, _)| a == "sync_scope"));
    let tag = str_of(
        &owner
            .sync
            .scope_show(&owner.store, "Example")
            .expect("scope"),
        "tag",
    )
    .to_owned();
    owner
        .sync
        .dismiss_discard(&mut owner.store, &format!("tag:{tag}"))
        .expect("dismiss scope discard");
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_dismiss" && d == &tag));

    // Retrying and delivering the removal clears its discard and writes sync_untrust.
    owner.pull();
    let removed = owner
        .sync
        .untrust_remote(&mut owner.store, &peer.id)
        .expect("deliver removal");
    assert_eq!(removed["removed"], true, "{removed}");
    assert_eq!(removed["delivered"], true, "{removed}");
    assert_eq!(removed["pending"], false, "{removed}");
    assert_eq!(removed["discarded"], false, "{removed}");
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_untrust" && d.contains(&peer.id)));
    let final_status = owner.sync.status_remote(&mut owner.store).expect("status");
    assert_eq!(final_status["state"], "IN_SYNC", "{final_status}");
    assert_eq!(final_status["discardedChanges"], json!([]));

    // 3. Approval staged, push fails while remote unreachable, then discarded.
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    owner.pull();
    let approved = owner
        .sync
        .approve(&mut owner.store, &joining.id, &joining.code)
        .expect("stage approval");
    assert_eq!(approved["pending"], true);
    assert_eq!(approved["delivered"], false);
    assert!(!owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_trust" && d.contains(&joining.id)));
    owner.git(&["remote", "set-url", "origin", &missing_url]);
    let offline_push = owner
        .sync
        .push_remote(&mut owner.store, None)
        .expect("offline push");
    assert_eq!(offline_push["delivered"], false);
    assert_eq!(offline_push["pending"], true);
    assert_eq!(offline_push["code"], "REMOTE_UNREACHABLE");
    assert!(!owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_trust" && d.contains(&joining.id)));
    owner.git(&["remote", "set-url", "origin", &remote_url]);
    let delivered_join = owner.push();
    assert_eq!(delivered_join["delivered"], true);
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_trust" && d.contains(&joining.id)));
}

#[test]
fn interrupted_worktree_registration_is_cleared_without_touching_unrelated_worktrees() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, _) = pair(root.path());
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    owner.pull();

    // Register an unrelated missing worktree created outside VaultOS.
    let unrelated = root.path().join("user-worktree");
    let base = owner.sync.git.head().expect("base");
    owner.git(&[
        "worktree",
        "add",
        "--quiet",
        "--detach",
        unrelated.to_str().expect("path"),
        &base,
    ]);
    std::fs::remove_dir_all(&unrelated).expect("simulate missing external worktree");
    let worktrees_dir = owner.sync.repo().join(".git/worktrees");
    let external_admin = worktrees_dir.join("user-worktree");
    assert!(external_admin.is_dir(), "external worktree registered");

    // Stage an approval, then simulate Git being killed partway through creating
    // VaultOS's detached staging worktree: directory missing, admin entry locked.
    owner
        .sync
        .approve(&mut owner.store, &joining.id, &joining.code)
        .expect("stage approval");
    let generation = str_of(
        &owner.index().transition.expect("transition").marker,
        "generation",
    )
    .to_owned();
    let stage_dir = owner
        .store
        .data_dir()
        .join(format!("sync-control-{generation}"));
    let stage_checkout = stage_dir.join("checkout");
    owner.git(&[
        "worktree",
        "add",
        "--quiet",
        "--detach",
        stage_checkout.to_str().expect("stage checkout"),
        &base,
    ]);
    std::fs::remove_dir_all(&stage_dir).expect("simulate interrupted worktree creation");
    let stale_admin = worktrees_dir.join("checkout");
    assert!(stale_admin.is_dir(), "stale VaultOS worktree registered");
    std::fs::write(stale_admin.join("locked"), b"initializing\n").expect("simulate lock");

    // Plain `git worktree add` would fail with "missing but already registered worktree".
    // VaultOS unregisters only its own stale worktree and completes delivery.
    let pushed = owner.push();
    assert_eq!(pushed["delivered"], true, "{pushed}");
    assert!(
        !stale_admin.exists(),
        "VaultOS's stale worktree must be unregistered"
    );
    assert!(
        external_admin.is_dir(),
        "unrelated worktrees must not be pruned"
    );
    assert!(owner
        .sync
        .read_history()
        .expect("history")
        .devices
        .contains_key(&joining.id));
}

#[test]
fn cancel_control_abandons_undelivered_change_cleans_stale_worktree_and_refuses_delivered_one() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, peer) = pair(root.path());
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    owner.pull();

    // Stage approval + simulate a stale worktree entry, then cancel.
    owner
        .sync
        .approve(&mut owner.store, &joining.id, &joining.code)
        .expect("stage approval");
    let pins = owner.pins();
    let base = owner.sync.git.head().expect("base");
    let generation = str_of(
        &owner.index().transition.expect("transition").marker,
        "generation",
    )
    .to_owned();
    let stage_dir = owner
        .store
        .data_dir()
        .join(format!("sync-control-{generation}"));
    let stage_checkout = stage_dir.join("checkout");
    owner.git(&[
        "worktree",
        "add",
        "--quiet",
        "--detach",
        stage_checkout.to_str().expect("stage checkout"),
        &base,
    ]);
    std::fs::remove_dir_all(&stage_dir).expect("remove checkout");
    let stale_admin = owner.sync.repo().join(".git/worktrees/checkout");
    assert!(stale_admin.is_dir());

    let canceled = owner.sync.cancel_control(&mut owner.store).expect("cancel");
    assert_eq!(canceled["canceled"], true, "{canceled}");
    assert_eq!(canceled["change"]["kind"], "trust");
    assert_eq!(canceled["change"]["id"], joining.id);
    assert!(!stale_admin.exists());
    assert!(owner.index().transition.is_none());
    assert_eq!(owner.pins(), pins);
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_cancel" && d.contains(&joining.id)));
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );
    assert!(owner.sync.cancel_control(&mut owner.store).is_err());

    // A prepared change that actually reached the remote cannot be canceled.
    owner.git(&["config", "remote.origin.receivepack", "false"]);
    let pending = Action::Role.run(&mut owner, &peer).expect("prepared role");
    let commit = str_of(&pending, "sourceCommit");
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    assert!(owner.sync.git.push_control(&base, commit).ok);
    let already = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("truthful delivered report");
    assert_eq!(already["canceled"], false, "{already}");
    assert_eq!(already["cancelPending"], false, "{already}");
    assert_eq!(already["delivered"], true, "{already}");
    assert_eq!(already["deliveredOnRemote"], true, "{already}");
    assert!(
        str_of(&already, "error").contains("already delivered"),
        "{already}"
    );
    assert!(owner.index().transition.is_none());
    assert_eq!(
        owner.sync.read_history().expect("history").devices[&peer.id].role,
        Role::Owner
    );
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_role" && d.contains(&peer.id)));
}

#[test]
fn refuses_symlinked_staging_checkout_or_folder_without_touching_target_worktree() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, _) = pair(root.path());
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    owner.pull();

    // Create an unrelated worktree with an uncommitted file that must survive.
    let victim = root.path().join("victim-worktree");
    let base = owner.sync.git.head().expect("base");
    owner.git(&[
        "worktree",
        "add",
        "--quiet",
        "--detach",
        victim.to_str().expect("victim path"),
        &base,
    ]);
    let precious = victim.join("precious.txt");
    std::fs::write(&precious, b"keep-uncommitted-work").expect("uncommitted file");
    let victim_admin = owner.sync.repo().join(".git/worktrees/victim-worktree");
    assert!(victim_admin.is_dir());

    owner
        .sync
        .approve(&mut owner.store, &joining.id, &joining.code)
        .expect("stage approval");
    let generation = str_of(
        &owner.index().transition.expect("transition").marker,
        "generation",
    )
    .to_owned();
    let stage_dir = owner
        .store
        .data_dir()
        .join(format!("sync-control-{generation}"));
    let stage_checkout = stage_dir.join("checkout");

    // 1. Symlink at sync-control-*/checkout pointing to the victim worktree.
    std::fs::create_dir(&stage_dir).expect("stage dir");
    std::os::unix::fs::symlink(&victim, &stage_checkout).expect("symlink checkout");
    let err = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect_err("refuse symlinked checkout on cancel");
    assert!(err.message.contains("symlink"), "{err}");
    let err = owner
        .sync
        .push_remote(&mut owner.store, None)
        .expect_err("refuse symlinked checkout on push");
    assert!(err.message.contains("symlink"), "{err}");
    assert_eq!(
        std::fs::read(&precious).expect("precious survives"),
        b"keep-uncommitted-work"
    );
    assert!(victim_admin.is_dir(), "victim worktree stays registered");

    // 2. Symlink at sync-control-*/checkout/.git pointing to victim/.git.
    std::fs::remove_file(&stage_checkout).expect("remove checkout link");
    std::fs::create_dir(&stage_checkout).expect("real checkout dir");
    std::os::unix::fs::symlink(victim.join(".git"), stage_checkout.join(".git"))
        .expect("symlink .git");
    let err = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect_err("refuse symlinked .git");
    assert!(err.message.contains("symlink"), "{err}");
    assert_eq!(
        std::fs::read(&precious).expect("precious survives"),
        b"keep-uncommitted-work"
    );
    assert!(victim_admin.is_dir());

    // 3. Symlink at sync-control-* itself pointing to the victim worktree.
    std::fs::remove_dir_all(&stage_dir).expect("clean stage dir");
    std::os::unix::fs::symlink(&victim, &stage_dir).expect("symlink stage dir");
    let err = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect_err("refuse symlinked stage dir");
    assert!(err.message.contains("symlink"), "{err}");
    assert_eq!(
        std::fs::read(&precious).expect("precious survives"),
        b"keep-uncommitted-work"
    );
    assert!(victim_admin.is_dir());

    // 4. Outside path passed directly to remove_stage is also refused.
    let err = owner
        .sync
        .remove_stage(&victim)
        .expect_err("refuse outside path");
    assert!(
        err.message.contains("outside VaultOS sync staging"),
        "{err}"
    );
    assert_eq!(
        std::fs::read(&precious).expect("precious survives"),
        b"keep-uncommitted-work"
    );
    assert!(victim_admin.is_dir());
}

#[test]
fn refuses_canceling_a_prepared_change_while_remote_is_unreachable() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, peer) = pair(root.path());
    let remote_url = root
        .path()
        .join("remote.git")
        .to_str()
        .expect("remote")
        .to_owned();
    let missing_url = root
        .path()
        .join("unreachable.git")
        .to_str()
        .expect("missing")
        .to_owned();

    // Unprepared approval (never committed/pushed) can still be canceled while offline.
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    owner.pull();
    owner
        .sync
        .approve(&mut owner.store, &joining.id, &joining.code)
        .expect("stage approval");
    owner.git(&["remote", "set-url", "origin", &missing_url]);
    let unprepared = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("unprepared cancel offline");
    assert_eq!(unprepared["canceled"], true);
    assert_eq!(unprepared["remoteChecked"], false);

    // A prepared removal (committed for pushing) cannot be canceled while offline.
    let offline = owner
        .sync
        .untrust_remote(&mut owner.store, &peer.id)
        .expect("offline removal");
    assert_eq!(offline["pending"], true);
    let err = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect_err("must refuse offline cancel of prepared change");
    assert_eq!(err.code, "REMOTE_UNREACHABLE");
    assert!(
        err.message
            .contains("Cannot cancel a prepared access change while the remote is unreachable"),
        "{err}"
    );
    assert!(owner.index().control_pending());
    assert!(!owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_cancel" && d.contains(&peer.id)));

    // Once reconnected, cancel checks the remote and proceeds.
    owner.git(&["remote", "set-url", "origin", &remote_url]);
    let canceled = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("cancel after reconnect");
    assert_eq!(canceled["canceled"], true);
    assert_eq!(canceled["remoteChecked"], true);
}

fn git_out(dir: &Path, args: &[&str]) -> Vec<u8> {
    let out = std::process::Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=Host",
            "-c",
            "user.email=host@example.invalid",
        ])
        .args(args)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Simulate a malicious Git host grafting withheld files onto the current tip
/// of `main` in the bare remote repository.
fn host_splice_onto_main(root: &Path, files: &[(&str, &[u8])], message: &str) {
    let scratch = root.join(format!("host-splice-{}", hex(&random_array::<4>())));
    let remote = root.join("remote.git");
    let remote_str = remote.to_str().expect("remote path");
    let scratch_str = scratch.to_str().expect("scratch path");
    git_out(root, &["clone", "--quiet", remote_str, scratch_str]);
    for (rel, bytes) in files {
        let dest = scratch.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).expect("parent dir");
        }
        std::fs::write(&dest, bytes).expect("write spliced file");
    }
    git_out(&scratch, &["add", "-A"]);
    git_out(&scratch, &["commit", "--quiet", "-m", message]);
    git_out(&scratch, &["push", "--quiet", "origin", "HEAD:main"]);
    let _ = std::fs::remove_dir_all(&scratch);
}

fn competing_heartbeat_script(owner: &Peer, peer: &Peer) {
    peer.commit_heartbeat();
    let script = owner.sync.repo().join("competing-push.sh");
    std::fs::write(
        &script,
        r#"set -eu
git -C ../checkout-Peer push --quiet origin HEAD:main
exec git-receive-pack "$@"
"#,
    )
    .expect("write competing push hook");
    owner.git(&[
        "config",
        "remote.origin.receivepack",
        "sh ./competing-push.sh",
    ]);
}

#[test]
fn canceled_approval_publishes_void_and_blocks_withheld_replay_on_owner_and_peer() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    tests::set(&mut owner.store, "BASE", "synthetic-base");
    owner.push();
    peer.pull();
    peer.push();
    owner.pull();

    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    owner.pull();
    peer.pull();

    // 1. Owner approves Joining and pushes; malicious host keeps the prepared
    //    commit's membership files while reporting a push rejection.
    owner.git(&["config", "remote.origin.receivepack", "false"]);
    let rejected = Action::Approve.run(&mut owner, &joining).expect("rejected");
    assert_eq!(rejected["delivered"], false, "{rejected}");
    assert_eq!(rejected["pending"], true, "{rejected}");
    assert_eq!(rejected["code"], "PUSH_REJECTED", "{rejected}");
    let withheld_commit = str_of(&rejected, "sourceCommit").to_owned();
    let withheld_devices = git_out(
        owner.sync.repo(),
        &["show", &format!("{withheld_commit}:{AUTHORITY}")],
    );
    let withheld_recipients = git_out(
        owner.sync.repo(),
        &["show", &format!("{withheld_commit}:recipients.txt")],
    );
    let withheld_head = owner
        .index()
        .transition
        .expect("pending approval")
        .control_history()
        .expect("staged history")
        .head()
        .to_owned();

    // Restart between steps.
    owner.restart();

    // 2. While pushes are still rejected, sync cancel must NOT claim canceled:true;
    //    it reports cancelPending:true and keeps the notice visible.
    let pending_cancel = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("pending cancel");
    assert_eq!(pending_cancel["canceled"], false, "{pending_cancel}");
    assert_eq!(pending_cancel["cancelPending"], true, "{pending_cancel}");
    assert_eq!(pending_cancel["delivered"], false, "{pending_cancel}");
    assert_eq!(pending_cancel["pending"], true, "{pending_cancel}");
    assert!(!owner
        .audit_actions()
        .iter()
        .any(|(a, d)| (a == "sync_cancel" || a == "sync_trust") && d.contains(&joining.id)));
    let st = owner.sync.status_remote(&mut owner.store).expect("status");
    assert_eq!(st["state"], "CONTROL_PENDING", "{st}");
    assert_eq!(st["discardedChanges"][0]["id"], joining.id, "{st}");
    assert_eq!(st["discardedChanges"][0]["cancelPending"], true, "{st}");

    owner.restart();

    // 3. Once the remote accepts pushes, retrying sync cancel delivers the
    //    owner-signed Void replacement and records the abandoned head.
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    let canceled = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("delivered cancel");
    assert_eq!(canceled["canceled"], true, "{canceled}");
    assert_eq!(canceled["cancelPending"], false, "{canceled}");
    assert_eq!(canceled["delivered"], true, "{canceled}");
    assert_eq!(canceled["remoteChecked"], true, "{canceled}");
    assert!(owner.index().transition.is_none());
    assert!(owner.index().discarded_changes.is_empty());
    assert!(owner
        .index()
        .abandoned_heads
        .iter()
        .any(|a| a.head == withheld_head));
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_cancel" && d.contains(&joining.id)));
    assert!(!owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_trust" && d.contains(&joining.id)));

    owner.restart();
    peer.restart();

    // 4. Second peer (which never saw sync cancel) pulls the Void, followed by
    //    more normal syncs and restarts on both devices.
    peer.pull();
    peer.restart();
    tests::set(&mut owner.store, "NORMAL_1", "synthetic-one");
    owner.push();
    owner.restart();
    peer.pull();
    tests::set(&mut peer.store, "NORMAL_2", "synthetic-two");
    peer.push();
    peer.restart();
    owner.pull();
    owner.restart();
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );
    assert_eq!(
        peer.sync.status_remote(&mut peer.store).expect("status")["state"],
        "IN_SYNC"
    );

    // 5. Malicious host adds the withheld membership files to the latest tree.
    host_splice_onto_main(
        root.path(),
        &[
            (AUTHORITY, &withheld_devices),
            ("recipients.txt", &withheld_recipients),
        ],
        "host replays withheld approval",
    );

    // 6. Both the owner AND the second peer refuse the replay and never report IN_SYNC.
    owner.restart();
    peer.restart();
    let owner_err = owner
        .sync
        .pull_remote(&mut owner.store, false)
        .expect_err("owner must refuse withheld replay");
    assert_eq!(owner_err.code, "SIGNATURE_INVALID", "{owner_err}");
    assert!(owner_err.message.contains("ROLLBACK"), "{owner_err}");
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "SIGNATURE_INVALID"
    );

    let peer_err = peer
        .sync
        .pull_remote(&mut peer.store, false)
        .expect_err("peer must refuse withheld replay");
    assert_eq!(peer_err.code, "SIGNATURE_INVALID", "{peer_err}");
    assert!(peer_err.message.contains("ROLLBACK"), "{peer_err}");
    assert_eq!(
        peer.sync.status_remote(&mut peer.store).expect("status")["state"],
        "SIGNATURE_INVALID"
    );

    // Owner cannot encrypt a new secret under the replayed tree, and Joining
    // cannot decrypt any secret pushed after cancellation.
    tests::set(&mut owner.store, "SECRET_AFTER_CANCEL", "synthetic-secret");
    assert!(owner.sync.push_remote(&mut owner.store, None).is_err());
    let _ = joining.sync.pull_remote(&mut joining.store, false);
    assert!(joining
        .store
        .sync_records()
        .expect("joining records")
        .is_empty());
    assert!(joining
        .store
        .find_item("Example", "NORMAL_1")
        .ok()
        .flatten()
        .is_none());
    assert!(joining
        .store
        .find_item("Example", "SECRET_AFTER_CANCEL")
        .ok()
        .flatten()
        .is_none());
}

#[test]
fn discarded_and_dismissed_approval_publishes_void_and_blocks_withheld_replay_on_owner_and_peer() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    tests::set(&mut owner.store, "BASE", "synthetic-base");
    owner.push();
    peer.pull();
    peer.push();
    owner.pull();

    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    owner.pull();
    peer.pull();

    // 1. Owner approves Joining and pushes, losing a push race to Peer's
    //    heartbeat while the host also retains the withheld membership files.
    owner
        .sync
        .approve(&mut owner.store, &joining.id, &joining.code)
        .expect("stage approval");
    let staged = owner.sync.stage_push(&owner.store, None).expect("prepare");
    let withheld_commit = staged
        .commit
        .as_ref()
        .and_then(|c| c.sha.clone())
        .expect("commit");
    let withheld_devices = git_out(
        owner.sync.repo(),
        &["show", &format!("{withheld_commit}:{AUTHORITY}")],
    );
    let withheld_recipients = git_out(
        owner.sync.repo(),
        &["show", &format!("{withheld_commit}:recipients.txt")],
    );
    let withheld_head = owner
        .index()
        .transition
        .expect("pending approval")
        .control_history()
        .expect("staged history")
        .head()
        .to_owned();
    peer.commit_heartbeat();
    assert!(peer.sync.git.push().ok);
    let lost = owner.sync.deliver(&staged);
    owner
        .sync
        .flush_control_audit(&mut owner.store)
        .expect("audit");
    assert_eq!(lost["code"], "REMOTE_CHANGED", "{lost}");
    assert_eq!(lost["discarded"], true, "{lost}");
    owner.restart();

    // 2. Dismissing while behind the remote cannot publish Void yet and keeps
    //    the notice visible.
    let behind = owner
        .sync
        .dismiss_discard(&mut owner.store, &joining.id)
        .expect("behind dismiss");
    assert_eq!(behind["dismissed"], false, "{behind}");
    assert_eq!(behind["dismissPending"], true, "{behind}");
    assert_eq!(behind["code"], "BEHIND_REMOTE", "{behind}");
    assert!(!owner
        .audit_actions()
        .iter()
        .any(|(a, _)| a == "sync_dismiss"));
    owner.restart();

    // 3. Dismissing a prepared discard while offline is refused.
    let remote_url = root
        .path()
        .join("remote.git")
        .to_str()
        .expect("remote")
        .to_owned();
    let missing_url = root
        .path()
        .join("unreachable.git")
        .to_str()
        .expect("missing")
        .to_owned();
    owner.pull();
    owner.restart();
    owner.git(&["remote", "set-url", "origin", &missing_url]);
    let offline = owner
        .sync
        .dismiss_discard(&mut owner.store, &joining.id)
        .expect_err("offline dismiss must fail");
    assert_eq!(offline.code, "REMOTE_UNREACHABLE", "{offline}");
    owner.git(&["remote", "set-url", "origin", &remote_url]);
    owner.restart();

    // 4. Dismissing while online publishes the signed Void replacement.
    let dismissed = owner
        .sync
        .dismiss_discard(&mut owner.store, &joining.id)
        .expect("delivered dismiss");
    assert_eq!(dismissed["dismissed"], joining.id, "{dismissed}");
    assert_eq!(dismissed["dismissPending"], false, "{dismissed}");
    assert_eq!(dismissed["delivered"], true, "{dismissed}");
    assert!(owner.index().discarded_changes.is_empty());
    assert!(owner
        .index()
        .abandoned_heads
        .iter()
        .any(|a| a.head == withheld_head));
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_dismiss" && d == &joining.id));
    owner.restart();

    // 5. Peer (never saw discard or dismiss) pulls the Void, then normal syncs happen.
    peer.pull();
    peer.restart();
    tests::set(&mut owner.store, "AFTER_DISMISS", "synthetic-ok");
    owner.push();
    owner.restart();
    peer.pull();
    peer.restart();

    // 6. Host adds withheld membership files to the latest tree; both owner and
    //    peer refuse as ROLLBACK and Joining cannot decrypt new secrets.
    host_splice_onto_main(
        root.path(),
        &[
            (AUTHORITY, &withheld_devices),
            ("recipients.txt", &withheld_recipients),
        ],
        "host replays discarded approval",
    );
    owner.restart();
    peer.restart();
    let owner_err = owner
        .sync
        .pull_remote(&mut owner.store, false)
        .expect_err("owner refuses replay after dismiss");
    assert_eq!(owner_err.code, "SIGNATURE_INVALID", "{owner_err}");
    assert!(owner_err.message.contains("ROLLBACK"), "{owner_err}");
    let peer_err = peer
        .sync
        .pull_remote(&mut peer.store, false)
        .expect_err("peer refuses replay after dismiss");
    assert_eq!(peer_err.code, "SIGNATURE_INVALID", "{peer_err}");
    assert!(peer_err.message.contains("ROLLBACK"), "{peer_err}");
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "SIGNATURE_INVALID"
    );
    assert_eq!(
        peer.sync.status_remote(&mut peer.store).expect("status")["state"],
        "SIGNATURE_INVALID"
    );
    let _ = joining.sync.pull_remote(&mut joining.store, false);
    assert!(joining
        .store
        .sync_records()
        .expect("joining records")
        .is_empty());
    assert!(joining
        .store
        .find_item("Example", "AFTER_DISMISS")
        .ok()
        .flatten()
        .is_none());
}

#[test]
fn void_replacement_losing_repeated_races_does_not_wedge_or_pile_up_and_recovers_across_restarts() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    owner.pull();
    peer.pull();

    // Part 1: cancel Void loses two consecutive races with restarts between every step.
    owner.git(&["config", "remote.origin.receivepack", "false"]);
    let pending = Action::Approve.run(&mut owner, &joining).expect("rejected");
    assert_eq!(pending["pending"], true);
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    owner.restart();

    for round in 1..=2 {
        competing_heartbeat_script(&owner, &peer);
        let lost = owner
            .sync
            .cancel_control(&mut owner.store)
            .expect("cancel lost race");
        owner.git(&["config", "--unset", "remote.origin.receivepack"]);
        assert_eq!(lost["canceled"], false, "round {round}: {lost}");
        assert_eq!(lost["cancelPending"], true, "round {round}: {lost}");
        assert_eq!(lost["delivered"], false, "round {round}: {lost}");
        assert_eq!(lost["pending"], false, "round {round}: {lost}");
        assert_eq!(lost["code"], "REMOTE_CHANGED", "round {round}: {lost}");
        // Must not wedge or pile up duplicate notices or heads.
        let idx = owner.index();
        assert!(idx.transition.is_none(), "round {round}");
        assert_eq!(idx.discarded_changes.len(), 1, "round {round}");
        assert_eq!(idx.discarded_changes[0].heads.len(), 1, "round {round}");
        assert!(idx.abandoned_heads.is_empty(), "round {round}");
        assert!(!owner
            .audit_actions()
            .iter()
            .any(|(a, _)| a == "sync_cancel"));
        owner.restart();

        // Normal data sync still works while the cancel notice stays visible.
        owner.pull();
        tests::set(
            &mut owner.store,
            &format!("BETWEEN_RACE_{round}"),
            "synthetic-normal",
        );
        let synced = owner.push();
        assert_eq!(
            synced["discardedChanges"].as_array().expect("list").len(),
            1
        );
        peer.pull();
        owner.restart();
    }

    // Third attempt succeeds cleanly.
    let done = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("cancel succeeds");
    assert_eq!(done["canceled"], true, "{done}");
    assert_eq!(done["cancelPending"], false, "{done}");
    assert_eq!(done["delivered"], true, "{done}");
    assert!(owner.index().discarded_changes.is_empty());
    assert_eq!(owner.index().abandoned_heads.len(), 1);
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_cancel" && d.contains(&joining.id)));
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );

    // Part 2: dismiss Void loses a race, restarts, does not pile up, then succeeds.
    peer.pull();
    competing_heartbeat_script(&owner, &peer);
    let lost_role = Action::Role.run(&mut owner, &peer).expect("role lost race");
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    assert_eq!(lost_role["code"], "REMOTE_CHANGED");
    owner.restart();
    owner.pull();
    owner.restart();

    competing_heartbeat_script(&owner, &peer);
    let lost_dismiss = owner
        .sync
        .dismiss_discard(&mut owner.store, &peer.id)
        .expect("dismiss lost race");
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    assert_eq!(lost_dismiss["dismissed"], false, "{lost_dismiss}");
    assert_eq!(lost_dismiss["dismissPending"], true, "{lost_dismiss}");
    assert_eq!(lost_dismiss["code"], "REMOTE_CHANGED", "{lost_dismiss}");
    assert!(owner.index().transition.is_none());
    assert_eq!(owner.index().discarded_changes.len(), 1);
    assert_eq!(owner.index().discarded_changes[0].heads.len(), 1);
    assert!(!owner
        .audit_actions()
        .iter()
        .any(|(a, _)| a == "sync_dismiss"));
    owner.restart();

    owner.pull();
    owner.restart();
    let dismissed = owner
        .sync
        .dismiss_discard(&mut owner.store, &peer.id)
        .expect("dismiss succeeds");
    assert_eq!(dismissed["dismissed"], peer.id, "{dismissed}");
    assert_eq!(dismissed["dismissPending"], false, "{dismissed}");
    assert_eq!(dismissed["delivered"], true, "{dismissed}");
    assert!(owner.index().discarded_changes.is_empty());
    assert_eq!(owner.index().abandoned_heads.len(), 2);
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_dismiss" && d == &peer.id));
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );
}

#[test]
fn withheld_change_delivered_before_void_is_reported_truthfully_and_can_be_undone() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());

    // Part 1: cancel path where the withheld approval lands on the remote before Void does.
    let mut joining1 = Peer::new(root.path(), "JoiningOne");
    joining1.request(&owner);
    owner.pull();
    peer.pull();

    owner.git(&["config", "remote.origin.receivepack", "false"]);
    let rejected = Action::Approve
        .run(&mut owner, &joining1)
        .expect("rejected");
    let commit1 = str_of(&rejected, "sourceCommit").to_owned();
    let devices1 = git_out(
        owner.sync.repo(),
        &["show", &format!("{commit1}:{AUTHORITY}")],
    );
    let recipients1 = git_out(
        owner.sync.repo(),
        &["show", &format!("{commit1}:recipients.txt")],
    );
    owner.restart();

    // Cancel also fails to push while remote rejects, leaving Void pending.
    let pending_cancel = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("pending cancel");
    assert_eq!(pending_cancel["cancelPending"], true, "{pending_cancel}");
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    owner.restart();

    // Host surfaces the withheld approval in a new commit on top of a peer heartbeat.
    peer.commit_heartbeat();
    assert!(peer.sync.git.push().ok);
    host_splice_onto_main(
        root.path(),
        &[(AUTHORITY, &devices1), ("recipients.txt", &recipients1)],
        "host surfaces withheld approval before void",
    );

    // Pulling must NOT silently accept the withheld approval.
    let pull_err = owner
        .sync
        .pull_remote(&mut owner.store, false)
        .expect_err("must stop on withheld delivery");
    assert_eq!(pull_err.code, "CONTROL_DELIVERED", "{pull_err}");
    assert!(owner.sync.approval_channel(&owner.store).is_err());
    owner.restart();

    // Retrying cancel reports truthful delivery and writes sync_trust audit.
    let reported = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("truthful report");
    assert_eq!(reported["canceled"], false, "{reported}");
    assert_eq!(reported["cancelPending"], false, "{reported}");
    assert_eq!(reported["delivered"], true, "{reported}");
    assert_eq!(reported["deliveredOnRemote"], true, "{reported}");
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_trust" && d.contains(&joining1.id)));
    assert!(!owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_cancel" && d.contains(&joining1.id)));
    owner.restart();

    // Owner can now pull and undo the unwanted approval with a normal removal.
    owner.pull();
    assert!(owner
        .sync
        .read_history()
        .expect("history")
        .devices
        .contains_key(&joining1.id));
    let undone = owner
        .sync
        .untrust_remote(&mut owner.store, &joining1.id)
        .expect("undo with normal removal");
    assert_eq!(undone["removed"], true, "{undone}");
    assert_eq!(undone["delivered"], true, "{undone}");
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );

    // Part 2: discard + dismiss path where the withheld approval lands before dismiss.
    peer.sync.fetch().expect("peer fetch removal");
    peer.sync
        .untrust(&mut peer.store, &joining1.id)
        .expect("peer confirms removal");
    peer.pull();
    let mut joining2 = Peer::new(root.path(), "JoiningTwo");
    joining2.request(&owner);
    owner.pull();
    peer.pull();

    owner
        .sync
        .approve(&mut owner.store, &joining2.id, &joining2.code)
        .expect("stage approval 2");
    let staged2 = owner
        .sync
        .stage_push(&owner.store, None)
        .expect("prepare 2");
    let commit2 = staged2
        .commit
        .as_ref()
        .and_then(|c| c.sha.clone())
        .expect("commit 2");
    let devices2 = git_out(
        owner.sync.repo(),
        &["show", &format!("{commit2}:{AUTHORITY}")],
    );
    let recipients2 = git_out(
        owner.sync.repo(),
        &["show", &format!("{commit2}:recipients.txt")],
    );
    peer.commit_heartbeat();
    assert!(peer.sync.git.push().ok);
    assert_eq!(owner.sync.deliver(&staged2)["code"], "REMOTE_CHANGED");
    owner
        .sync
        .flush_control_audit(&mut owner.store)
        .expect("audit");
    owner.restart();

    host_splice_onto_main(
        root.path(),
        &[(AUTHORITY, &devices2), ("recipients.txt", &recipients2)],
        "host surfaces discarded approval before dismiss",
    );
    let pull_err2 = owner
        .sync
        .pull_remote(&mut owner.store, false)
        .expect_err("must stop on discarded delivery");
    assert_eq!(pull_err2.code, "CONTROL_DELIVERED", "{pull_err2}");
    assert!(owner.sync.approval_channel(&owner.store).is_err());
    owner.restart();

    let reported2 = owner
        .sync
        .dismiss_discard(&mut owner.store, &joining2.id)
        .expect("truthful dismiss report");
    assert_eq!(reported2["dismissed"], false, "{reported2}");
    assert_eq!(reported2["dismissPending"], false, "{reported2}");
    assert_eq!(reported2["delivered"], true, "{reported2}");
    assert_eq!(reported2["deliveredOnRemote"], true, "{reported2}");
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_trust" && d.contains(&joining2.id)));
    owner.restart();

    owner.pull();
    let undone2 = owner
        .sync
        .untrust_remote(&mut owner.store, &joining2.id)
        .expect("undo second with normal removal");
    assert_eq!(undone2["removed"], true, "{undone2}");
    assert_eq!(undone2["delivered"], true, "{undone2}");
}

#[test]
fn abandoned_heads_survive_restarts_index_replacements_and_stay_bounded() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    let mut joining = Peer::new(root.path(), "Joining");
    joining.request(&owner);
    owner.pull();
    peer.pull();

    // Cancel a prepared approval so its head is stored in abandoned_heads.
    owner.git(&["config", "remote.origin.receivepack", "false"]);
    Action::Approve.run(&mut owner, &joining).expect("rejected");
    let abandoned = owner
        .index()
        .transition
        .expect("pending")
        .control_history()
        .expect("history")
        .head()
        .to_owned();
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    let canceled = owner.sync.cancel_control(&mut owner.store).expect("cancel");
    assert_eq!(canceled["canceled"], true);
    owner.restart();

    // Must survive a subsequent control change that replaces sync-index.json
    // via Delivery::finish, as well as normal pulls and pushes.
    peer.pull();
    let role = Action::Role.run(&mut owner, &peer).expect("role change");
    assert_eq!(role["delivered"], true, "{role}");
    owner.restart();
    tests::set(&mut owner.store, "SURVIVE", "synthetic-only");
    owner.push();
    owner.restart();
    assert!(owner
        .index()
        .abandoned_heads
        .iter()
        .any(|a| a.head == abandoned));

    // Bounding: superseded entries are pruned FIFO at MAX_ABANDONED_HEADS,
    // while live entries at the current authority head are never dropped.
    let keys = owner.sync.keys(&owner.store).expect("keys");
    let auth = owner.sync.read_history().expect("history");
    let prev = auth.previous_head().to_owned();
    let current = auth.head().to_owned();
    let mut idx = owner.index();
    idx.abandoned_heads.clear();
    for i in 0..control::MAX_ABANDONED_HEADS {
        idx.record_abandoned_head(
            control::AbandonedHead {
                head: format!("{i:064x}"),
                previous: prev.clone(),
            },
            Some(&auth),
        )
        .expect("fill superseded");
    }
    assert_eq!(idx.abandoned_heads.len(), control::MAX_ABANDONED_HEADS);
    let newest = format!("{:064x}", control::MAX_ABANDONED_HEADS + 1);
    idx.record_abandoned_head(
        control::AbandonedHead {
            head: newest.clone(),
            previous: prev,
        },
        Some(&auth),
    )
    .expect("prune oldest superseded");
    assert_eq!(idx.abandoned_heads.len(), control::MAX_ABANDONED_HEADS);
    assert!(!idx
        .abandoned_heads
        .iter()
        .any(|a| a.head == format!("{:064x}", 0)));
    assert!(idx.abandoned_heads.iter().any(|a| a.head == newest));

    // Live entries at the current head cannot be evicted once full.
    idx.abandoned_heads.clear();
    for i in 0..control::MAX_ABANDONED_HEADS {
        idx.record_abandoned_head(
            control::AbandonedHead {
                head: format!("f{i:063x}"),
                previous: current.clone(),
            },
            Some(&auth),
        )
        .expect("fill live");
    }
    let overflow = idx.record_abandoned_head(
        control::AbandonedHead {
            head: "e".repeat(64),
            previous: current,
        },
        Some(&auth),
    );
    assert!(
        overflow.is_err(),
        "must refuse dropping live abandoned heads"
    );
    owner
        .sync
        .write_index(&keys, &mut idx)
        .expect("save bounded");
    assert_eq!(
        owner.index().abandoned_heads.len(),
        control::MAX_ABANDONED_HEADS
    );
}

fn host_main_head(root: &Path) -> String {
    String::from_utf8(git_out(
        &root.join("remote.git"),
        &["rev-parse", "refs/heads/main"],
    ))
    .expect("utf8 head")
    .trim()
    .to_owned()
}

fn host_set_main(root: &Path, commit: &str) {
    git_out(
        &root.join("remote.git"),
        &["update-ref", "refs/heads/main", commit],
    );
}

/// Build a commit descending from `main` in the bare remote on a hidden ref
/// without moving `refs/heads/main`, returning the new commit SHA.
fn host_stage_splice_commit(root: &Path, files: &[(&str, &[u8])], message: &str) -> String {
    let tag = hex(&random_array::<4>());
    let scratch = root.join(format!("host-stage-{tag}"));
    let remote = root.join("remote.git");
    let remote_str = remote.to_str().expect("remote path");
    let scratch_str = scratch.to_str().expect("scratch path");
    git_out(root, &["clone", "--quiet", remote_str, scratch_str]);
    for (rel, bytes) in files {
        let dest = scratch.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).expect("parent dir");
        }
        std::fs::write(&dest, bytes).expect("write spliced file");
    }
    git_out(&scratch, &["add", "-A"]);
    git_out(&scratch, &["commit", "--quiet", "-m", message]);
    let sha = String::from_utf8(git_out(&scratch, &["rev-parse", "HEAD"]))
        .expect("utf8 sha")
        .trim()
        .to_owned();
    git_out(
        &scratch,
        &[
            "push",
            "--quiet",
            "origin",
            &format!("HEAD:refs/withheld/{tag}"),
        ],
    );
    let _ = std::fs::remove_dir_all(&scratch);
    sha
}

/// Configure `owner`'s `receivepack` hook so that the next push triggers the
/// malicious host to flip `refs/heads/main` to `replay_sha` right before
/// `git-receive-pack` checks refs (rejecting the Void push as non-fast-forward
/// and exposing the withheld entry to the immediately following fetch).
fn show_withheld_during_push_script(owner: &Peer, root: &Path, replay_sha: &str) {
    let remote = root.join("remote.git");
    let script = root.join(format!("show-withheld-{}.sh", hex(&random_array::<4>())));
    let remote_q = remote.to_str().expect("remote path").replace('\'', "'\\''");
    std::fs::write(
        &script,
        format!(
            "set -eu\ngit -C '{remote_q}' update-ref refs/heads/main '{replay_sha}'\nexec git-receive-pack \"$@\"\n"
        ),
    )
    .expect("write show-withheld hook");
    let script_q = script.to_str().expect("script path").replace('\'', "'\\''");
    owner.git(&[
        "config",
        "remote.origin.receivepack",
        &format!("sh '{script_q}'"),
    ]);
}

#[test]
fn show_then_hide_during_cancel_or_dismiss_keeps_tracking_publishes_void_and_blocks_later_replay() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    tests::set(&mut owner.store, "BASE", "synthetic-base");
    owner.push();
    peer.pull();
    peer.push();
    owner.pull();

    // Part 1: cancel path under show-then-hide.
    let mut joining1 = Peer::new(root.path(), "JoiningShowHideCancel");
    joining1.request(&owner);
    owner.pull();
    peer.pull();

    owner.git(&["config", "remote.origin.receivepack", "false"]);
    let rejected = Action::Approve
        .run(&mut owner, &joining1)
        .expect("rejected");
    assert_eq!(rejected["pending"], true, "{rejected}");
    let commit1 = str_of(&rejected, "sourceCommit").to_owned();
    let devices1 = git_out(
        owner.sync.repo(),
        &["show", &format!("{commit1}:{AUTHORITY}")],
    );
    let recipients1 = git_out(
        owner.sync.repo(),
        &["show", &format!("{commit1}:recipients.txt")],
    );
    let head1 = owner
        .index()
        .transition
        .expect("pending approval")
        .control_history()
        .expect("staged history")
        .head()
        .to_owned();
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    owner.restart();

    let honest_before_cancel = host_main_head(root.path());
    let replay1 = host_stage_splice_commit(
        root.path(),
        &[(AUTHORITY, &devices1), ("recipients.txt", &recipients1)],
        "host shows withheld approval during cancel",
    );
    show_withheld_during_push_script(&owner, root.path(), &replay1);
    let seen = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("cancel observes withheld entry");
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    assert_eq!(seen["canceled"], false, "{seen}");
    assert_eq!(seen["cancelPending"], true, "{seen}");
    assert_eq!(seen["seenOnRemote"], true, "{seen}");
    assert_eq!(seen["code"], "CONTROL_SEEN_ON_REMOTE", "{seen}");
    assert_ne!(seen["deliveredOnRemote"], true, "{seen}");
    assert!(!owner
        .audit_actions()
        .iter()
        .any(|(a, d)| (a == "sync_trust" || a == "sync_cancel") && d.contains(&joining1.id)));
    assert_eq!(owner.index().discarded_changes.len(), 1);
    assert_eq!(owner.index().discarded_changes[0].heads.len(), 1);
    assert!(!owner.index().discarded_changes[0].delivered_on_remote);
    owner.restart();

    // Host hides the withheld commit again. Pull must stay clean, status must
    // NOT report IN_SYNC while tracked, and Joining is not enrolled.
    host_set_main(root.path(), &honest_before_cancel);
    owner.pull();
    let st = owner.sync.status_remote(&mut owner.store).expect("status");
    assert_eq!(st["state"], "CONTROL_DISCARDED", "{st}");
    assert!(!owner
        .sync
        .read_history()
        .expect("history")
        .devices
        .contains_key(&joining1.id));
    owner.restart();

    // Retrying cancel goes straight back to publishing Void and permanently
    // records head1 in abandoned_heads.
    let canceled = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("cancel publishes void after hide");
    assert_eq!(canceled["canceled"], true, "{canceled}");
    assert_eq!(canceled["cancelPending"], false, "{canceled}");
    assert_eq!(canceled["delivered"], true, "{canceled}");
    assert!(owner.index().discarded_changes.is_empty());
    assert!(owner
        .index()
        .abandoned_heads
        .iter()
        .any(|a| a.head == head1));
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );

    // Peer pulls Void, normal syncs proceed, then host replays the withheld
    // approval: both Owner and Peer refuse it as ROLLBACK without moving HEAD.
    peer.pull();
    tests::set(&mut owner.store, "AFTER_SHOW_HIDE_1", "synthetic-secret");
    owner.push();
    peer.pull();
    let honest_after_1 = String::from_utf8(git_out(owner.sync.repo(), &["rev-parse", "HEAD"]))
        .expect("utf8")
        .trim()
        .to_owned();
    host_splice_onto_main(
        root.path(),
        &[(AUTHORITY, &devices1), ("recipients.txt", &recipients1)],
        "host replays after show-then-hide cancel",
    );
    let owner_err = owner
        .sync
        .pull_remote(&mut owner.store, false)
        .expect_err("owner refuses replay");
    assert_eq!(owner_err.code, "SIGNATURE_INVALID", "{owner_err}");
    assert!(owner_err.message.contains("ROLLBACK"), "{owner_err}");
    assert_eq!(
        String::from_utf8(git_out(owner.sync.repo(), &["rev-parse", "HEAD"]))
            .expect("utf8")
            .trim(),
        honest_after_1,
        "failed verification must leave HEAD untouched"
    );
    let peer_err = peer
        .sync
        .pull_remote(&mut peer.store, false)
        .expect_err("peer refuses replay");
    assert_eq!(peer_err.code, "SIGNATURE_INVALID", "{peer_err}");
    assert!(peer_err.message.contains("ROLLBACK"), "{peer_err}");
    let _ = joining1.sync.pull_remote(&mut joining1.store, false);
    assert!(joining1
        .store
        .find_item("Example", "AFTER_SHOW_HIDE_1")
        .ok()
        .flatten()
        .is_none());

    // Restore honest remote tip so Part 2 can exercise discard + dismiss under
    // the same show-then-hide attack (without any manual git on owner/peer!).
    host_set_main(root.path(), &honest_after_1);
    owner.pull();
    peer.pull();
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );

    // Part 2: discard + dismiss path under show-then-hide.
    let mut joining2 = Peer::new(root.path(), "JoiningShowHideDismiss");
    joining2.request(&owner);
    owner.pull();
    peer.pull();

    owner
        .sync
        .approve(&mut owner.store, &joining2.id, &joining2.code)
        .expect("stage approval 2");
    let staged2 = owner
        .sync
        .stage_push(&owner.store, None)
        .expect("prepare 2");
    let commit2 = staged2
        .commit
        .as_ref()
        .and_then(|c| c.sha.clone())
        .expect("commit 2");
    let devices2 = git_out(
        owner.sync.repo(),
        &["show", &format!("{commit2}:{AUTHORITY}")],
    );
    let recipients2 = git_out(
        owner.sync.repo(),
        &["show", &format!("{commit2}:recipients.txt")],
    );
    let head2 = owner
        .index()
        .transition
        .expect("pending 2")
        .control_history()
        .expect("history 2")
        .head()
        .to_owned();
    peer.commit_heartbeat();
    assert!(peer.sync.git.push().ok);
    assert_eq!(owner.sync.deliver(&staged2)["code"], "REMOTE_CHANGED");
    owner
        .sync
        .flush_control_audit(&mut owner.store)
        .expect("audit");
    owner.pull();
    owner.restart();

    let honest_before_dismiss = host_main_head(root.path());
    let replay2 = host_stage_splice_commit(
        root.path(),
        &[(AUTHORITY, &devices2), ("recipients.txt", &recipients2)],
        "host shows withheld approval during dismiss",
    );
    show_withheld_during_push_script(&owner, root.path(), &replay2);
    let seen2 = owner
        .sync
        .dismiss_discard(&mut owner.store, &joining2.id)
        .expect("dismiss observes withheld entry");
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    assert_eq!(seen2["dismissed"], false, "{seen2}");
    assert_eq!(seen2["dismissPending"], true, "{seen2}");
    assert_eq!(seen2["seenOnRemote"], true, "{seen2}");
    assert_eq!(seen2["code"], "CONTROL_SEEN_ON_REMOTE", "{seen2}");
    assert_ne!(seen2["deliveredOnRemote"], true, "{seen2}");
    assert_eq!(owner.index().discarded_changes.len(), 1);
    assert_eq!(owner.index().discarded_changes[0].heads.len(), 1);
    owner.restart();

    // Host hides replay2 again; pull is clean, status stays CONTROL_DISCARDED,
    // and retrying dismiss publishes Void and blocks any later replay.
    host_set_main(root.path(), &honest_before_dismiss);
    owner.pull();
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "CONTROL_DISCARDED"
    );
    owner.restart();

    let dismissed = owner
        .sync
        .dismiss_discard(&mut owner.store, &joining2.id)
        .expect("dismiss publishes void after hide");
    assert_eq!(dismissed["dismissed"], joining2.id, "{dismissed}");
    assert_eq!(dismissed["dismissPending"], false, "{dismissed}");
    assert_eq!(dismissed["delivered"], true, "{dismissed}");
    assert!(owner
        .index()
        .abandoned_heads
        .iter()
        .any(|a| a.head == head2));
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );

    peer.pull();
    host_splice_onto_main(
        root.path(),
        &[(AUTHORITY, &devices2), ("recipients.txt", &recipients2)],
        "host replays after show-then-hide dismiss",
    );
    let owner_err2 = owner
        .sync
        .pull_remote(&mut owner.store, false)
        .expect_err("owner refuses second replay");
    assert_eq!(owner_err2.code, "SIGNATURE_INVALID", "{owner_err2}");
    assert!(owner_err2.message.contains("ROLLBACK"), "{owner_err2}");
    let peer_err2 = peer
        .sync
        .pull_remote(&mut peer.store, false)
        .expect_err("peer refuses second replay");
    assert_eq!(peer_err2.code, "SIGNATURE_INVALID", "{peer_err2}");
    assert!(peer_err2.message.contains("ROLLBACK"), "{peer_err2}");
}

#[test]
fn show_then_hide_after_control_delivered_or_rejected_pull_recovers_to_in_sync_without_manual_git()
{
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    tests::set(&mut owner.store, "BASE", "synthetic-base");
    owner.push();
    peer.pull();
    peer.push();
    owner.pull();

    // Part A: CONTROL_DELIVERED followed by the host hiding the commit.
    // Ordinary VaultOS commands (no manual git reset) must reach IN_SYNC.
    let mut joining = Peer::new(root.path(), "JoiningDeliveredHide");
    joining.request(&owner);
    owner.pull();
    peer.pull();

    owner.git(&["config", "remote.origin.receivepack", "false"]);
    let rejected = Action::Approve.run(&mut owner, &joining).expect("rejected");
    let commit1 = str_of(&rejected, "sourceCommit").to_owned();
    let devices1 = git_out(
        owner.sync.repo(),
        &["show", &format!("{commit1}:{AUTHORITY}")],
    );
    let recipients1 = git_out(
        owner.sync.repo(),
        &["show", &format!("{commit1}:recipients.txt")],
    );
    let pending_cancel = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("pending cancel");
    assert_eq!(pending_cancel["cancelPending"], true, "{pending_cancel}");
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    owner.restart();

    let honest_before = host_main_head(root.path());
    host_splice_onto_main(
        root.path(),
        &[(AUTHORITY, &devices1), ("recipients.txt", &recipients1)],
        "host shows withheld approval before pull",
    );
    let pull_err = owner
        .sync
        .pull_remote(&mut owner.store, false)
        .expect_err("pull pins and reports CONTROL_DELIVERED");
    assert_eq!(pull_err.code, "CONTROL_DELIVERED", "{pull_err}");
    assert!(
        pull_err
            .message
            .contains(&format!("vaultos sync untrust {}", joining.id)),
        "{pull_err}"
    );
    owner.restart();

    // Host hides the withheld commit again (rewinds main back to honest_before)
    // and then behaves honestly.
    host_set_main(root.path(), &honest_before);

    // Status must not be IN_SYNC, and normal push is blocked until acknowledged.
    let st = owner.sync.status_remote(&mut owner.store).expect("status");
    assert_ne!(st["state"], "IN_SYNC", "{st}");
    let blocked = owner
        .sync
        .push_remote(&mut owner.store, None)
        .expect_err("push blocked while delivery unacknowledged");
    assert_eq!(blocked.code, "CONTROL_DELIVERED", "{blocked}");

    // Cancel detects that the host hid the pinned approval back to honest_before,
    // publishes an owner-signed Void rooted at honest_before, rewinds HEAD onto
    // the Void, and NEVER republishes the unwanted approval.
    let canceled = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("cancel rewinds hidden pinned delivery with Void");
    assert_eq!(canceled["canceled"], true, "{canceled}");
    assert_eq!(canceled["cancelPending"], false, "{canceled}");
    assert_eq!(canceled["delivered"], true, "{canceled}");
    owner.restart();

    // Joining was never republished; owner reaches IN_SYNC immediately without
    // manual Git, and any later replay of the withheld approval is refused.
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );
    let keys = owner.sync.keys(&owner.store).expect("keys");
    assert!(
        !owner
            .sync
            .authority(&keys)
            .expect("auth")
            .trusted()
            .contains_key(&joining.id),
        "unwanted joining device must not remain trusted after hidden-delivery cancel"
    );

    // Part B: host shows an invalid/unverified commit; verify-before-move rejects
    // it without moving HEAD, then host hides it and Peer pushes a legitimate
    // secret. Next pull receives Peer's secret and reaches IN_SYNC with no manual Git.
    peer.pull();
    assert_eq!(
        peer.sync.status_remote(&mut peer.store).expect("status")["state"],
        "IN_SYNC"
    );
    let honest_base = host_main_head(root.path());
    // Splice invalid authority (stale devices1 without matching recipients/history).
    host_splice_onto_main(
        root.path(),
        &[(AUTHORITY, &devices1)],
        "host shows invalid commit",
    );
    let bad_pull = owner
        .sync
        .pull_remote(&mut owner.store, false)
        .expect_err("must reject invalid commit");
    assert_eq!(bad_pull.code, "SIGNATURE_INVALID", "{bad_pull}");
    assert_eq!(
        owner.sync.git.head().as_deref(),
        Some(honest_base.as_str()),
        "verify-before-move must leave HEAD untouched on failed verification"
    );
    assert!(owner.index().unverified_pull.is_none());
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "SIGNATURE_INVALID"
    );
    owner.restart();

    // Host hides the invalid commit and behaves honestly; Peer pushes a secret.
    host_set_main(root.path(), &honest_base);
    tests::set(&mut peer.store, "PEER_AFTER_HIDE", "synthetic-peer-secret");
    peer.push();

    // Owner's next pull resets the unverified fast-forward cleanly, pulls Peer's
    // secret, and reaches IN_SYNC without any manual Git command.
    owner.pull();
    assert!(owner.index().unverified_pull.is_none());
    assert!(owner
        .store
        .find_item("Example", "PEER_AFTER_HIDE")
        .expect("lookup")
        .is_some());
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );
}

#[test]
fn atomic_void_staging_eliminates_two_write_crash_window() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer) = pair(root.path());
    tests::set(&mut owner.store, "BASE", "synthetic-base");
    owner.push();
    peer.pull();
    peer.push();
    owner.pull();

    // Helper: stage a Void via the single atomic write `stage_control_with_void`
    // and simulate an immediate crash before `prepare_control` runs.
    let stage_crashed_void =
        |owner: &mut Peer,
         kind: control::VoidKind,
         target: &str,
         replacing: Vec<control::Discarded>,
         replace_pending: Option<(control::AccessChange, Vec<control::AbandonedHead>)>| {
            let keys = owner.sync.keys(&owner.store).expect("keys");
            let mut checked = owner
                .sync
                .check(&owner.store, true, &BTreeSet::new())
                .expect("check")
                .require_clean()
                .expect("clean");
            let live_head = replacing[0].heads[0].head.clone();
            let auth = checked.authority.as_mut().expect("authority");
            auth.append(
                &keys,
                Change::Void {
                    abandoned: live_head,
                },
            )
            .expect("append void");
            owner
                .sync
                .stage_control_with_void(
                    &keys,
                    &checked,
                    BTreeMap::new(),
                    Some(control::VoidPlan {
                        kind,
                        target: target.to_owned(),
                        replacing,
                        rewind_delivered: false,
                    }),
                    replace_pending,
                )
                .expect("atomic void stage");
            // Immediately after the single atomic write, both Change::Void and
            // VoidPlan must already be persisted together (no window with void: None).
            let idx = owner.index();
            let t = idx.transition.as_ref().expect("void transition");
            assert!(matches!(
                t.control_history().expect("history").last_change(),
                Change::Void { .. }
            ));
            let pending = t.control.as_ref().expect("pending");
            assert!(
                pending.void.is_some(),
                "VoidPlan must be written atomically"
            );
            assert!(
                !idx.discarded_changes.is_empty(),
                "Tracked entry must be persisted atomically with Void"
            );
            owner.restart();
            assert_eq!(
                owner.sync.status_remote(&mut owner.store).expect("status")["state"],
                "CONTROL_PENDING"
            );
        };

    // Case 1: Crash immediately after atomic Cancel Void staging (replacing a
    // live Pending entry in one index write) -> recover via cancel_control.
    let mut j1 = Peer::new(root.path(), "JoinCrashCancel");
    j1.request(&owner);
    owner.pull();
    owner.git(&["config", "remote.origin.receivepack", "false"]);
    Action::Approve.run(&mut owner, &j1).expect("rejected 1");
    let head1 = owner
        .index()
        .transition
        .expect("pending 1")
        .control_history()
        .expect("hist 1");
    let d1 = control::Discarded {
        change: control::AccessChange::from_history(&head1).expect("change 1"),
        heads: vec![control::AbandonedHead {
            head: head1.head().to_owned(),
            previous: head1.previous_head().to_owned(),
        }],
        canceling: true,
        delivered_on_remote: false,
    };
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    let rp1 = (d1.change.clone(), d1.heads.clone());
    stage_crashed_void(
        &mut owner,
        control::VoidKind::Cancel,
        &j1.id,
        vec![d1],
        Some(rp1),
    );
    let done1 = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect("cancel recovers cleanly after atomic void crash");
    assert_eq!(done1["canceled"], true, "{done1}");
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );

    // Case 2: Crash immediately after atomic Dismiss Void staging (replacing a
    // superseded Pending transition after pull) -> recover via dismiss_discard.
    peer.pull();
    let mut j2 = Peer::new(root.path(), "JoinCrashDismiss");
    j2.request(&owner);
    owner.pull();
    owner.git(&["config", "remote.origin.receivepack", "false"]);
    Action::Approve.run(&mut owner, &j2).expect("rejected 2");
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    peer.pull();
    peer.commit_heartbeat();
    assert!(peer.sync.git.push().ok);
    owner.pull();
    let d2 = owner.index().discarded_changes[0].clone();
    assert_eq!(d2.heads.len(), 1);
    stage_crashed_void(
        &mut owner,
        control::VoidKind::Dismiss,
        &j2.id,
        vec![d2],
        None,
    );
    let done2 = owner
        .sync
        .dismiss_discard(&mut owner.store, &j2.id)
        .expect("dismiss recovers cleanly after atomic void crash");
    assert_eq!(done2["dismissed"], j2.id, "{done2}");
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );

    // Case 3: Crash immediately after atomic Cancel Void staging -> recover via push_remote.
    peer.pull();
    let mut j3 = Peer::new(root.path(), "JoinCrashPush");
    j3.request(&owner);
    owner.pull();
    owner.git(&["config", "remote.origin.receivepack", "false"]);
    Action::Approve.run(&mut owner, &j3).expect("rejected 3");
    let head3 = owner
        .index()
        .transition
        .expect("pending 3")
        .control_history()
        .expect("hist 3");
    let d3 = control::Discarded {
        change: control::AccessChange::from_history(&head3).expect("change 3"),
        heads: vec![control::AbandonedHead {
            head: head3.head().to_owned(),
            previous: head3.previous_head().to_owned(),
        }],
        canceling: true,
        delivered_on_remote: false,
    };
    owner.git(&["config", "--unset", "remote.origin.receivepack"]);
    let rp3 = (d3.change.clone(), d3.heads.clone());
    stage_crashed_void(
        &mut owner,
        control::VoidKind::Cancel,
        &j3.id,
        vec![d3],
        Some(rp3),
    );
    let pushed = owner.push();
    assert_eq!(pushed["delivered"], true, "{pushed}");
    assert!(owner.index().transition.is_none());
    assert!(owner
        .index()
        .abandoned_heads
        .iter()
        .any(|a| a.head == head3.head()));
    assert!(owner
        .audit_actions()
        .iter()
        .any(|(a, d)| a == "sync_cancel" && d.contains(&j3.id)));
    assert_eq!(
        owner.sync.status_remote(&mut owner.store).expect("status")["state"],
        "IN_SYNC"
    );
}

mod conflict_tests;

#[test]
fn delivered_notice_cleared_by_confirmed_removal_hidden_cancel_and_exact_undo_commands() {
    let root = tempfile::tempdir().expect("tempdir");
    let (mut owner1, mut owner2) = pair(root.path());
    owner1
        .sync
        .set_role(&mut owner1.store, &owner2.id, Role::Owner)
        .expect("promote owner2");
    owner2.pull();

    // ── Subtest A: Confirmed removal by another owner clears CONTROL_DELIVERED ─
    let mut joining = Peer::new(root.path(), "JoinConfirmRemoval");
    joining.request(&owner1);
    owner1.pull();
    owner2.pull();

    // Owner 1 prepares approval of Joining, host accepts-but-reports-rejection
    // and hides it, then exposes it so Owner 1 pins CONTROL_DELIVERED.
    owner1
        .sync
        .approve(&mut owner1.store, &joining.id, &joining.code)
        .expect("stage approval");
    let staged = owner1
        .sync
        .stage_push(&owner1.store, None)
        .expect("prepare");
    let withheld_commit = staged
        .commit
        .as_ref()
        .and_then(|c| c.sha.clone())
        .expect("sha");
    let honest_before = host_main_head(root.path());
    let pushed = owner1.sync.deliver(&staged);
    assert_eq!(pushed["delivered"], true, "{pushed}");
    // Rewind Owner 1 & remote to simulate AcceptReportRejectHide -> discard -> expose.
    host_set_main(root.path(), &honest_before);
    owner1.git(&["reset", "--quiet", "--hard", &honest_before]);
    let mut owner1_idx = owner1.index();
    let approved_auth = owner1.sync.read_history().expect("base");
    let withheld_auth = {
        let bytes = owner1
            .sync
            .git
            .rev_file(&withheld_commit, AUTHORITY, MAX_SYNC_FILE as usize)
            .expect("withheld devices.json");
        serde_json::from_slice::<History>(&bytes)
            .expect("hist")
            .verify()
            .expect("auth")
    };
    owner1_idx.authority = Some(approved_auth.head().to_owned());
    owner1_idx.scopes = approved_auth.scopes.clone();
    owner1_idx.discarded_changes.push(control::Discarded {
        change: control::AccessChange::from_history(&withheld_auth).expect("change"),
        heads: vec![control::AbandonedHead {
            head: withheld_auth.head().to_owned(),
            previous: withheld_auth.previous_head().to_owned(),
        }],
        canceling: true,
        delivered_on_remote: false,
    });
    let k1 = owner1.sync.keys(&owner1.store).expect("k1");
    owner1
        .sync
        .write_index(&k1, &mut owner1_idx)
        .expect("write tracked");
    // Host shows withheld_commit; Owner 1 pulls -> pins CONTROL_DELIVERED!
    host_set_main(root.path(), &withheld_commit);
    let err = owner1
        .sync
        .pull_remote(&mut owner1.store, false)
        .expect_err("CONTROL_DELIVERED");
    assert_eq!(err.code, "CONTROL_DELIVERED", "{err}");

    // Owner 2 pulls and removes Joining!
    owner2.pull();
    let removed = owner2
        .sync
        .untrust_remote(&mut owner2.store, &joining.id)
        .expect("owner2 removes joining");
    assert_eq!(removed["removed"], true, "{removed}");
    assert_eq!(removed["delivered"], true, "{removed}");

    // Owner 1 confirms Owner 2's removal with `untrust_remote`: this MUST clear
    // the matching CONTROL_DELIVERED notice AND push block!
    let confirmed = owner1
        .sync
        .untrust_remote(&mut owner1.store, &joining.id)
        .expect("owner1 confirms removal");
    assert_eq!(confirmed["removed"], true, "{confirmed}");
    assert_eq!(confirmed["delivered"], true, "{confirmed}");
    assert!(
        owner1.index().discarded_changes.is_empty(),
        "confirmed removal must clear matching CONTROL_DELIVERED notice"
    );
    owner1.pull();
    tests::set(&mut owner1.store, "AFTER_CONFIRMED_UNDO", "synthetic-ok");
    owner1.push();
    assert_eq!(
        owner1.sync.status_remote(&mut owner1.store).expect("st")["state"],
        "IN_SYNC"
    );

    // ── Subtest B: Acknowledge while shown -> host hides -> push refuses,
    //    cancel publishes Void and never republishes! ────────────────────────
    owner2.pull();
    let mut joining2 = Peer::new(root.path(), "JoinAckThenHide");
    joining2.request(&owner1);
    owner1.pull();
    let honest_b = host_main_head(root.path());
    owner1
        .sync
        .approve(&mut owner1.store, &joining2.id, &joining2.code)
        .expect("stage b");
    let staged_b = owner1
        .sync
        .stage_push(&owner1.store, None)
        .expect("prepare b");
    let commit_b = staged_b
        .commit
        .as_ref()
        .and_then(|c| c.sha.clone())
        .expect("sha b");
    let withheld_b_auth = {
        let bytes = owner1
            .sync
            .git
            .rev_file(&commit_b, AUTHORITY, MAX_SYNC_FILE as usize)
            .expect("withheld b auth");
        serde_json::from_slice::<History>(&bytes)
            .expect("hist b")
            .verify()
            .expect("auth b")
    };
    assert!(owner1.sync.git.push_control(&honest_b, &commit_b).ok);
    // Simulate tracked entry then pull pins it as CONTROL_DELIVERED.
    let mut idx_b = owner1.index();
    idx_b.transition = None;
    idx_b.discarded_changes.push(control::Discarded {
        change: control::AccessChange::from_history(&withheld_b_auth).expect("ch b"),
        heads: vec![control::AbandonedHead {
            head: withheld_b_auth.head().to_owned(),
            previous: withheld_b_auth.previous_head().to_owned(),
        }],
        canceling: false,
        delivered_on_remote: false,
    });
    owner1.sync.write_index(&k1, &mut idx_b).expect("write b");
    let err_b = owner1
        .sync
        .pull_remote(&mut owner1.store, false)
        .expect_err("CONTROL_DELIVERED b");
    assert_eq!(err_b.code, "CONTROL_DELIVERED", "{err_b}");

    // Acknowledge via dismiss while host is showing commit_b -> acknowledged: true.
    let ack = owner1
        .sync
        .dismiss_discard(&mut owner1.store, &joining2.id)
        .expect("ack while shown");
    assert_eq!(ack["acknowledged"], true, "{ack}");
    assert_eq!(ack["deliveredOnRemote"], true, "{ack}");
    assert_eq!(ack["pinned"], true, "{ack}");

    // Now host hides commit_b back to honest_b BEFORE owner1 runs untrust!
    host_set_main(root.path(), &honest_b);
    let refused_push = owner1
        .sync
        .push_remote(&mut owner1.store, None)
        .expect_err("push must refuse republishing hidden acknowledged unwanted change");
    assert_eq!(refused_push.code, "CONTROL_DELIVERED", "{refused_push}");

    // Cancel rewinds and publishes signed Void rooted at honest_b!
    let rewound = owner1
        .sync
        .cancel_control(&mut owner1.store)
        .expect("cancel rewinds hidden acknowledged delivery");
    assert_eq!(rewound["canceled"], true, "{rewound}");
    assert_eq!(
        owner1.sync.status_remote(&mut owner1.store).expect("st b")["state"],
        "IN_SYNC"
    );
    assert!(
        !owner1
            .sync
            .authority(&k1)
            .expect("auth")
            .trusted()
            .contains_key(&joining2.id),
        "unwanted joining2 must never be republished"
    );

    // ── Subtest C: Exact scope undo command & own-demotion undo guidance ────
    let (pid, _) = owner1
        .store
        .find_project("Example")
        .expect("find project")
        .expect("Example");
    let tag = project_tag(&pid);
    let scope_all = control::Discarded {
        change: control::AccessChange::Scope {
            tag: tag.clone(),
            devices: scope::Devices::Only(BTreeSet::from([owner1.id.clone()])),
            previous: Some(scope::Devices::All),
        },
        heads: Vec::new(),
        canceling: false,
        delivered_on_remote: true,
    };
    let s_all = scope_all.summary(&owner1.id);
    assert_eq!(
        s_all["undoCommand"],
        format!("vaultos sync scope set tag:{tag} --devices all"),
        "{s_all}"
    );
    let scope_only = control::Discarded {
        change: control::AccessChange::Scope {
            tag: tag.clone(),
            devices: scope::Devices::All,
            previous: Some(scope::Devices::Only(BTreeSet::from([
                owner1.id.clone(),
                owner2.id.clone(),
            ]))),
        },
        heads: Vec::new(),
        canceling: false,
        delivered_on_remote: true,
    };
    let s_only = scope_only.summary(&owner1.id);
    let undo_only = str_of(&s_only, "undoCommand");
    assert!(
        !undo_only.contains("..."),
        "must not print literal ellipsis: {undo_only}"
    );
    assert!(
        undo_only.contains(&owner1.id) && undo_only.contains(&owner2.id),
        "must name exact prior devices: {undo_only}"
    );

    // Self-demotion to agent-server must NOT tell this device to run a command
    // that fails with OWNER_REQUIRED; it must advise asking another owner.
    let self_demote = control::Discarded {
        change: control::AccessChange::Role {
            id: owner1.id.clone(),
            role: Role::AgentServer,
        },
        heads: Vec::new(),
        canceling: false,
        delivered_on_remote: true,
    };
    let s_demote = self_demote.summary(&owner1.id);
    let undo_demote = str_of(&s_demote, "undoCommand");
    assert!(
        undo_demote.contains("another owner")
            && undo_demote.contains(&format!("vaultos sync role {} owner", owner1.id))
            && !undo_demote.starts_with("vaultos sync "),
        "self-demotion must instruct asking another owner rather than a local command: {s_demote}"
    );

    // Removal must NOT advise re-enrolling the retired ID/key.
    let removal = control::Discarded {
        change: control::AccessChange::Remove {
            id: joining.id.clone(),
        },
        heads: Vec::new(),
        canceling: false,
        delivered_on_remote: true,
    };
    let s_rem = removal.summary(&owner1.id);
    let undo_rem = str_of(&s_rem, "undoCommand");
    assert!(
        undo_rem.contains("cannot be re-enrolled")
            && undo_rem.contains("new device identity")
            && !undo_rem.starts_with("vaultos sync "),
        "{s_rem}"
    );
}

#[test]
fn documented_recovery_steps_for_host_manufactured_forks_and_stale_index() {
    let run_recovery_clone_step = |trusted_remote: &Path, device: &mut Peer| {
        // Exact RECOVERY.md Step 3: move aside sync-repo, sync-index.json, and
        // any sync-control-* / journal / rotation artifacts, clone trusted remote
        // freshly, then run ordinary vaultos sync pull + push.
        let data_dir = device.store.data_dir().to_owned();
        let repo = device.sync.repo().to_owned();
        let aside = data_dir.join(format!("aside-{}", hex(&random_array::<4>())));
        std::fs::create_dir_all(&aside).expect("aside dir");
        if repo.exists() {
            std::fs::rename(&repo, aside.join("sync-repo")).expect("move repo aside");
        }
        let idx_path = data_dir.join("sync-index.json");
        if idx_path.exists() {
            std::fs::rename(&idx_path, aside.join("sync-index.json")).expect("move idx aside");
        }
        for entry in std::fs::read_dir(&data_dir).expect("readdir").flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("sync-control-") || s == "sync-push.journal" || s == "sync-rotation" {
                let _ = std::fs::rename(entry.path(), aside.join(&*s));
            }
        }
        git_out(
            &data_dir,
            &[
                "clone",
                "--quiet",
                trusted_remote.to_str().expect("trusted url"),
                repo.to_str().expect("repo path"),
            ],
        );
        device.sync = Sync::new(&data_dir, &repo);
        device.pull();
        device.push();
    };

    // ── Fork A: Host shows withheld approval to Peer and Void to Owner ──────
    {
        let root = tempfile::tempdir().expect("fork A");
        let (mut owner, mut peer) = pair(root.path());
        tests::set(&mut owner.store, "FORK_A_BASE", "synthetic-base");
        owner.push();
        peer.pull();
        let mut joining = Peer::new(root.path(), "JoinForkA");
        joining.request(&owner);
        owner.pull();
        peer.pull();
        let base_commit = host_main_head(root.path());

        // Owner prepares approval of Joining, captures commit C1, then cancels
        // with Void onto base_commit (C_void).
        owner
            .sync
            .approve(&mut owner.store, &joining.id, &joining.code)
            .expect("stage approval");
        let staged = owner
            .sync
            .stage_push(&owner.store, None)
            .expect("prepare approval");
        let c_withheld = staged
            .commit
            .as_ref()
            .and_then(|c| c.sha.clone())
            .expect("c_withheld");
        assert!(owner.sync.git.push_control(&base_commit, &c_withheld).ok);
        // Host hides c_withheld from Owner so Owner publishes Void!
        host_set_main(root.path(), &base_commit);
        let canceled = owner
            .sync
            .cancel_control(&mut owner.store)
            .expect("owner cancels with Void");
        assert_eq!(canceled["canceled"], true, "{canceled}");
        let c_void = host_main_head(root.path());

        // Host serves c_withheld to Peer, who accepts it and writes a local secret.
        host_set_main(root.path(), &c_withheld);
        peer.pull();
        tests::set(&mut peer.store, "FORK_A_PEER_SECRET", "synthetic-fork-peer");
        peer.push();

        // Host switches back to c_void: Peer's pull refuses the cryptographic fork!
        host_set_main(root.path(), &c_void);
        tests::set(
            &mut owner.store,
            "FORK_A_OWNER_SECRET",
            "synthetic-fork-owner",
        );
        owner.push();
        let fork_err = peer
            .sync
            .pull_remote(&mut peer.store, false)
            .expect_err("peer refuses host-manufactured fork");
        assert!(
            matches!(fork_err.code, "SIGNATURE_INVALID" | "GIT_HISTORY_DIVERGED"),
            "{fork_err}"
        );

        // RECOVERY.md Step 2: create a new trusted bare remote & push Owner's branch.
        let trusted = root.path().join("trusted-remote.git");
        assert!(std::process::Command::new("git")
            .args(["init", "--quiet", "--bare", "-b", "main"])
            .arg(&trusted)
            .status()
            .expect("init trusted")
            .success());
        owner.git(&[
            "remote",
            "set-url",
            "origin",
            trusted.to_str().expect("trusted"),
        ]);
        owner.git(&["push", "--quiet", "-u", "origin", "main"]);
        assert_eq!(
            owner.sync.status_remote(&mut owner.store).expect("st")["state"],
            "IN_SYNC"
        );

        // RECOVERY.md Step 3 on forked Peer.
        run_recovery_clone_step(&trusted, &mut peer);
        assert_eq!(
            peer.sync.status_remote(&mut peer.store).expect("peer st")["state"],
            "IN_SYNC"
        );
        owner.pull();
        assert_eq!(
            owner
                .sync
                .status_remote(&mut owner.store)
                .expect("owner st")["state"],
            "IN_SYNC"
        );
        assert_eq!(
            owner
                .store
                .reveal("Example", "FORK_A_PEER_SECRET", "human")
                .expect("peer secret on owner")
                .value
                .expose(),
            "synthetic-fork-peer"
        );
        assert_eq!(
            peer.store
                .reveal("Example", "FORK_A_OWNER_SECRET", "human")
                .expect("owner secret on peer")
                .value
                .expose(),
            "synthetic-fork-owner"
        );
        let k_peer = peer.sync.keys(&peer.store).expect("k_peer");
        assert!(!peer
            .sync
            .authority(&k_peer)
            .expect("auth")
            .trusted()
            .contains_key(&joining.id));
    }

    // ── Fork B: Host withdraws a confirmed Void and Peer pushes on older base ─
    {
        let root = tempfile::tempdir().expect("fork B");
        let (mut owner, mut peer) = pair(root.path());
        tests::set(&mut owner.store, "FORK_B_BASE", "synthetic-base");
        owner.push();
        peer.pull();
        let mut joining = Peer::new(root.path(), "JoinForkB");
        joining.request(&owner);
        owner.pull();
        peer.pull();
        let base_commit = host_main_head(root.path());

        owner.git(&["config", "remote.origin.receivepack", "false"]);
        owner
            .sync
            .approve(&mut owner.store, &joining.id, &joining.code)
            .expect("stage");
        let _ = owner.sync.push_remote(&mut owner.store, None);
        owner.git(&["config", "--unset", "remote.origin.receivepack"]);
        let canceled = owner
            .sync
            .cancel_control(&mut owner.store)
            .expect("confirmed Void");
        assert_eq!(canceled["canceled"], true, "{canceled}");

        // Host withdraws the confirmed Void back to base_commit; Peer pushes a secret.
        host_set_main(root.path(), &base_commit);
        tests::set(&mut peer.store, "FORK_B_PEER_SECRET", "synthetic-fork-b");
        peer.push();

        // Owner refuses the withdrawn-Void fork cleanly.
        let fork_err = owner
            .sync
            .pull_remote(&mut owner.store, false)
            .expect_err("owner refuses withdrawn-void fork");
        assert!(
            matches!(fork_err.code, "SIGNATURE_INVALID" | "GIT_HISTORY_DIVERGED"),
            "{fork_err}"
        );

        // RECOVERY.md Steps 2 & 3: push authoritative Owner to new trusted remote,
        // move aside & reclone Peer, pull + push.
        let trusted = root.path().join("trusted-remote-b.git");
        assert!(std::process::Command::new("git")
            .args(["init", "--quiet", "--bare", "-b", "main"])
            .arg(&trusted)
            .status()
            .expect("init trusted b")
            .success());
        owner.git(&[
            "remote",
            "set-url",
            "origin",
            trusted.to_str().expect("trusted"),
        ]);
        owner.git(&["push", "--quiet", "-u", "origin", "main"]);
        run_recovery_clone_step(&trusted, &mut peer);
        owner.pull();
        assert_eq!(
            owner.sync.status_remote(&mut owner.store).expect("st")["state"],
            "IN_SYNC"
        );
        assert_eq!(
            peer.sync.status_remote(&mut peer.store).expect("st")["state"],
            "IN_SYNC"
        );
        assert_eq!(
            owner
                .store
                .reveal("Example", "FORK_B_PEER_SECRET", "human")
                .expect("peer secret preserved")
                .value
                .expose(),
            "synthetic-fork-b"
        );
    }

    // ── Fork C: Stale restored sync-index.json from CONTROL_PENDING state ───
    {
        let root = tempfile::tempdir().expect("fork C");
        let (mut owner, mut peer) = pair(root.path());
        let mut joining = Peer::new(root.path(), "JoinForkC");
        joining.request(&owner);
        owner.pull();
        peer.pull();

        // Capture a backup of Owner's sync-index.json while approval is CONTROL_PENDING.
        owner.git(&["config", "remote.origin.receivepack", "false"]);
        owner
            .sync
            .approve(&mut owner.store, &joining.id, &joining.code)
            .expect("stage");
        let _ = owner.sync.push_remote(&mut owner.store, None);
        let stale_index = std::fs::read(owner.sync.index_path()).expect("backup stale index");

        // Now deliver the approval honestly and push a secret.
        owner.git(&["config", "--unset", "remote.origin.receivepack"]);
        owner.push();
        tests::set(&mut owner.store, "STALE_INDEX_SECRET", "synthetic-stale-ok");
        owner.push();
        peer.pull();

        // Restore the stale pending sync-index.json without its staging folder.
        std::fs::write(owner.sync.index_path(), &stale_index).expect("restore stale index");
        owner.restart();
        assert!(
            owner.sync.pull_remote(&mut owner.store, false).is_err()
                || owner.sync.status_remote(&mut owner.store).expect("st")["state"] != "IN_SYNC"
        );

        // RECOVERY.md Step 3: move aside sync-repo + sync-index.json, reclone trusted
        // remote, pull + push -> IN_SYNC with all secrets preserved!
        let remote = root.path().join("remote.git");
        run_recovery_clone_step(&remote, &mut owner);
        assert_eq!(
            owner.sync.status_remote(&mut owner.store).expect("st")["state"],
            "IN_SYNC"
        );
        assert_eq!(
            owner
                .store
                .reveal("Example", "STALE_INDEX_SECRET", "human")
                .expect("secret preserved")
                .value
                .expose(),
            "synthetic-stale-ok"
        );
    }
}
