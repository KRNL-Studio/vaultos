//! Independent synthetic vaults and checkouts sharing one local bare remote.

use super::*;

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
    for pin in ["history", "counter", "hash", "missing", "scope"] {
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
    let err = owner
        .sync
        .cancel_control(&mut owner.store)
        .expect_err("already delivered");
    assert!(err.message.contains("already delivered"), "{err}");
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
