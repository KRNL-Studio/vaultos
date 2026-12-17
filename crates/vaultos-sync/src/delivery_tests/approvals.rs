//! These tests use a throwaway bare remote. Move only its branch reference,
//! as an untrusted Git host could; do not roll the device's local pins back.
use super::{pair, tests, Peer};
use crate::approvals::{Choice, Command, Description, Field, Inbox, Packet, Sent};
use crate::Role;
use std::path::Path;

fn advertise(root: &Path, head: &str) {
    assert!(std::process::Command::new("git")
        .current_dir(root.join("remote.git"))
        .args(["update-ref", "refs/heads/main", head])
        .status()
        .expect("test remote")
        .success());
}

pub(super) fn inbox(peer: &mut Peer) -> Option<Inbox> {
    peer.sync
        .fetch_and_prepare(&peer.store)
        .expect("fetch and verify");
    peer.sync
        .reload_and_pull(&mut peer.store, false)
        .expect("verified pull")
        .approvals
}

pub(super) fn send(peer: &Peer, messages: &[Packet]) -> String {
    let staged = peer
        .sync
        .stage_with_approvals(&peer.store, None, Some(messages))
        .expect("stage batch");
    assert_eq!(peer.sync.deliver(&staged)["delivered"], true);
    peer.sync.git.head().expect("published")
}

pub(super) fn add_request(server: &Peer) -> Sent {
    server
        .sync
        .approval_channel(&server.store)
        .expect("channel")
        .request(
            Description {
                command: Command::Add,
                details: vec![(Field::NewKeys, vec!["NAME_ONLY".into()])],
            },
            "a".repeat(64),
            &Default::default(),
        )
        .expect("request")
}

pub(super) fn trio(home: &Path) -> (Peer, Peer, Peer) {
    let (mut owner, mut server) = pair(home);
    let mut backup = Peer::new(home, "Backup");
    backup.request(&owner);
    owner.pull();
    owner
        .sync
        .approve_role(&mut owner.store, &backup.id, &backup.code, Role::Owner)
        .expect("admit second owner");
    owner.push();
    backup.pull();
    backup.push();
    server.pull();
    server.push();
    owner.pull();

    (owner, server, backup)
}

#[test]
fn restricted_reviews_and_answers_are_sealed_only_to_eligible_owners() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server, mut backup) = trio(root.path());
    let (id, _) = owner
        .store
        .create_project("Restricted", "human")
        .expect("project");
    let (private, _) = owner
        .store
        .create_project("Server only", "human")
        .expect("private");
    owner.push();
    for (name, devices) in [
        ("Restricted", vec![owner.id.clone(), server.id.clone()]),
        ("Server only", vec![server.id.clone()]),
    ] {
        let change = owner
            .sync
            .scope_set(&mut owner.store, name, &devices)
            .expect("restrict");
        assert_eq!(change["delivered"], true);
    }
    server.pull();
    server.push();
    let channel = server
        .sync
        .approval_channel(&server.store)
        .expect("channel");
    let submit = |projects| {
        channel.request(
            Description {
                command: Command::Add,
                details: vec![
                    (Field::Projects, vec!["Restricted".into()]),
                    (Field::NewKeys, vec!["NAME_ONLY".into()]),
                ],
            },
            "d".repeat(64),
            &projects,
        )
    };
    assert_eq!(
        submit([id.clone(), private].into())
            .expect_err("no common owner")
            .code,
        "NO_REVIEWER"
    );
    let sent = submit([id].into()).expect("one eligible owner");
    send(&server, std::slice::from_ref(sent.packet()));
    let review = inbox(&mut owner)
        .expect("delivery")
        .reviews
        .pop()
        .expect("review");
    assert!(inbox(&mut backup).expect("excluded").reviews.is_empty());
    let excluded = backup.sync.keys(&backup.store).expect("excluded keys");
    let cannot_decrypt = |sender: &Peer| {
        let keys = sender.sync.keys(&sender.store).expect("sender");
        let manifest = tests::manifest(&sender.sync, &keys);
        let bytes = crate::unb64(
            manifest["approvals"][0].as_str().expect("packet"),
            "approval",
        )
        .expect("wire");
        assert!(age::decrypt(&excluded.age, &bytes).is_err());
    };
    cannot_decrypt(&server);
    assert!(backup
        .sync
        .approval_channel(&backup.store)
        .expect("owner")
        .decide(&review, Choice::Once)
        .is_err());
    let answer = owner
        .sync
        .approval_channel(&owner.store)
        .expect("owner")
        .decide(&review, Choice::Once)
        .expect("sign");
    send(&owner, std::slice::from_ref(answer.packet()));
    cannot_decrypt(&owner);
    assert!(inbox(&mut backup).expect("excluded").answers.is_empty());
    let delivered = inbox(&mut server).expect("return");
    assert!(matches!(&delivered.answers[..], [a] if sent.accepts(a)));
}

#[test]
fn signing_as_an_owner_is_insufficient_after_demotion_or_removal() {
    for remove in [false, true] {
        let root = tempfile::tempdir().expect("home");
        let (mut owner, mut server, mut backup) = trio(root.path());
        let sent = add_request(&server);
        send(&server, std::slice::from_ref(sent.packet()));
        let review = inbox(&mut backup)
            .expect("review")
            .reviews
            .pop()
            .expect("request");
        let vote = backup
            .sync
            .approval_channel(&backup.store)
            .expect("second owner")
            .decide(&review, Choice::Once)
            .expect("sign while still an owner");
        send(&backup, std::slice::from_ref(vote.packet()));

        // The server was offline. A different owner has already changed
        // membership by the time it sees the genuine signed answer.
        owner.pull();
        if remove {
            let change = owner
                .sync
                .untrust_remote(&mut owner.store, &backup.id)
                .expect("remove");
            assert_eq!(change["delivered"], true);
            let halted = server
                .sync
                .pull_remote(&mut server.store, false)
                .expect_err("must confirm removal");
            assert!(halted.message.contains("removed from sync"));
            server
                .sync
                .untrust(&mut server.store, &backup.id)
                .expect("confirm removal");
        } else {
            let change = owner
                .sync
                .set_role(&mut owner.store, &backup.id, Role::AgentServer)
                .expect("demote");
            assert_eq!(change["delivered"], true);
            backup.pull();
            assert!(backup
                .sync
                .approval_channel(&backup.store)
                .expect("demoted")
                .decide(&review, Choice::Once)
                .is_err());
        }
        assert!(inbox(&mut server).expect("current tip").answers.is_empty());
        assert!(!server
            .sync
            .approval_channel(&server.store)
            .expect("verified history")
            .current(sent.packet()));
    }
}

#[test]
fn withheld_repeated_and_rolled_back_approval_commits_never_resurrect_a_request() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    let sent = add_request(&server);
    let messages = std::slice::from_ref(sent.packet());
    let ask = send(&server, messages);
    assert_eq!(
        send(&server, messages),
        ask,
        "unchanged batches do not commit"
    );
    let keys = server.sync.keys(&server.store).expect("keys");
    let manifest = tests::manifest(&server.sync, &keys);
    assert_eq!(manifest["approvals"].as_array().expect("batch").len(), 1);
    assert!(!manifest.to_string().contains("NAME_ONLY"));
    assert!(!manifest.to_string().contains(sent.id()));
    let mut pending = inbox(&mut owner).expect("review");
    let review = pending.reviews.pop().expect("request");
    let decision = owner
        .sync
        .approval_channel(&owner.store)
        .expect("current")
        .decide(&review, Choice::Once)
        .expect("approve");
    let vote = send(&owner, std::slice::from_ref(decision.packet()));

    // Holding the answer back, or serving the same tip repeatedly, does not grant.
    advertise(root.path(), &ask);
    for _ in 0..2 {
        assert!(inbox(&mut server).expect("old tip").answers.is_empty());
    }
    // Even if the checkout already contains the vote, a remote no longer
    // advertising that tip cannot get a decision out of this pull.
    advertise(root.path(), &vote);
    server
        .sync
        .fetch_and_prepare(&server.store)
        .expect("fetched");
    // An ordinary wildcard fetch can succeed with no matching branch
    // and leave the cached origin/main (including the answer) intact.
    assert!(std::process::Command::new("git")
        .current_dir(root.path().join("remote.git"))
        .args(["update-ref", "-d", "refs/heads/main"])
        .status()
        .expect("hide branch")
        .success());
    server.sync.fetch().expect_err("missing remote branch");
    advertise(root.path(), &ask);
    // Rewinding an unverified pull back to `ask` leaves no approval answers;
    // even once `vote` is verified and pinned, advertising `ask` later yields None.
    assert!(inbox(&mut server).is_none_or(|i| i.answers.is_empty()));
    advertise(root.path(), &vote);
    let delivered = inbox(&mut server).expect("latest tip");
    assert!(matches!(&delivered.answers[..], [answer] if sent.accepts(answer)));
    advertise(root.path(), &ask);
    assert!(inbox(&mut server).is_none());

    let cleared = send(&server, &[]);
    assert_ne!(cleared, vote);
    assert!(tests::manifest(&server.sync, &keys)
        .get("approvals")
        .is_none());
    let cleared_inbox = inbox(&mut owner).expect("consumed");
    assert!(cleared_inbox.reviews.is_empty() && cleared_inbox.answers.is_empty());
    let finished = send(&owner, &[]);
    assert_eq!(finished, send(&owner, &[]));
    assert!(inbox(&mut server).expect("clean").answers.is_empty());
    let pins = server.pins();
    // Restoring two previously valid, signed manifests must also fail
    // when the host puts them together in a new tree.
    let request_file = format!("manifests/{}.json", server.id);
    let answer_file = format!("manifests/{}.json", owner.id);
    server.git(&[
        "restore",
        "--source",
        &vote,
        "--",
        &request_file,
        &answer_file,
    ]);
    let err = server
        .sync
        .pull(&mut server.store, true, false)
        .expect_err("manifest rollback");
    assert_eq!(err.code, "SIGNATURE_INVALID");
    assert_eq!(server.pins(), pins);
}
