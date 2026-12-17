//! These tests use a throwaway bare remote. Move only its branch reference,
//! as an untrusted Git host could; do not roll the device's local pins back.
use super::{pair, tests, Peer};
use crate::approvals::{Choice, Command, Description, Field, Inbox, Packet};
use std::path::Path;

fn advertise(root: &Path, head: &str) {
    assert!(std::process::Command::new("git")
        .current_dir(root.join("remote.git"))
        .args(["update-ref", "refs/heads/main", head])
        .status()
        .expect("test remote")
        .success());
}

fn inbox(peer: &mut Peer) -> Option<Inbox> {
    peer.sync.fetch().expect("fetch");
    peer.sync
        .reload_and_pull(&mut peer.store, false)
        .expect("verified pull")
        .approvals
}

fn send(peer: &Peer, messages: &[Packet]) -> String {
    let staged = peer
        .sync
        .stage_with_approvals(&peer.store, None, Some(messages))
        .expect("stage batch");
    assert_eq!(peer.sync.deliver(&staged)["delivered"], true);
    peer.sync.git.head().expect("published")
}

#[test]
fn withheld_repeated_and_rolled_back_approval_commits_never_resurrect_a_request() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    let channel = server
        .sync
        .approval_channel(&server.store)
        .expect("channel");
    let sent = channel
        .request(
            Description {
                command: Command::Add,
                details: vec![(Field::NewKeys, vec!["NAME_ONLY".into()])],
            },
            "a".repeat(64),
        )
        .expect("request");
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
    server.sync.fetch().expect("fetched");
    advertise(root.path(), &ask);
    assert!(inbox(&mut server).is_none());
    advertise(root.path(), &vote);
    let delivered = inbox(&mut server).expect("latest tip");
    assert!(matches!(&delivered.answers[..], [answer] if sent.accepts(answer)));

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
