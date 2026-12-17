//! Moving a project between devices that never share it. The previous holder
//! gets one signed push to re-encrypt it, so losing a race must not use it up.
use super::*;

/// The project is on Peer only, and the owner has not yet moved it.
fn held_by_peer(root: &Path) -> (Peer, Peer, String) {
    let (mut owner, mut peer) = pair(root);
    tests::set(&mut owner.store, "EXAMPLE", "synthetic-only");
    owner.push();
    peer.pull();
    peer.push();
    owner.pull();
    let project = owner.store.find_project("Example").expect("find");
    let selector = format!("tag:{}", project_tag(&project.expect("project").0));
    let out = owner
        .sync
        .scope_set(&mut owner.store, &selector, &["Peer".into()])
        .expect("only peer");
    assert_eq!(out["delivered"], true, "{out}");
    peer.pull();
    peer.push();
    owner.pull();
    owner.push();
    (owner, peer, selector)
}

fn hand_over(owner: &mut Peer, selector: &str) {
    let out = owner
        .sync
        .scope_set(&mut owner.store, selector, &["Owner".into()])
        .expect("hand over");
    assert_eq!(out["delivered"], true, "{out}");
    assert_eq!(out["pendingRotation"], 1, "{out}");
}

fn unrelated_edit(peer: &mut Peer) {
    peer.store
        .create_project("Other", "human")
        .expect("other project");
    let fields = vaultos_core::Fields {
        key: "UNRELATED".into(),
        value: Some(vaultos_core::SecretString::new("synthetic-two")),
        ..Default::default()
    };
    peer.store
        .set_item("Other", &fields, "human")
        .expect("unrelated edit");
}

fn value(peer: &mut Peer, project: &str, key: &str) -> Option<String> {
    peer.store
        .reveal(project, key, "human")
        .ok()
        .map(|r| r.value.expose().to_owned())
}

/// Follow the documented steps: the holder pulls and pushes, then the new holder pulls.
fn finish(owner: &mut Peer, peer: &mut Peer) {
    for _ in 0..2 {
        peer.pull();
        peer.push();
        owner.pull();
        owner.push();
    }
    let status = owner.sync.status(&mut owner.store).expect("status");
    assert_eq!(status["pendingRotation"], 0, "{status}");
    assert_eq!(
        value(owner, "Example", "EXAMPLE").as_deref(),
        Some("synthetic-only")
    );
    for device in [&mut *owner, &mut *peer] {
        assert_eq!(
            value(device, "Other", "UNRELATED").as_deref(),
            Some("synthetic-two")
        );
    }
    owner
        .sync
        .untrust_remote(&mut owner.store, &peer.id)
        .expect("remove the previous holder");
}

#[test]
fn a_final_transfer_that_loses_a_race_can_be_retried() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer, selector) = held_by_peer(root.path());
    hand_over(&mut owner, &selector);
    peer.pull();
    let staged = peer.sync.stage_push(&peer.store, None).expect("stage");
    unrelated_edit(&mut owner);
    owner.push();
    let lost = peer.sync.deliver(&staged);
    assert_eq!(lost["code"], "REMOTE_CHANGED", "{lost}");
    finish(&mut owner, &mut peer);
}

#[test]
fn an_unpushed_edit_does_not_use_up_a_later_final_transfer() {
    let root = tempfile::tempdir().expect("temporary home");
    let (mut owner, mut peer, selector) = held_by_peer(root.path());
    unrelated_edit(&mut peer);
    let staged = peer.sync.stage_push(&peer.store, None).expect("stage");
    hand_over(&mut owner, &selector);
    let lost = peer.sync.deliver(&staged);
    assert_eq!(lost["code"], "REMOTE_CHANGED", "{lost}");
    finish(&mut owner, &mut peer);
}
