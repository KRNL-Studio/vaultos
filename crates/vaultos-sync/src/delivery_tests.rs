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

    fn push(&self) -> Value {
        let out = self.sync.push_remote(&self.store, None).expect("push");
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
