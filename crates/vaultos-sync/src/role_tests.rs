//! Signed negative cases and actual age checks against synthetic devices.

use super::*;

struct Peer {
    vault: Store,
    sync: Sync,
    id: String,
    code: String,
}

impl Peer {
    fn new(root: &Path, label: &str) -> Self {
        let (vault, sync, identity) = tests::device(root, label, &root.join("repo"), label);
        Self {
            vault,
            sync,
            id: str_of(&identity, "id").to_owned(),
            code: str_of(&identity, "code").to_owned(),
        }
    }

    fn add(&mut self, other: &mut Self, role: Role) {
        other
            .sync
            .approve(&mut other.vault, &self.id, &self.code)
            .expect("pin");
        self.sync
            .approve_role(&mut self.vault, &other.id, &other.code, role)
            .expect("admit");
    }

    fn pull(&mut self) {
        self.sync
            .pull(&mut self.vault, true, false)
            .expect("verified pull");
    }

    fn push(&self) {
        self.sync.push_local(&self.vault).expect("verified push");
    }

    fn set(&mut self, name: &str, devices: &[&str]) -> Result<Value> {
        let devices: Vec<_> = devices.iter().map(|d| d.to_string()).collect();
        self.sync.scope_set(&mut self.vault, name, &devices)
    }

    fn keys(&self) -> Keys {
        self.sync.keys(&self.vault).expect("keys")
    }

    fn readable(&self) -> usize {
        let keys = self.keys();
        self.sync
            .sync_files("records")
            .iter()
            .filter(|file| {
                let bytes = std::fs::read(self.sync.dir("records").join(file)).expect("record");
                age::decrypt(&keys.age, &bytes).is_ok()
            })
            .count()
    }

    fn role(&self) -> Value {
        self.sync.identity(&self.vault).expect("identity")["role"].clone()
    }

    fn put(&mut self, project: &str) {
        self.vault
            .create_project(project, "human")
            .expect("project");
        let f = vaultos_core::Fields {
            key: "EXAMPLE".into(),
            value: Some(vaultos_core::SecretString::new("synthetic-role-test")),
            ..Default::default()
        };
        self.vault.set_item(project, &f, "human").expect("write");
    }
}

#[test]
fn a_server_can_write_records_but_cannot_administer_the_group_or_sign_a_promotion() {
    let root = tempfile::tempdir().expect("test root");
    let mut owner = Peer::new(root.path(), "Owner");
    let mut server = Peer::new(root.path(), "Server");
    let pending = Peer::new(root.path(), "Pending");
    owner.add(&mut server, Role::AgentServer);
    server.put("Shared");
    server.push();
    owner.pull();
    let scope = server
        .sync
        .scope_show(&server.vault, "Shared")
        .expect("scope");
    let tag = str_of(&scope, "tag");
    assert_eq!(scope["devices"], "all");
    assert_eq!(
        server
            .set("Shared", &["Server"])
            .expect_err("first restriction")
            .code,
        "OWNER_REQUIRED"
    );
    assert!(server
        .sync
        .approve(&mut server.vault, &pending.id, &pending.code)
        .is_err());
    assert!(server
        .sync
        .trust(
            &mut server.vault,
            &pending.keys().identity(),
            &pending.code,
            Role::Owner
        )
        .is_err());
    assert!(server.sync.untrust(&mut server.vault, &owner.id).is_err());
    assert!(server
        .sync
        .set_role(&mut server.vault, &server.id, Role::Owner)
        .is_err());
    assert!(owner
        .sync
        .set_role(&mut owner.vault, &owner.id, Role::AgentServer)
        .is_err());
    let path = owner.sync.dir(AUTHORITY);
    let original = read_json(&path, MAX_MANIFEST).expect("history");
    let previous = owner
        .sync
        .read_history()
        .expect("history")
        .head()
        .to_owned();
    let signing = server.keys();
    for change in [
        Change::Role {
            id: server.id.clone(),
            role: Role::Owner,
        },
        Change::Pair {
            device: Device::new(&pending.keys().identity(), Role::Owner).expect("pending"),
        },
        Change::Scope {
            tag: tag.to_owned(),
            devices: scope::Devices::All,
            rotation: scope::Rotation::default(),
        },
        Change::Remove {
            id: owner.id.clone(),
            last: 1,
        },
        Change::Void {
            abandoned: "a".repeat(64),
        },
    ] {
        for by in [&server.id, &owner.id] {
            let record = json!({"previous":previous, "by":by, "change":change});
            let signature = signing.sign(b"vaultos/v4/sync-devices/4\0", &record);
            // Both a valid server signature and an alleged owner's signature
            // made with the server key must fail before trust or data changes.
            let mut altered = original.clone();
            altered
                .as_array_mut()
                .expect("array")
                .push(json!({"record":record,"signature":signature}));
            write_json(&path, &altered).expect("write");
            assert!(owner.sync.pull(&mut owner.vault, true, true).is_err());
            assert!(owner.sync.push_local(&owner.vault).is_err());
            assert!(owner.sync.verify_manifests(&owner.vault, false).is_err());
        }
    }
    let mut changed = original.clone();
    changed[1]["record"]["change"]["device"]["role"] = json!("owner");
    write_json(&path, &changed).expect("substitute role");
    assert!(owner.sync.pull(&mut owner.vault, true, false).is_err());

    // Neither an entirely new self-signed root nor an unsigned machine-file
    // field can replace the group pinned in the vault, even without the index.
    let mut replacement = Authority::default();
    replacement
        .append(
            &signing,
            Change::Start {
                from: MARKER_VERSION,
                devices: vec![Device::new(&signing.identity(), Role::Owner).expect("device")],
                scopes: Scopes::default(),
                frozen: BTreeMap::new(),
                retired: BTreeMap::new(),
            },
        )
        .expect("different group");
    replacement
        .append(
            &signing,
            Change::Pair {
                device: Device::new(&owner.keys().identity(), Role::AgentServer).expect("device"),
            },
        )
        .expect("other group");
    write_json(&path, &replacement.history).expect("replace group");
    std::fs::remove_file(owner.sync.index_path()).expect("simulate missing index");
    assert!(owner.sync.devices(&owner.vault).is_err());
    write_json(&path, &original).expect("restore");
    let file = owner
        .sync
        .dir("machines")
        .join(format!("{}.json", server.id));
    let request = read_json(&file, MAX_SMALL).expect("request");
    let mut altered = request.clone();
    altered["role"] = json!("owner");
    write_json(&file, &altered).expect("unsigned role");
    assert!(owner.sync.pull(&mut owner.vault, true, true).is_err());
    write_json(&file, &request).expect("restore");
    owner.pull();
    assert_eq!(server.role(), "agent-server");
}

#[test]
fn a_stale_review_cannot_share_another_project_with_the_requester() {
    let root = tempfile::tempdir().expect("test root");
    let mut a = Peer::new(root.path(), "A");
    let mut b = Peer::new(root.path(), "B");
    let mut server = Peer::new(root.path(), "Server");
    a.add(&mut b, Role::Owner);
    server
        .sync
        .approve(&mut server.vault, &a.id, &a.code)
        .expect("pin owner");
    a.put("Work");
    a.push();
    let reviewed = a.sync.scope_list(&a.vault).expect("scope list");
    let work = str_of(&reviewed["projects"][0], "tag").to_owned();
    b.put("New");
    b.push();
    let err = a
        .sync
        .pair_server(
            &mut a.vault,
            &server.id,
            &server.code,
            std::slice::from_ref(&work),
            &[],
        )
        .expect_err("review changed");
    assert!(err.message.contains("Review the projects again"));
    a.push();
    assert_eq!(server.readable(), 0);
    assert!(server.role().is_null());
    let info = a.sync.scope_list(&a.vault).expect("review again");
    let reviewed: Vec<_> = info["projects"]
        .as_array()
        .expect("projects")
        .iter()
        .map(|p| str_of(p, "tag").to_owned())
        .collect();
    assert_eq!(reviewed.len(), 2);
    assert!(reviewed.contains(&work));
    a.sync
        .pair_server(&mut a.vault, &server.id, &server.code, &reviewed, &[])
        .expect("approve");
    a.push();
    assert_eq!(server.readable(), 2);
}

#[test]
fn recipient_refresh_checks_the_encrypted_project_and_path_before_rewrapping() {
    let root = tempfile::tempdir().expect("test root");
    let mut a = Peer::new(root.path(), "A");
    let mut server = Peer::new(root.path(), "Server");
    let mut b = Peer::new(root.path(), "B");
    a.add(&mut server, Role::AgentServer);
    a.put("Private");
    a.set("Private", &["A"]).expect("restrict");
    a.push();
    a.add(&mut b, Role::Owner);
    server.push();

    // The server can copy opaque bytes and sign its own data manifest.
    // A receiving device must never re-encrypt that copy for an open project.
    let path = format!("records/{}", a.sync.sync_files("records")[0]);
    let ciphertext = std::fs::read(a.sync.rel(&path)).expect("opaque ciphertext");
    let copy = format!("records/{}.age", opaque("another:record"));
    std::fs::write(a.sync.rel(&copy), &ciphertext).expect("copy");
    let writer = server.keys();
    let mut m = tests::manifest(&server.sync, &writer);
    let counter = m["counter"].as_u64().expect("counter") + 1;
    m["counter"] = json!(counter);
    m["files"][&copy] = json!({
        "by": server.id, "counter": counter, "digest": sha256_hex(&ciphertext),
        "project": project_tag("another"), "epoch": 0
    });
    tests::signed_by(&server.sync, &writer, &m);
    assert!(a
        .sync
        .push_local(&a.vault)
        .expect_err("rejected copy")
        .message
        .contains("binding"));
    assert_eq!(server.readable() + b.readable(), 0);
    assert_eq!(
        std::fs::read(a.sync.rel(&copy)).expect("unchanged"),
        ciphertext
    );
}

#[test]
fn an_excluded_owner_cannot_remove_the_last_witness_to_a_transfer() {
    let root = tempfile::tempdir().expect("test root");
    let mut a = Peer::new(root.path(), "A");
    let mut b = Peer::new(root.path(), "B");
    let mut c = Peer::new(root.path(), "C");
    a.add(&mut b, Role::Owner);
    a.add(&mut c, Role::AgentServer);
    a.put("Private");
    a.push();
    a.set("Private", &["C"]).expect("handoff");
    let result = b.sync.untrust(&mut b.vault, &a.id);
    assert!(result
        .expect_err("wait for C")
        .message
        .contains("recipient"));
    c.pull();
    c.push();
    b.sync.untrust(&mut b.vault, &a.id).expect("witnessed");
    b.push();
    c.sync.untrust(&mut c.vault, &a.id).expect("confirm");
    c.pull();
    assert_eq!(c.readable(), 1);
    assert_eq!(b.readable(), 0);
}

#[test]
fn pairing_review_includes_unpublished_deletion_markers() {
    let root = tempfile::tempdir().expect("test root");
    let mut a = Peer::new(root.path(), "A");
    let mut server = Peer::new(root.path(), "Server");
    a.put("Private");
    let (id, _) = a.vault.delete_project("Private", "human").expect("delete");
    let tag = project_tag(&id);
    let projects = a.sync.scope_list(&a.vault).expect("review");
    assert_eq!(projects["projects"][0]["tag"], tag);
    a.set(&format!("tag:{tag}"), &["A"]).expect("restrict");
    a.add(&mut server, Role::AgentServer);
    a.push();
    let files = a.sync.sync_files("tombstones");
    assert_eq!(files.len(), 2);
    for file in files {
        let bytes = std::fs::read(a.sync.dir("tombstones").join(file)).expect("tombstone");
        assert!(age::decrypt(&a.keys().age, &bytes).is_ok());
        assert!(age::decrypt(&server.keys().age, &bytes).is_err());
    }
}

#[test]
fn pending_transfer_keeps_a_holder_and_reserves_its_next_push() {
    let root = tempfile::tempdir().expect("test root");
    let mut a = Peer::new(root.path(), "A");
    let mut b = Peer::new(root.path(), "B");
    let mut c = Peer::new(root.path(), "C");
    a.add(&mut b, Role::Owner);
    a.add(&mut c, Role::AgentServer);
    a.put("Private");
    a.push();
    a.set("Private", &["A"]).expect("restrict");
    let info = a.sync.scope_show(&a.vault, "Private").expect("scope");
    let tag = str_of(&info, "tag");
    b.set(tag, &["C"]).expect("request transfer");
    assert_eq!(
        b.sync.status(&mut b.vault).expect("status")["pendingRotation"],
        1
    );
    assert!(b
        .sync
        .untrust(&mut b.vault, &a.id)
        .expect_err("do not lose the only copy")
        .message
        .contains("pending project rotations"));
    assert!(a
        .sync
        .set_role(&mut a.vault, &c.id, Role::Owner)
        .expect_err("counter reserved")
        .message
        .contains("pending project transfer"));
    // The holder can also change the same policy before its next data push.
    assert_eq!(
        a.set(tag, &["B"]).expect("supersede pending change")["pendingRotation"],
        0
    );
    b.pull();
    assert_eq!(b.readable(), 1);
    assert_eq!(
        b.sync.status(&mut b.vault).expect("status")["pendingRotation"],
        0
    );
    assert_eq!(a.readable() + c.readable(), 0);
    assert_eq!(c.role(), "agent-server");
}

#[test]
fn roles_can_change_and_a_demoted_owner_cannot_replay_a_previous_grant() {
    let root = tempfile::tempdir().expect("test root");
    let mut a = Peer::new(root.path(), "A");
    let mut b = Peer::new(root.path(), "B");
    a.add(&mut b, Role::AgentServer);
    a.put("Shared");
    a.push();
    a.set("Shared", &["A", "B"]).expect("first policy");
    b.pull();
    a.sync
        .set_role(&mut a.vault, &b.id, Role::Owner)
        .expect("promote");
    b.pull();
    assert_eq!(b.role(), "owner");
    b.set("Shared", &["B"]).expect("different owner can narrow");
    assert_eq!(a.readable(), 0);
    a.pull();
    a.sync
        .set_role(&mut a.vault, &b.id, Role::AgentServer)
        .expect("demote");
    b.pull();
    assert_eq!(b.role(), "agent-server");
    assert!(b.set("Shared", &["all"]).is_err());
    let path = a.sync.dir(AUTHORITY);
    let original = read_json(&path, MAX_MANIFEST).expect("history");
    let mut rollback = original.clone();
    rollback.as_array_mut().expect("array").pop();
    write_json(&path, &rollback).expect("rollback");
    assert!(b.set("Shared", &["all"]).is_err());
    assert!(a.sync.pull(&mut a.vault, true, false).is_err());
    write_json(&path, &original).expect("restore");
    a.set("Shared", &["all"]).expect("change from outside");
    assert_eq!(a.readable(), 0);
    b.push();
    assert_eq!(a.readable(), 1);
    a.pull();
}

#[test]
fn removal_preserves_the_departing_writers_last_record_and_remote_only_tombstone() {
    let root = tempfile::tempdir().expect("test root");
    let mut owner = Peer::new(root.path(), "Owner");
    let mut server = Peer::new(root.path(), "Server");
    owner.add(&mut server, Role::AgentServer);
    owner.push();
    server.put("Shared");
    server.put("Deleted");
    server
        .vault
        .delete_item("Deleted", "EXAMPLE", "human")
        .expect("trash");
    server
        .vault
        .purge_item("Deleted", "EXAMPLE", "human")
        .expect("purge");
    server.push();
    // The owner has not pulled or pushed a copy of either entry yet.
    assert_eq!(server.readable(), 1);
    let tomb = owner
        .sync
        .dir("tombstones")
        .join(&owner.sync.sync_files("tombstones")[0]);
    let before = std::fs::read(&tomb).expect("old tombstone");
    assert!(age::decrypt(&server.keys().age, &before).is_ok());
    owner
        .sync
        .untrust(&mut owner.vault, &server.id)
        .expect("remove");
    owner.push();
    assert_eq!(server.readable(), 0);
    assert_eq!(owner.readable(), 1);
    let after = std::fs::read(&tomb).expect("tombstone");
    assert!(age::decrypt(&server.keys().age, &after).is_err());
    assert!(age::decrypt(&owner.keys().age, &after).is_ok());
    owner.pull();
    assert!(owner
        .vault
        .find_project("Shared")
        .expect("projects")
        .is_some());
}

#[test]
fn a_new_device_can_read_old_deletion_markers_while_their_writer_is_offline() {
    let root = tempfile::tempdir().expect("test root");
    let mut a = Peer::new(root.path(), "A");
    let mut b = Peer::new(root.path(), "B");
    a.add(&mut b, Role::Owner);
    a.put("Shared");
    a.push();
    b.pull();
    // B creates and deletes an item and a whole project that A never receives while they exist.
    b.put("Gone");
    b.vault
        .delete_item("Gone", "EXAMPLE", "human")
        .expect("trash");
    b.vault
        .purge_item("Gone", "EXAMPLE", "human")
        .expect("purge");
    b.vault.delete_project("Gone", "human").expect("project");
    b.push();
    a.pull();
    assert!(a.vault.tombstones().expect("markers").is_empty());
    let markers = a.sync.sync_files("tombstones");
    assert_eq!(markers.len(), 2);

    // B stays offline from here on.
    for (n, role) in [Role::AgentServer, Role::Owner].into_iter().enumerate() {
        let mut new = Peer::new(root.path(), &format!("New{n}"));
        a.add(&mut new, role);
        a.push();
        let keys = new.keys();
        for file in &markers {
            let bytes = std::fs::read(a.sync.dir("tombstones").join(file)).expect("marker");
            assert!(age::decrypt(&keys.age, &bytes).is_ok());
        }
        new.pull();
        assert_eq!(new.readable(), 1);
        assert!(new.vault.find_project("Gone").expect("projects").is_none());
        new.push();
        a.pull();
    }
    assert_eq!(a.sync.sync_files("tombstones"), markers);
}

#[test]
fn two_owners_can_rotate_an_opaque_project_without_receiving_its_contents() {
    let root = tempfile::tempdir().expect("test root");
    let mut a = Peer::new(root.path(), "A");
    let mut b = Peer::new(root.path(), "B");
    let mut c = Peer::new(root.path(), "C");
    a.add(&mut b, Role::Owner);
    b.add(&mut c, Role::AgentServer);
    a.put("Private");
    a.set("Private", &["A"]).expect("initial scope");
    a.push();
    let tag = a.sync.scope_show(&a.vault, "Private").expect("show")["tag"]
        .as_str()
        .expect("tag")
        .to_owned();
    b.pull();
    assert!(b.vault.find_project("Private").expect("projects").is_none());
    assert_eq!(b.readable(), 0);
    assert_eq!(
        b.set(&tag, &["A", "C"]).expect("owner outside set")["pendingRotation"],
        1
    );
    assert_eq!(c.readable(), 0);
    a.push();
    assert_eq!(b.readable(), 0);
    assert_eq!(c.readable(), 1);
    c.pull();
    assert_eq!(
        b.sync.scope_show(&b.vault, &tag).expect("show")["pendingRotation"],
        0
    );
    a.set("Private", &["C"]).expect("owner can leave a set");
    assert_eq!(a.readable(), 0);
    c.pull();
    assert_eq!(
        b.set(&tag, &["B"]).expect("disjoint change")["pendingRotation"],
        1
    );
    c.push();
    assert_eq!(c.readable(), 0);
    assert_eq!(b.readable(), 1);
    b.pull();
    assert!(b.vault.find_project("Private").expect("project").is_some());
    assert!(c.set("Private", &["all"]).is_err());
    b.set("Private", &["all"]).expect("widen");
    a.pull();
    c.pull();
}

#[test]
fn two_changes_while_offline_transfer_once_to_the_final_audience() {
    let root = tempfile::tempdir().expect("test root");
    let mut a = Peer::new(root.path(), "A");
    let mut b = Peer::new(root.path(), "B");
    let mut c = Peer::new(root.path(), "C");
    let mut d = Peer::new(root.path(), "D");
    a.add(&mut b, Role::Owner);
    a.add(&mut c, Role::AgentServer);
    a.add(&mut d, Role::AgentServer);
    c.put("Shared");
    c.push();
    a.pull();
    a.set("Shared", &["C"]).expect("original audience");
    let info = a.sync.scope_show(&a.vault, "Shared").expect("scope");
    let tag = str_of(&info, "tag");
    assert_eq!(
        b.set(tag, &["B"]).expect("first change")["pendingRotation"],
        1
    );
    assert_eq!(
        a.set(tag, &["D"]).expect("second change")["pendingRotation"],
        1
    );
    assert_eq!(d.readable(), 0);
    c.push();
    d.pull();
    assert_eq!(d.readable(), 1);
    assert_eq!(a.readable() + b.readable() + c.readable(), 0);

    // The old holder cannot sign a different file at the same transfer
    // counter by increasing its outer manifest counter.
    let writer = c.keys();
    let mut m = tests::manifest(&c.sync, &writer);
    let path = format!("records/{}", c.sync.sync_files("records")[0]);
    let old = std::fs::read(c.sync.rel(&path)).expect("read current");
    let recipient = d.keys().age;
    let plain = Zeroizing::new(age::decrypt(&recipient, &old).expect("readable"));
    let other = Sync::encrypt(&[&recipient.to_public()], &plain).expect("new ciphertext");
    m["counter"] = json!(m["counter"].as_u64().expect("counter") + 1);
    m["files"][&path]["digest"] = json!(sha256_hex(&other));
    std::fs::write(c.sync.rel(&path), other).expect("replace");
    tests::signed_by(&c.sync, &writer, &m);
    let err = d
        .sync
        .pull(&mut d.vault, true, false)
        .expect_err("single use");
    assert!(err.message.contains("Reused final project transfer"));
}

fn as_format_three(peers: &mut [&mut Peer]) {
    let sync = &peers[0].sync;
    let pins = sync.read_history().expect("history").trusted();
    let mut hashes = BTreeMap::new();
    for peer in peers.iter() {
        let keys = peer.keys();
        let mut manifest = tests::manifest(sync, &keys);
        manifest
            .as_object_mut()
            .expect("manifest")
            .remove("authority");
        manifest["syncVersion"] = json!(3);
        hashes.insert(
            peer.id.clone(),
            sha256_hex(canonical_json(&manifest).as_bytes()),
        );
        tests::signed_by(sync, &keys, &manifest);
        write_json(
            &sync.dir("machines").join(format!("{}.json", peer.id)),
            &keys.identity(),
        )
        .expect("identity");
    }
    std::fs::remove_file(sync.dir(AUTHORITY)).expect("remove new history");
    write_json(&sync.dir(MARKER), &json!({"app":APP,"version":3})).expect("marker");
    for peer in peers.iter_mut() {
        let mut keys = peer.keys();
        keys.group = None;
        keys.anchor = None;
        peer.vault.set_sync_keys(keys.to_value()).expect("old keys");
        peer.vault.set_sync_trust(pins.clone()).expect("old trust");
        let mut idx = peer.sync.read_index(&keys).expect("index");
        idx.authority = None;
        idx.sync_version = Some(3);
        for (id, entry) in &mut idx.seen_manifests {
            entry.hash.clone_from(&hashes[id]);
        }
        peer.sync
            .write_index(&keys, &mut idx)
            .expect("legacy index");
    }
}

#[test]
fn a_higher_epoch_cannot_replace_a_pinned_controller_at_migration() {
    let root = tempfile::tempdir().expect("test root");
    let mut a = Peer::new(root.path(), "Controller");
    let mut x = Peer::new(root.path(), "Other");
    a.add(&mut x, Role::AgentServer);
    a.vault.create_project("Empty", "human").expect("project");
    a.set("Empty", &["Controller", "Other"]).expect("scope");
    let info = a.sync.scope_show(&a.vault, "Empty").expect("scope");
    a.push();
    x.pull();
    x.push();
    a.pull();
    as_format_three(&mut [&mut a, &mut x]);

    // Build an otherwise valid migration with matching public keys, frozen
    // legacy manifests and a genuine signature from the wrong controller.
    let mut keys = x.keys();
    let mut checked = x
        .sync
        .check_version(&x.vault, &keys, false, &BTreeSet::new(), 3)
        .expect("verified format 3")
        .require_clean()
        .expect("clean");
    checked
        .scopes
        .advance(
            str_of(&info, "tag"),
            &x.id,
            scope::Devices::Only(BTreeSet::from([a.id.clone(), x.id.clone()])),
        )
        .expect("advance epoch");
    let mut auth = Authority::default();
    auth.append(
        &keys,
        Change::Start {
            from: 3,
            devices: vec![
                Device::new(&a.keys().identity(), Role::AgentServer).expect("A"),
                Device::new(&keys.identity(), Role::Owner).expect("X"),
            ],
            scopes: checked.scopes.clone(),
            frozen: checked.frozen.clone(),
            retired: checked.retired.clone(),
        },
    )
    .expect("signed genesis");
    let forged_code = code(auth.root());
    keys.group = Some(auth.root().to_owned());
    keys.anchor = keys.group.clone();
    checked.authority = Some(auth);
    x.sync
        .commit_control(
            &mut x.vault,
            &keys,
            &checked,
            "sync_migrate",
            BTreeMap::new(),
        )
        .expect("publish signed snapshot");
    let before = std::fs::read(a.sync.index_path()).expect("old pins");
    let error = a
        .sync
        .confirm_migration(&mut a.vault, &forged_code, std::slice::from_ref(&x.id))
        .expect_err("controller changed despite the matching code");
    assert!(error.message.contains("pinned format 3 project controller"));
    assert!(a.keys().group.is_none());
    assert_eq!(std::fs::read(a.sync.index_path()).expect("pins"), before);
}

#[test]
fn migration_keeps_all_controllers_and_grants_no_implicit_administration_to_other_peers() {
    let root = tempfile::tempdir().expect("test root");
    let mut a = Peer::new(root.path(), "A");
    let mut b = Peer::new(root.path(), "B");
    let mut c = Peer::new(root.path(), "C");
    a.add(&mut b, Role::Owner);
    a.add(&mut c, Role::AgentServer);
    a.put("Shared");
    a.set("Shared", &["A", "B"]).expect("policy a");
    a.push();
    b.pull();
    b.put("Private");
    b.set("Private", &["B"]).expect("policy b");
    b.push();
    a.pull();
    a.push();
    c.pull();
    c.push();
    as_format_three(&mut [&mut a, &mut b, &mut c]);
    assert_eq!(
        a.sync
            .pull(&mut a.vault, true, false)
            .expect_err("explicit only")
            .code,
        "UNSUPPORTED_REPOSITORY"
    );
    assert!(c.sync.migrate(&mut c.vault).is_err());
    assert_eq!(a.readable(), 1);
    let migrated = a
        .sync
        .migrate(&mut a.vault)
        .expect("migrate without B's private key");
    let code = str_of(&migrated, "migrationCode");
    assert_eq!(
        a.sync.identity(&a.vault).expect("show code again")["migrationCode"],
        code
    );
    let mut review = String::new();
    let expected_owners = [a.id.clone(), b.id.clone()];
    assert!(b
        .sync
        .confirm_migration_with_review(&mut b.vault, "incorrect", |_| Ok(()))
        .is_err());
    assert!(b
        .sync
        .confirm_migration_with_review(&mut b.vault, code, |r| {
            review = r.summary().to_owned();
            Err(SyncError::plain("declined by human"))
        })
        .is_err());
    let owners = review.lines().next().expect("owner set");
    assert!(owners.contains(&a.id) && owners.contains(&b.id) && !owners.contains(&c.id));
    assert!(review.contains(&format!("\"C\" ({})", c.id)) && review.contains("agent-server"));
    assert!(review.contains("2 restricted"));
    assert!(!review.contains("Private") && !review.contains("synthetic-role-test"));
    assert!(b.keys().group.is_none());
    // Missing, incomplete, extra or duplicate --owners must refuse even with the matching code.
    for bad in [
        vec![],
        vec![a.id.clone()],
        vec![a.id.clone(), b.id.clone(), c.id.clone()],
        vec![a.id.clone(), a.id.clone()],
    ] {
        assert!(b.sync.confirm_migration(&mut b.vault, code, &bad).is_err());
        assert!(b.keys().group.is_none());
    }
    let file = a.sync.dir("records").join(&a.sync.sync_files("records")[0]);
    let original = std::fs::read(&file).expect("read ciphertext");
    std::fs::write(&file, b"modified").expect("change ciphertext");
    assert!(b
        .sync
        .confirm_migration(&mut b.vault, code, &expected_owners)
        .is_err());
    assert!(b.keys().group.is_none(), "cannot pin an invalid snapshot");
    std::fs::write(&file, original).expect("restore ciphertext");
    assert!(c.sync.pull(&mut c.vault, true, false).is_err());
    b.sync
        .confirm_migration(&mut b.vault, code, &expected_owners)
        .expect("confirm b");
    c.sync
        .confirm_migration(&mut c.vault, code, &["A".into(), "B".into()])
        .expect("confirm c");
    assert_eq!(a.role(), "owner");
    assert_eq!(b.role(), "owner");
    assert_eq!(c.role(), "agent-server");
    assert_eq!(a.readable(), 1);
    assert_eq!(b.readable(), 2);
    assert_eq!(c.readable(), 0);
    b.set("Shared", &["B"]).expect("new owner of old scope");
    assert_eq!(a.readable(), 0);
    c.push();
    a.pull();
    assert!(c.sync.set_role(&mut c.vault, &c.id, Role::Owner).is_err());
}

#[test]
fn a_group_without_controllers_bootstraps_only_the_explicit_migrator() {
    let root = tempfile::tempdir().expect("test root");
    let mut a = Peer::new(root.path(), "A");
    let mut b = Peer::new(root.path(), "B");
    a.add(&mut b, Role::Owner);
    a.put("Shared");
    a.push();
    b.pull();
    b.push();
    as_format_three(&mut [&mut a, &mut b]);
    let migrated = b.sync.migrate(&mut b.vault).expect("explicit migration");
    a.sync
        .confirm_migration(
            &mut a.vault,
            str_of(&migrated, "migrationCode"),
            std::slice::from_ref(&b.id),
        )
        .expect("confirm");
    assert_eq!(a.role(), "agent-server");
    assert_eq!(b.role(), "owner");
    assert_eq!(
        a.sync.scope_show(&a.vault, "Shared").expect("show")["devices"],
        "all"
    );
}

#[test]
fn non_git_sync_folder_reports_access_changes_done_and_audits_them() {
    let root = tempfile::tempdir().expect("test root");
    let mut owner = Peer::new(root.path(), "Owner");
    let mut peer = Peer::new(root.path(), "Peer");
    let mut third = Peer::new(root.path(), "Third");
    assert!(!owner.sync.git.is_repo());
    let audits = |p: &Peer| -> Vec<(String, String)> {
        p.vault
            .verify_audit()
            .expect("audit")
            .1
            .into_iter()
            .map(|e| (e.action, e.detail))
            .collect()
    };

    peer.sync
        .approve(&mut peer.vault, &owner.id, &owner.code)
        .expect("pin owner");
    let approved = owner
        .sync
        .approve_role(&mut owner.vault, &peer.id, &peer.code, Role::AgentServer)
        .expect("approve");
    assert_eq!(approved["pending"], false, "{approved}");
    assert_eq!(approved["delivered"], true, "{approved}");
    assert!(audits(&owner)
        .iter()
        .any(|(a, d)| a == "sync_trust" && d.contains(&peer.id)));

    third
        .sync
        .approve(&mut third.vault, &owner.id, &owner.code)
        .expect("pin owner");
    let trusted = owner
        .sync
        .trust(
            &mut owner.vault,
            &third.keys().identity(),
            &third.code,
            Role::AgentServer,
        )
        .expect("trust");
    assert_eq!(trusted["pending"], false, "{trusted}");
    assert_eq!(trusted["delivered"], true, "{trusted}");
    assert!(audits(&owner)
        .iter()
        .any(|(a, d)| a == "sync_trust" && d.contains(&third.id)));

    let role = owner
        .sync
        .set_role(&mut owner.vault, &peer.id, Role::Owner)
        .expect("role");
    assert_eq!(role["delivered"], true, "{role}");
    assert_eq!(role["pending"], false, "{role}");
    assert_eq!(role["discarded"], false, "{role}");
    assert_eq!(peer.role(), "owner");
    assert!(audits(&owner)
        .iter()
        .any(|(a, d)| a == "sync_role" && d.contains(&peer.id)));

    owner.put("Private");
    owner.push();
    let scoped = owner.set("Private", &["Owner"]).expect("scope");
    assert_eq!(scoped["delivered"], true, "{scoped}");
    assert_eq!(scoped["pending"], false, "{scoped}");
    assert_eq!(scoped["discarded"], false, "{scoped}");
    assert!(audits(&owner).iter().any(|(a, _)| a == "sync_scope"));

    let removed_remote = owner
        .sync
        .untrust_remote(&mut owner.vault, &peer.id)
        .expect("untrust_remote");
    assert_eq!(removed_remote["removed"], true, "{removed_remote}");
    assert_eq!(removed_remote["delivered"], true, "{removed_remote}");
    assert_eq!(removed_remote["pending"], false, "{removed_remote}");
    assert_eq!(removed_remote["discarded"], false, "{removed_remote}");
    assert!(!owner
        .sync
        .read_history()
        .expect("history")
        .devices
        .contains_key(&peer.id));
    assert!(audits(&owner)
        .iter()
        .any(|(a, d)| a == "sync_untrust" && d.contains(&peer.id)));

    let removed_local = owner
        .sync
        .untrust(&mut owner.vault, &third.id)
        .expect("untrust");
    assert_eq!(removed_local["removed"], true, "{removed_local}");
    assert_eq!(removed_local["delivered"], true, "{removed_local}");
    assert_eq!(removed_local["pending"], false, "{removed_local}");
    assert!(audits(&owner)
        .iter()
        .any(|(a, d)| a == "sync_untrust" && d.contains(&third.id)));
}
