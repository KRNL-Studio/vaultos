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
    assert!(b.sync.confirm_migration(&mut b.vault, "incorrect").is_err());
    assert!(c.sync.pull(&mut c.vault, true, false).is_err());
    b.sync
        .confirm_migration(&mut b.vault, code)
        .expect("confirm b");
    c.sync
        .confirm_migration(&mut c.vault, code)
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
        .confirm_migration(&mut a.vault, str_of(&migrated, "migrationCode"))
        .expect("confirm");
    assert_eq!(a.role(), "agent-server");
    assert_eq!(b.role(), "owner");
    assert_eq!(
        a.sync.scope_show(&a.vault, "Shared").expect("show")["devices"],
        "all"
    );
}
