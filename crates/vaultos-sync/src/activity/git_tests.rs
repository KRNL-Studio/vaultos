//! The same isolated bare repository, independent vaults and Git checkouts
//! as the delivery tests. All signing material is generated in the test.
use super::*;
use std::fs;
use vaultos_core::activity::{Query, SignedBatch};

impl Peer {
    fn audit(&mut self, key: &str) {
        self.store
            .audit("reveal", &format!("Private Example/{key}"), "agent:codex")
            .expect("append");
    }

    fn page(&self, query: &Query) -> activity::Page {
        self.sync.activity(&self.store, query).expect("activity")
    }

    fn head_path(&self, device: &Peer) -> PathBuf {
        self.sync.dir("audit").join(format!("{}.json", device.id))
    }

    fn audit_head(&self, device: &Peer) -> Value {
        read_json(&self.head_path(device), activity::MAX_HEAD).expect("signed activity head")
    }

    fn segment(&self, device: &Peer, part: &Value) -> PathBuf {
        let first = part["first"].as_u64().expect("first entry");
        self.sync
            .dir("audit")
            .join(format!("{}-{first:016x}.age", device.id))
    }

    fn newest(&self, device: &Peer) -> PathBuf {
        let h = self.audit_head(device);
        self.segment(
            device,
            h["head"]["parts"]
                .as_array()
                .expect("parts")
                .last()
                .expect("latest part"),
        )
    }

    fn age(&self) -> age::x25519::Identity {
        self.sync.keys(&self.store).expect("test keys").age
    }

    fn history_problem(&self, device: &Peer) -> vaultos_core::activity::Problem {
        self.page(&Query::default())
            .devices
            .into_iter()
            .find(|d| d.id == device.id)
            .expect("source")
            .problem
            .expect("problem")
    }

    fn poll(&self) -> Value {
        let staged = self
            .sync
            .stage_poll(&self.store, None)
            .expect("timer round");
        let out = self.sync.deliver(&staged);
        assert_eq!(out["delivered"], true);
        out
    }
}

#[test]
fn activity_joins_owners_excludes_servers_and_preserves_removed_history() {
    let root = tempfile::tempdir().expect("test home");
    let (mut a, mut server) = pair(root.path());
    let mut b = Peer::new(root.path(), "Laptop");
    b.request(&a);
    a.pull();
    a.sync
        .approve_role(&mut a.store, &b.id, &b.code, Role::Owner)
        .expect("owner role");
    a.push();
    b.pull();
    b.audit("LAPTOP_KEY");
    b.push();
    server.pull();
    server.audit("SERVER_KEY");
    server
        .store
        .audit(
            "run",
            "Private Example (1 keys): command never-share",
            "agent:codex",
        )
        .expect("command");
    server
        .store
        .audit("sync_halted", "git error never-share", "autosync")
        .expect("error");
    server.push();
    a.pull();
    a.audit("OWNER_KEY");
    a.push();
    b.pull();
    server.pull();
    let mut filter = Query {
        project: Some("Private Example".into()),
        action: Some("reveal".into()),
        ..Query::default()
    };
    for owner in [&a, &b] {
        let page = owner.page(&filter);
        assert_eq!(page.devices.len(), 3);
        assert!(page.verified, "{:?}", page.devices);
        assert_eq!(page.entries.len(), 3, "{:?}", page.devices);
        let senders: BTreeSet<_> = page.entries.iter().map(|r| &r.device_id).collect();
        assert_eq!(senders, BTreeSet::from([&a.id, &b.id, &server.id]));
        for publisher in [&a, &b, &server] {
            let cipher = fs::read(owner.newest(publisher)).expect("segment");
            assert!(
                age::decrypt(&server.age(), &cipher).is_err(),
                "server must have no stanza, even for its own upload"
            );
            let bytes = age::decrypt(&owner.age(), &cipher).expect("owner");
            let signed: SignedBatch = serde_json::from_slice(&bytes).expect("signed projection");
            assert!(signed.verify(publisher.store.activity_key().expect("key")));
            assert!(!String::from_utf8_lossy(&bytes).contains("never-share"));
            assert!(!String::from_utf8_lossy(&cipher).contains("Private Example"));
            assert!(!owner
                .audit_head(publisher)
                .to_string()
                .contains("Private Example"));
        }
        let index =
            fs::read(owner.store.data_dir().join(activity::STATE_FILE)).expect("sealed receipts");
        assert!(!String::from_utf8_lossy(&index).contains("SERVER_KEY"));
    }
    assert!(b.page(&filter).devices.iter().any(|d| d.excluded > 0));
    assert_eq!(server.page(&filter).entries.len(), 1);
    assert!(!server.store.data_dir().join(activity::CACHE_DIR).exists());
    filter.device = Some(server.id.clone());
    assert_eq!(a.page(&filter).entries[0].keys, ["SERVER_KEY"]);
    assert_eq!(b.page(&filter).entries[0].keys, ["SERVER_KEY"]);
    // A demoted owner cannot read the server's next batch, or browse
    // the owner view with the server role.
    a.sync
        .set_role(&mut a.store, &b.id, Role::AgentServer)
        .expect("demote");
    server.pull();
    server.audit("NEW_KEY");
    server.push();
    b.pull();
    assert!(age::decrypt(
        &b.age(),
        &fs::read(b.newest(&server)).expect("server event")
    )
    .is_err());
    assert!(b.page(&filter).entries.is_empty());
    a.pull();
    let removed = a
        .sync
        .untrust_remote(&mut a.store, &server.id)
        .expect("remove");
    assert_eq!(removed["push"]["delivered"], true);
    a.restart();
    let page = a.page(&filter);
    assert_eq!(page.entries.len(), 2);
    assert_eq!(page.entries[0].keys, ["NEW_KEY"]);
    assert!(page.entries.iter().all(|r| r.removed));
    let backup = root.path().join("backup");
    vaultos_core::fs_safe::private_dir(&backup).expect("private");
    let unrelated = a
        .store
        .data_dir()
        .join(activity::CACHE_DIR)
        .join("unrelated");
    fs::write(&unrelated, b"not a segment").expect("unrelated");
    activity::backup(a.store.data_dir(), &backup).expect("locked archive backup");
    assert!(!backup.join(activity::CACHE_DIR).join("unrelated").exists());
    fs::copy(a.sync.index_path(), backup.join(INDEX_FILE)).expect("copy sync index");
    let restored = Sync::new(&backup, a.sync.repo())
        .activity(&a.store, &filter)
        .expect("restore");
    assert_eq!(restored.entries.len(), 2);
    assert!(restored.entries.iter().all(|r| r.removed));
}

#[test]
fn activity_rejects_replay_truncation_gaps_reordering_key_swaps_and_alteration() {
    let root = tempfile::tempdir().expect("test home");
    let (mut owner, mut server) = pair(root.path());
    server.audit("FIRST");
    server.push();
    owner.pull();
    let old = owner.audit_head(&server);
    server.audit("SECOND");
    server.push();
    owner.pull();
    let latest = owner.audit_head(&server);
    let checkpoint = owner.head_path(&server);
    let first = latest["head"]["parts"][0]["first"]
        .as_u64()
        .expect("sequence");
    let last = latest["head"]["through"]["seq"].as_u64().expect("sequence");
    assert!(owner.page(&Query::default()).verified);
    write_json(&checkpoint, &old).expect("replay an older signed head");
    assert_eq!(owner.history_problem(&server).from, last);
    assert!(owner
        .page(&Query::default())
        .devices
        .iter()
        .any(|s| s.id == server.id && s.problem_at.is_some()));
    assert!(owner
        .history_problem(&server)
        .message
        .contains("rolled back"));
    fs::remove_file(&checkpoint).expect("remove header");
    assert!(owner.history_problem(&server).message.contains("Missing"));
    // Even a writer signing replacement history cannot change pinned
    // receipts, or replace the audit key certified by its sync identity.
    let keys = server.sync.keys(&server.store).expect("device key");
    for operation in ["gap", "truncate", "reorder", "rewrite", "replace-key"] {
        let mut forged = latest.clone();
        let h = &mut forged["head"];
        h["revision"] = json!(h["revision"].as_u64().expect("revision") + 1);
        let parts = h["parts"].as_array_mut().expect("segments");
        match operation {
            "gap" => {
                parts.remove(1);
            }
            "truncate" => {
                parts.pop();
            }
            "reorder" => parts.swap(0, 1),
            "rewrite" => parts[0]["digest"] = json!("1".repeat(64)),
            _ => h["auditKey"] = json!(owner.store.activity_key().expect("another audit key")),
        }
        forged["signature"] = json!(keys.sign(b"vaultos/v4/sync-audit-head/1\0", h));
        write_json(&checkpoint, &forged).expect("replace signed checkpoint");
        let bad = owner.history_problem(&server);
        assert!(
            !bad.message.contains("Invalid signed"),
            "the signature itself is valid"
        );
        assert!(
            bad.from >= first && bad.from <= last,
            "{operation}: {bad:?}"
        );
        let plan = owner
            .sync
            .pull(&mut owner.store, true, false)
            .expect("vault still pulls");
        assert_eq!(plan.activity_warnings.len(), 1);
        assert!(owner
            .page(&Query::default())
            .entries
            .iter()
            .any(|r| r.keys == ["SECOND"]));
    }
    write_json(&checkpoint, &latest).expect("restore head");
    let path = owner.segment(&server, &latest["head"]["parts"][0]);
    let good = fs::read(&path).expect("ciphertext");
    fs::remove_file(&path).expect("remove a segment");
    assert_eq!(owner.history_problem(&server).from, first);
    fs::write(&path, b"altered").expect("replace");
    assert!(owner.history_problem(&server).message.contains("Altered"));
    fs::write(path, good).expect("restore");
    assert!(owner.page(&Query::default()).verified);
}

#[test]
fn activity_failure_cannot_prevent_real_secret_delivery_in_either_direction() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    server.audit("NEW");
    server.push();
    owner.pull();
    let file = server.newest(&server);
    fs::write(&file, b"damaged segment").expect("damage");
    let rel = file
        .strip_prefix(server.sync.repo())
        .expect("relative")
        .to_string_lossy()
        .to_string();
    let commit = server
        .sync
        .git
        .commit_paths(&[rel], "damaged optional data", &[]);
    assert!(commit.ok && commit.committed);
    tests::set(&mut server.store, "FROM_SERVER", "synthetic-data");
    let out = server.push();
    assert!(out["activityWarning"].is_string());
    let pulled = owner
        .sync
        .pull_remote(&mut owner.store, false)
        .expect("merge");
    assert!(!pulled["activityWarnings"]
        .as_array()
        .expect("warnings")
        .is_empty());
    assert!(owner
        .store
        .find_item("Example", "FROM_SERVER")
        .expect("lookup")
        .is_some());
    assert!(!owner.page(&Query::default()).verified);
    tests::set(&mut owner.store, "FROM_OWNER", "synthetic-other");
    owner.push();
    server.pull();
    assert!(server
        .store
        .find_item("Example", "FROM_OWNER")
        .expect("lookup")
        .is_some());
}

#[test]
fn upgrading_an_existing_sync_identity_does_not_upload_old_activity() {
    let root = tempfile::tempdir().expect("home");
    let repo = root.path().join("sync");
    let (mut store, sync, identity) = tests::device(root.path(), "owner", &repo, "Owner");
    let mut old = store
        .sync_keys()
        .expect("read identity")
        .expect("paired")
        .open()
        .as_object()
        .expect("identity")
        .clone();
    old.remove("activityStart");
    store
        .set_sync_keys(vaultos_core::secret::SecretValue::new(Value::Object(old)))
        .expect("pre-activity identity");
    let mut owner = Peer {
        store,
        sync,
        id: str_of(&identity, "id").into(),
        code: str_of(&identity, "code").into(),
    };
    owner.audit("BEFORE_UPGRADE");
    let baseline = owner.store.activity_head().expect("baseline");
    owner.sync.push_local(&owner.store).expect("upgrade");
    let head = owner.audit_head(&owner);
    assert_eq!(head["head"]["origin"], json!(baseline));
    assert_eq!(head["head"]["parts"], json!([]));
    owner.audit("AFTER_UPGRADE");
    owner.sync.push_local(&owner.store).expect("share");
    let cipher = fs::read(owner.newest(&owner)).expect("segment");
    let bytes = age::decrypt(&owner.age(), &cipher).expect("owner");
    let signed: SignedBatch = serde_json::from_slice(&bytes).expect("batch");
    assert!(signed.verify(owner.store.activity_key().expect("audit key")));
    assert_eq!(signed.batch.previous, baseline);
    assert_eq!(signed.batch.events.len(), 1);
    assert_eq!(signed.batch.events[0].fields.keys, ["AFTER_UPGRADE"]);
    assert_eq!(owner.page(&Query::default()).entries.len(), 2);
}

#[test]
fn delivered_access_receipts_wait_for_the_next_heartbeat() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, _) = pair(root.path());
    let receipt = owner
        .page(&Query {
            action: Some("sync_trust".into()),
            device: Some(owner.id.clone()),
            ..Query::default()
        })
        .entries[0]
        .seq;
    let before = owner.audit_head(&owner);
    assert!(before["head"]["through"]["seq"].as_u64().expect("sequence") < receipt);
    assert_eq!(owner.push()["committed"], false);
    assert_eq!(owner.audit_head(&owner), before);
    owner.change_heartbeat("at", json!("2000-01-01T00:00:00.000Z"));
    assert_eq!(owner.poll()["committed"], true);
    let cipher = fs::read(owner.newest(&owner)).expect("new segment");
    let bytes = age::decrypt(&owner.age(), &cipher).expect("owner");
    let signed: SignedBatch = serde_json::from_slice(&bytes).expect("batch");
    assert!(signed.verify(owner.store.activity_key().expect("audit key")));
    assert!(signed
        .batch
        .events
        .iter()
        .any(|e| e.seq == receipt && e.action == "sync_trust"));
    assert_eq!(owner.poll()["committed"], false);
}

#[test]
fn activity_polls_batch_with_heartbeats_and_paused_entries_stay_private() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    let before = server.sync.git.head();
    server.audit("ONE");
    server.audit("TWO");
    for _ in 0..2 {
        assert_eq!(server.poll()["committed"], false);
        assert_eq!(server.sync.git.head(), before);
    }
    server.change_heartbeat("at", json!("2000-01-01T00:00:00.000Z"));
    assert_eq!(server.poll()["committed"], true);
    let path = format!("audit/{}.json", server.id);
    assert_eq!(
        server.sync.git.last_commit(&path),
        server.sync.git.last_commit(&server.heartbeat())
    );
    let h = server.audit_head(&server);
    let part = h["head"]["parts"]
        .as_array()
        .expect("parts")
        .last()
        .expect("last");
    assert_eq!(part["last"].as_u64(), part["first"].as_u64().map(|n| n + 1));
    let head = server.sync.git.head();
    assert_eq!(server.poll()["committed"], false);
    assert_eq!(server.sync.git.head(), head);
    owner.pull();
    server.audit("PENDING_BEFORE_PAUSE");
    server.store.set_activity_sharing(false).expect("pause");
    server.audit("LOCAL_ONLY");
    server.push();
    owner.pull();
    let page = owner.page(&Query::default());
    assert_eq!(
        page.devices
            .iter()
            .find(|d| d.id == server.id)
            .expect("server")
            .sharing,
        Some(false)
    );
    assert!(!page.complete);
    assert!(page
        .entries
        .iter()
        .any(|r| r.keys == ["PENDING_BEFORE_PAUSE"]));
    assert!(!page.entries.iter().any(|r| r.keys == ["LOCAL_ONLY"]));
    server.store.set_activity_sharing(true).expect("resume");
    server.audit("SHARED_AGAIN");
    server.push();
    owner.pull();
    let page = owner.page(&Query::default());
    assert!(page.entries.iter().any(|r| r.keys == ["SHARED_AGAIN"]));
    assert!(!page.entries.iter().any(|r| r.keys == ["LOCAL_ONLY"]));
    assert!(server
        .page(&Query::default())
        .entries
        .iter()
        .any(|r| r.keys == ["LOCAL_ONLY"]));
    let source = page
        .devices
        .iter()
        .find(|d| d.id == server.id)
        .expect("server");
    assert!(page.verified && !page.complete, "{source:?}");
    assert!(source.problems.is_empty());
    assert_eq!(source.gaps.len(), 1);
    assert!(source.gaps[0].message.contains("paused"));
    assert!(source.gaps[0].from <= source.gaps[0].to);
}

// Populate a full, genuinely signed and owner-encrypted window in one
// fixture commit. The pushes that actually expire segments use normal Git
// delivery. Avoid hundreds of nearly identical fetch/push cycles in CI.
fn fill_window(server: &mut Peer, size: usize) -> usize {
    let keys = server.sync.keys(&server.store).expect("keys");
    let auth = server.sync.authority(&keys).expect("authority");
    let owners: Vec<_> = auth
        .devices
        .values()
        .filter(|d| d.role == Role::Owner)
        .map(|d| {
            d.age_public_key
                .parse::<age::x25519::Recipient>()
                .expect("owner key")
        })
        .collect();
    let recipients: Vec<_> = owners.iter().collect();
    let mut h = server.audit_head(server);
    let mut previous = serde_json::from_value(h["head"]["through"].clone()).expect("through");
    let count = size - h["head"]["parts"].as_array().expect("parts").len();
    let mut paths = vec![format!("audit/{}.json", server.id)];
    for i in 1..=count {
        server.audit(&format!("KEY_{i}"));
        let signed = server
            .store
            .activity_batches(auth.root(), &server.id, &previous, 1)
            .expect("verified chain")
            .pop()
            .expect("signed batch");
        let bytes = serde_json::to_vec(&signed).expect("batch");
        let encrypted = Sync::encrypt(&recipients, &bytes).expect("encrypted segment");
        let first = previous.seq + 1;
        let path = format!("audit/{}-{first:016x}.age", server.id);
        fs::write(server.sync.rel(&path), &encrypted).expect("segment");
        paths.push(path);
        previous = signed.batch.last;
        h["head"]["parts"]
            .as_array_mut()
            .expect("parts")
            .push(json!({
                "first": first, "last": previous.seq, "anchor":previous.hash,
                "digest":sha256_hex(&encrypted), "authority":auth.head(),
            }));
    }
    h["head"]["through"] = json!(previous);
    h["head"]["revision"] = json!(h["head"]["revision"].as_u64().expect("revision") + 1);
    h["signature"] = json!(keys.sign(b"vaultos/v4/sync-audit-head/1\0", &h["head"]));
    write_json(&server.head_path(server), &h).expect("signed directory");
    server.change_heartbeat(
        "activity",
        json!({
            "revision":h["head"]["revision"], "latest":previous.seq, "failed":false
        }),
    );
    paths.push(server.heartbeat());
    let commit = server
        .sync
        .git
        .commit_paths(&paths, "full activity window", &[]);
    assert!(commit.ok && commit.committed, "{commit:?}");
    assert!(server.sync.git.push().ok);
    count
}

#[test]
fn retention_bounds_the_tree_but_never_forgets_received_or_local_history() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    let mut offline = Peer::new(root.path(), "Offline");
    offline.request(&owner);
    owner.pull();
    owner
        .sync
        .approve_role(&mut owner.store, &offline.id, &offline.code, Role::Owner)
        .expect("second owner");
    owner.push();
    offline.pull();
    server.pull();
    server.audit("EARLIEST");
    server.push();
    owner.pull();
    offline.pull();
    let first = server.newest(&server);
    let mut q = Query {
        action: Some("reveal".into()),
        device: Some(server.id.clone()),
        limit: Some(3),
        ..Default::default()
    };
    let initial = owner.page(&q).entries[0].seq;
    let digest = sha256_hex(&fs::read(&first).expect("first ciphertext"));
    let seeded = fill_window(&mut server, activity::RETAIN);
    owner.pull();
    let count = activity::RETAIN + 2;
    for i in seeded + 1..=count {
        server.audit(&format!("KEY_{i}"));
        server.push();
    }
    owner.pull();
    offline.pull();
    let h = server.audit_head(&server);
    assert_eq!(
        h["head"]["parts"].as_array().expect("window").len(),
        activity::RETAIN
    );
    let files = server.sync.git.tracked_paths(&["audit"]).expect("tracked");
    assert_eq!(
        files
            .iter()
            .filter(|path| path.starts_with(&format!("audit/{}-", server.id)))
            .count(),
        activity::RETAIN
    );
    assert!(!first.exists());
    // The owner who missed more than a window sees the first missing sequence.
    let offline_page = offline.page(&q);
    let device = offline_page
        .devices
        .iter()
        .find(|d| d.id == server.id)
        .expect("server");
    assert!(
        device.problems.is_empty() && !offline_page.complete,
        "{device:?}"
    );
    assert_eq!(device.gaps.len(), 1);
    let gap = &device.gaps[0];
    assert_eq!(gap.from, initial + 1);
    assert_eq!(gap.to, initial + 2);
    assert!(gap.message.contains("retained"));
    let p = owner.page(&q);
    assert!(p
        .devices
        .iter()
        .find(|d| d.id == server.id)
        .expect("server")
        .problem
        .is_none());
    assert_eq!(p.entries[0].keys, [format!("KEY_{count}")]);
    assert_eq!(p.entries[2].keys, [format!("KEY_{}", count - 2)]);
    let mut seen: Vec<_> = p.entries.into_iter().map(|row| row.seq).collect();
    // A push between pages must not duplicate, reorder, or skip old rows.
    server.audit("NEWER");
    server.push();
    owner.pull();
    let mut cursor = p.next;
    q.limit = Some(200);
    while let Some(before) = cursor {
        assert!(seen.len() <= count + 1, "cursor must advance");
        q.before = before;
        let older = owner.page(&q);
        seen.extend(older.entries.into_iter().map(|row| row.seq));
        cursor = older.next;
    }
    assert_eq!(
        seen,
        (initial..=initial + count as u64).rev().collect::<Vec<_>>()
    );
    q.before.clear();
    q.key = Some("EARLIEST".into());
    for peer in [&owner, &server] {
        assert_eq!(peer.page(&q).entries[0].seq, initial);
    }
    // A late owner cannot read the evicted prefix or the retained files.
    // Exclude both without suggesting an integrity failure or coverage gap.
    let mut late = Peer::new(root.path(), "Late");
    late.request(&owner);
    owner.pull();
    owner
        .sync
        .approve_role(&mut owner.store, &late.id, &late.code, Role::Owner)
        .expect("late owner");
    owner.push();
    late.pull();
    let page = late.page(&q);
    let source = page
        .devices
        .iter()
        .find(|d| d.id == server.id)
        .expect("server");
    assert!(
        source.problems.is_empty() && source.gaps.is_empty(),
        "{source:?}"
    );
    let current = server.audit_head(&server);
    let excluded = current["head"]["through"]["seq"].as_u64().expect("last")
        - current["head"]["origin"]["seq"].as_u64().expect("first");
    assert_eq!(source.excluded, excluded);
    assert!(page.entries.is_empty());
    // A lost local ciphertext is detected even after Git retention expired.
    let cipher = owner
        .store
        .data_dir()
        .join(activity::CACHE_DIR)
        .join(format!("{digest}.age"));
    fs::remove_file(cipher).expect("missing local segment");
    assert_eq!(owner.history_problem(&server).from, initial);
    assert_eq!(server.page(&q).entries[0].seq, initial);
}

#[test]
fn a_sync_signature_cannot_substitute_for_an_audit_signature() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    server.audit("GOOD");
    server.push();
    let keys = server.sync.keys(&server.store).expect("keys");
    let path = server.newest(&server);
    let original = fs::read(&path).expect("ciphertext");
    let mut signed: SignedBatch =
        serde_json::from_slice(&age::decrypt(&owner.age(), &original).expect("open"))
            .expect("batch");
    signed.batch.events[0].fields.keys = vec!["WRONG".into()];
    let cipher = Sync::encrypt(
        &[&owner.age().to_public()],
        &serde_json::to_vec(&signed).expect("encode"),
    )
    .expect("reseal");
    let mut h = server.audit_head(&server);
    let last = h["head"]["parts"]
        .as_array_mut()
        .expect("parts")
        .last_mut()
        .expect("part");
    last["digest"] = json!(sha256_hex(&cipher));
    h["signature"] = json!(keys.sign(b"vaultos/v4/sync-audit-head/1\0", &h["head"]));
    write_json(&server.head_path(&server), &h).expect("re-signed head");
    fs::write(&path, cipher).expect("replaced payload");
    let paths = [server.head_path(&server), path].map(|p| {
        p.strip_prefix(server.sync.repo())
            .expect("path")
            .to_string_lossy()
            .into_owned()
    });
    let commit = server
        .sync
        .git
        .commit_paths(&paths, "test replacement", &[]);
    assert!(commit.ok && commit.committed);
    assert!(server.sync.git.push().ok);
    let pull = owner
        .sync
        .pull_remote(&mut owner.store, false)
        .expect("vault still pulls");
    assert!(pull["activityWarnings"][0]["message"]
        .as_str()
        .expect("error")
        .contains("activity signature"));
    let page = owner.page(&Query::default());
    assert!(!page.verified);
    assert!(owner
        .history_problem(&server)
        .message
        .contains("activity signature"));
    assert!(!page.entries.iter().any(|e| e.keys == ["WRONG"]));
    // A different membership prefix must not let a writer disguise a
    // missing batch as one that predates the owner's admission.
    let genesis = h["head"]["group"].clone();
    let part = h["head"]["parts"]
        .as_array_mut()
        .expect("parts")
        .last_mut()
        .expect("newest");
    part["authority"] = genesis;
    h["signature"] = json!(keys.sign(b"vaultos/v4/sync-audit-head/1\0", &h["head"]));
    write_json(&owner.head_path(&server), &h).expect("backdated header");
    assert!(owner
        .history_problem(&server)
        .message
        .contains("membership"));
}

#[test]
fn even_a_valid_local_fork_cannot_replace_an_accepted_checkpoint() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    let log = server.store.data_dir().join(vaultos_core::audit::FILE);
    let before = fs::read(&log).expect("original chain");
    server.audit("ACCEPTED");
    server.push();
    owner.pull();
    let checkpoint = server.store.activity_head().expect("checkpoint");
    server.store.lock();
    fs::write(&log, before).expect("restore earlier local snapshot");
    server
        .store
        .unlock(
            &vaultos_core::SecretString::new("synthetic-sync-password"),
            None,
        )
        .expect("restart");
    server.audit("REPLACEMENT");
    assert_eq!(
        checkpoint.seq,
        server.store.activity_head().expect("fork").seq
    );
    assert!(server.store.verify_audit().is_ok());
    let p = server.history_problem(&server);
    assert_eq!(p.from, checkpoint.seq);
    assert!(p.message.contains("differs"));
    assert!(!server.push()["activityWarning"].is_string());
    server.audit("MORE");
    server.push();
    owner.pull();
    let page = owner.page(&Query::default());
    let issue = owner.history_problem(&server);
    assert_eq!(issue.from, checkpoint.seq + 1);
    assert!(
        issue.message.contains("restarted") && issue.at.is_some(),
        "{issue:?}"
    );
    assert!(!page.verified);
    for (index, key) in ["ACCEPTED", "REPLACEMENT", "MORE"].iter().enumerate() {
        let row = page
            .entries
            .iter()
            .find(|r| r.keys == [*key])
            .expect("accepted entry");
        assert_eq!(row.seq, checkpoint.seq + index as u64);
    }
    assert!(server
        .history_problem(&server)
        .message
        .contains("restarted"));
}

#[test]
fn git_excluding_activity_never_blocks_a_heartbeat_or_a_secret() {
    let root = tempfile::tempdir().expect("home");
    let (mut owner, mut server) = pair(root.path());
    let exclude = server.sync.repo().join(".git/info/exclude");
    fs::create_dir_all(exclude.parent().expect("info")).expect("info dir");
    fs::write(&exclude, b"/audit/*.age\n").expect("ignore new segments");
    let previous = server.audit_head(&server);
    server.audit("LOCAL");
    tests::set(&mut server.store, "DELIVERED", "synthetic-value");
    let out = server.push();
    assert!(out["activityWarning"].is_string());
    assert_eq!(server.audit_head(&server), previous);
    assert!(server.sync.git.changed_paths().expect("clean").is_empty());
    owner.pull();
    assert!(owner
        .store
        .find_item("Example", "DELIVERED")
        .expect("read")
        .is_some());
    let stopped = owner.history_problem(&server);
    assert!(
        stopped.message.contains("Secrets synced") && stopped.at.is_some(),
        "{stopped:?}"
    );
    assert!(!owner.page(&Query::default()).verified);
    tests::set(&mut server.store, "STILL_SYNCING", "synthetic");
    server.push();
    owner.pull();
    assert_eq!(
        owner.history_problem(&server).at,
        stopped.at,
        "retain the first missed report time"
    );
    fs::write(exclude, b"").expect("allow");
    assert!(!server.push()["activityWarning"].is_string());
    owner.pull();
    let repaired = owner.page(&Query::default());
    assert!(repaired.verified);
    assert!(repaired.entries.iter().any(|r| r.keys == ["LOCAL"]));
    server.store.set_activity_sharing(false).expect("pause");
    server.push();
    owner.pull();
    let pause = owner.audit_head(&server);
    tests::set(&mut server.store, "WHILE_PAUSED", "synthetic");
    server.push();
    owner.pull();
    assert_eq!(owner.audit_head(&server), pause);
    assert!(
        owner.page(&Query::default()).verified,
        "a signed pause permits later secret updates"
    );
}

#[path = "recovery_tests.rs"]
mod recovery_tests;

#[path = "continuity_tests.rs"]
mod continuity_tests;
