//! Two and three devices syncing through one checkout and through a real Git remote:
//! merges, deletions, conflicts, re-encryption for a new device, and every refusal.

#![allow(clippy::unwrap_used, reason = "test")]

use std::path::{Path, PathBuf};
use std::process::Command;
use vaultos_core::canon::record_hash;
use vaultos_core::store::{SyncChanges, VAULT_FILE};
use vaultos_core::{Fields, KdfParams, SecretString, Store};
use vaultos_sync::{Role, Sync};

struct Dev {
    store: Store,
    sync: Sync,
}

impl Dev {
    fn new(root: &Path, name: &str, repo: &Path) -> Dev {
        let dir = root.join(name);
        let mut store = Store::new(&dir).unwrap();
        store
            .create(
                &SecretString::new("synthetic-sync-password"),
                None,
                KdfParams::FLOOR,
            )
            .unwrap();
        Dev {
            store,
            sync: Sync::new(&dir, repo),
        }
    }

    fn set(&mut self, project: &str, key: &str, value: &str) {
        if self.store.find_project(project).unwrap().is_none() {
            self.store.create_project(project, "human").unwrap();
        }
        let f = Fields {
            key: key.into(),
            value: Some(SecretString::new(value)),
            ..Default::default()
        };
        self.store.set_item(project, &f, "human").unwrap();
    }

    fn value(&mut self, project: &str, key: &str) -> String {
        self.store
            .reveal(project, key, "human")
            .unwrap()
            .value
            .expose()
            .to_owned()
    }

    fn keys(&self, project: &str) -> Vec<String> {
        self.store
            .list_items(project)
            .unwrap()
            .into_iter()
            .map(|i| i.key)
            .collect()
    }

    fn push(&mut self) -> vaultos_sync::Wrote {
        self.sync.push_local(&self.store).unwrap()
    }

    fn pull(&mut self) -> vaultos_sync::Plan {
        self.sync.pull(&mut self.store, true, false).unwrap()
    }

    fn accept(&mut self) -> vaultos_sync::Plan {
        self.sync.pull(&mut self.store, true, true).unwrap()
    }

    fn identity(&self) -> serde_json::Value {
        self.sync.identity(&self.store).unwrap()
    }

    fn trust(&mut self, other: &serde_json::Value) {
        self.sync
            .trust(
                &mut self.store,
                other,
                other["code"].as_str().unwrap(),
                Role::Owner,
            )
            .unwrap();
    }

    fn fingerprint(&self) -> String {
        self.store.content_fingerprint().unwrap()
    }

    /// Replaces a record as if it had been edited with this exact revision and time.
    fn force(&mut self, project: &str, key: &str, value: &str, rev: u64, at: &str) {
        let mut r = self
            .store
            .sync_records()
            .unwrap()
            .into_iter()
            .find(|r| r.project_name == project && r.record.key == key)
            .unwrap();
        r.record.value = value.into();
        r.record.rev = rev;
        r.record.updated_at = at.into();
        r.hash = record_hash(&r.record);
        let changes = SyncChanges {
            upsert: vec![r],
            ..Default::default()
        };
        self.store.apply_sync(&changes).unwrap();
    }
}

fn pair() -> (tempfile::TempDir, PathBuf, Dev, Dev) {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().join("repo");
    let mut a = Dev::new(root.path(), "a", &repo);
    let mut b = Dev::new(root.path(), "b", &repo);
    let ia = a.sync.init(&mut a.store, "Machine A").unwrap();
    let ib = b.sync.init(&mut b.store, "Machine B").unwrap();
    a.trust(&ib);
    b.trust(&ia);
    (root, repo, a, b)
}

fn every_file(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            every_file(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn contains(dir: &Path, needle: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    every_file(dir, &mut files);
    files
        .into_iter()
        .filter(|f| {
            let bytes = std::fs::read(f).unwrap();
            bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
        })
        .collect()
}

#[test]
fn merges_records_and_deletions_without_disclosing_values_or_their_hashes() {
    let (root, repo, mut a, mut b) = pair();
    a.set("Example", "API_KEY", "synthetic-sync-private");
    a.push();
    b.pull();
    assert_eq!(b.value("Example", "API_KEY"), "synthetic-sync-private");
    b.set("Example", "SECOND", "synthetic-b");
    b.push();
    a.pull();
    assert_eq!(a.value("Example", "SECOND"), "synthetic-b");
    // Moving an item to the Trash is an edit: the other device has it in its Trash too.
    a.store.delete_item("Example", "SECOND", "human").unwrap();
    a.push();
    b.pull();
    assert!(!b.keys("Example").contains(&"SECOND".to_owned()));
    assert_eq!(b.store.list_trash("human").unwrap().len(), 1);
    a.store.purge_item("Example", "SECOND", "human").unwrap();
    a.push();
    let plan = b.pull();
    assert_eq!(plan.deleted.len(), 1);
    assert!(!b.keys("Example").contains(&"SECOND".to_owned()));
    assert_eq!(a.fingerprint(), b.fingerprint());

    // Neither the repository nor the local index holds a value, a key name or a record hash.
    let hashes: Vec<String> = a
        .store
        .sync_records()
        .unwrap()
        .into_iter()
        .map(|r| r.hash)
        .collect();
    for needle in ["synthetic-sync-private", "API_KEY", "Example"] {
        assert!(
            contains(&repo, needle).is_empty(),
            "{needle} in {:?}",
            contains(&repo, needle)
        );
    }
    for h in &hashes {
        assert!(
            contains(&repo, h).is_empty(),
            "record hash in the repository"
        );
        assert!(
            contains(&root.path().join("a"), h).is_empty(),
            "record hash beside the vault"
        );
    }
    assert!(contains(&root.path().join("a"), "AGE-SECRET-KEY").is_empty());
}

#[test]
fn refuses_recipient_injection_bad_signatures_tampered_files_and_rollback() {
    let (root, repo, mut a, _b) = pair();
    a.set("Example", "API_KEY", "synthetic-only");
    a.push();

    let recipients = repo.join("recipients.txt");
    let original = std::fs::read(&recipients).unwrap();
    // A valid recipient that belongs to no device: the example key in the age README.
    let stranger = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
    std::fs::write(
        &recipients,
        [original.clone(), format!("{stranger}\n").into_bytes()].concat(),
    )
    .unwrap();
    a.set("Example", "API_KEY", "synthetic-changed");
    let e = a.sync.push_local(&a.store).unwrap_err();
    assert!(e.message.contains("Unapproved"), "{e}");
    std::fs::write(&recipients, &original).unwrap();

    let id = a.identity()["id"].as_str().unwrap().to_owned();
    let manifest = repo.join("manifests").join(format!("{id}.json"));
    let signed = std::fs::read(&manifest).unwrap();
    let mut m: serde_json::Value = serde_json::from_slice(&signed).unwrap();
    m["manifest"]["counter"] = (m["manifest"]["counter"].as_u64().unwrap() + 1).into();
    std::fs::write(&manifest, serde_json::to_vec(&m).unwrap()).unwrap();
    let problems = a.sync.verify_manifests(&a.store, false).unwrap();
    assert!(
        problems.contains(&"BAD SIGNATURE".to_owned()),
        "{problems:?}"
    );
    std::fs::write(&manifest, &signed).unwrap();

    let records = repo.join("records");
    let file = std::fs::read_dir(&records)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&file).unwrap();
    std::fs::write(&file, [bytes.clone(), b"bad".to_vec()].concat()).unwrap();
    let problems = a.sync.verify_manifests(&a.store, false).unwrap();
    assert!(
        problems.iter().any(|p| p.contains("ciphertext")),
        "{problems:?}"
    );
    std::fs::write(&file, &bytes).unwrap();

    // A well-named file no manifest signs.
    let unsigned = records.join(format!("{}.age", "0".repeat(64)));
    std::fs::write(&unsigned, b"age-encryption.org/v1").unwrap();
    let problems = a.sync.verify_manifests(&a.store, false).unwrap();
    assert!(
        problems.contains(&"Unsigned or modified ciphertext".to_owned()),
        "{problems:?}"
    );
    std::fs::remove_file(&unsigned).unwrap();

    // A manifest from a device nobody trusts.
    let mut c = Dev::new(root.path(), "c", &repo);
    c.sync.init(&mut c.store, "Machine C").unwrap();
    c.trust(&a.identity());
    assert!(c.sync.push_local(&c.store).is_err());
    // An unapproved machine trying to sign a manifest is still rejected.
    let cid = c.identity()["id"].as_str().unwrap().to_owned();
    let mut bogus = m.clone();
    bogus["manifest"]["machineId"] = cid.clone().into();
    std::fs::write(
        repo.join("manifests").join(format!("{cid}.json")),
        serde_json::to_vec(&bogus).unwrap(),
    )
    .unwrap();
    let problems = a.sync.verify_manifests(&a.store, false).unwrap();
    assert!(
        problems.contains(&"Untrusted sync machine".to_owned()),
        "{problems:?}"
    );
    std::fs::remove_file(repo.join("manifests").join(format!("{cid}.json"))).unwrap();
    std::fs::write(&recipients, &original).unwrap();

    // Replay: a newer manifest was seen, then the older one comes back.
    a.push();
    assert!(a.sync.verify_manifests(&a.store, true).unwrap().is_empty());
    std::fs::write(&manifest, &signed).unwrap();
    let problems = a.sync.verify_manifests(&a.store, false).unwrap();
    assert!(
        problems.iter().any(|p| p.contains("ROLLBACK")),
        "{problems:?}"
    );
    let e = a.sync.pull(&mut a.store, true, false).unwrap_err();
    assert_eq!(e.code, "SIGNATURE_INVALID");
}

#[test]
fn a_deletion_stays_deleted_when_a_device_that_missed_it_pushes_the_record_again() {
    let (root, repo, mut a, mut b) = pair();
    a.set("Example", "KEY", "synthetic");
    a.force("Example", "KEY", "synthetic", 1, "2026-01-02T03:04:05.678Z");
    a.push();
    b.pull();
    b.push();
    a.store.delete_item("Example", "KEY", "human").unwrap();
    a.store.purge_item("Example", "KEY", "human").unwrap();
    a.push();
    // B has not pulled the deletion. Its record's file is gone, so B writes it again: a new
    // push time, the same edit time.
    assert_eq!(b.push().written, 1);
    let plan = a.pull();
    assert!(plan.added.is_empty(), "{plan:?}");
    assert!(a.keys("Example").is_empty());
    // A device that never had the record sees the deletion too.
    let mut c = Dev::new(root.path(), "c", &repo);
    let ic = c.sync.init(&mut c.store, "Machine C").unwrap();
    c.trust(&a.identity());
    a.trust(&ic);
    a.push();
    assert!(b.push().reencrypted_for_new_recipients);
    assert!(c.pull().added.is_empty());
    let plan = b.pull();
    assert_eq!(plan.deleted.len(), 1, "{plan:?}");
    assert_eq!(a.fingerprint(), b.fingerprint());
}

#[test]
fn an_edit_made_after_a_deletion_is_kept_and_its_file_cannot_be_dropped() {
    let (root, repo, mut a, mut b) = pair();
    let mut c = Dev::new(root.path(), "c", &repo);
    let ic = c.sync.init(&mut c.store, "Machine C").unwrap();
    c.trust(&a.identity());
    a.trust(&ic);
    a.set("Example", "KEY", "synthetic");
    a.force("Example", "KEY", "synthetic", 1, "2026-01-02T03:04:05.678Z");
    a.push();
    b.pull();
    c.pull();
    a.store.delete_item("Example", "KEY", "human").unwrap();
    a.store.purge_item("Example", "KEY", "human").unwrap();
    a.push();
    // B edits the record later than A deleted it, without having pulled the deletion.
    b.force(
        "Example",
        "KEY",
        "edited-after",
        2,
        "2030-01-01T00:00:00.000Z",
    );
    let refused = b.sync.push_local(&b.store).expect_err("review deletion");
    assert_eq!(refused.code, "CONFLICTS_PENDING");
    assert_eq!(b.accept().conflicts[0]["resolution"], "local");
    assert_eq!(b.push().written, 1);
    assert_eq!(a.pull().added.len(), 1);
    assert_eq!(a.value("Example", "KEY"), "edited-after");
    // C still has the version from before the deletion: the later edit wins there too.
    assert!(c.pull().deleted.is_empty());
    assert_eq!(c.value("Example", "KEY"), "edited-after");

    // The tombstone of the same name does not excuse a current record file going missing.
    let record = std::fs::read_dir(repo.join("records"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::remove_file(record).unwrap();
    let problems = a.sync.verify_manifests(&a.store, false).unwrap();
    assert!(
        problems.contains(&"Signed ciphertext is missing".to_owned()),
        "{problems:?}"
    );
}

#[test]
fn refuses_ciphertext_a_later_push_replaced_even_when_a_stale_manifest_signs_it() {
    let (root, repo, mut a, mut b) = pair();
    let mut c = Dev::new(root.path(), "c", &repo);
    let ic = c.sync.init(&mut c.store, "Machine C").unwrap();
    c.trust(&a.identity());
    a.trust(&ic);
    a.set("Example", "KEY", "synthetic-old");
    a.push();
    b.pull();
    c.pull();
    c.push();
    let id = |d: &Dev| d.identity()["id"].as_str().unwrap().to_owned();
    let record = std::fs::read_dir(repo.join("records"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let old_record = std::fs::read(&record).unwrap();
    let manifest_a = repo.join("manifests").join(format!("{}.json", id(&a)));
    let old_manifest_a = std::fs::read(&manifest_a).unwrap();

    a.set("Example", "KEY", "synthetic-new");
    a.push();
    let new_record = std::fs::read(&record).unwrap();
    // C's manifest still signs the old ciphertext, but A's newer push replaced it.
    std::fs::write(&record, &old_record).unwrap();
    let problems = b.sync.verify_manifests(&b.store, false).unwrap();
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with("ROLLBACK: ciphertext")),
        "{problems:?}"
    );
    assert_eq!(
        b.sync.pull(&mut b.store, true, false).unwrap_err().code,
        "SIGNATURE_INVALID"
    );
    std::fs::write(&record, &new_record).unwrap();

    // Once C has seen A's newer push, A's older manifest cannot come back with the old
    // file, even to a device that never saw the newer one.
    c.pull();
    c.push();
    std::fs::write(&manifest_a, &old_manifest_a).unwrap();
    std::fs::write(&record, &old_record).unwrap();
    let problems = b.sync.verify_manifests(&b.store, false).unwrap();
    assert!(
        problems.contains(&"ROLLBACK or manifest equivocation".to_owned()),
        "{problems:?}"
    );
}

#[test]
fn the_push_counter_continues_after_the_index_is_lost() {
    let (root, _repo, mut a, mut b) = pair();
    a.set("Example", "KEY", "synthetic");
    let first = a.push().counter;
    assert_eq!(a.push().counter, first + 1);
    assert_eq!(a.push().counter, first + 2);
    b.pull();
    std::fs::remove_file(root.path().join("a/sync-index.json")).unwrap();
    assert_eq!(a.push().counter, first + 3);
    assert!(b.pull().conflicts.is_empty());
}

#[test]
fn enrolling_sets_aside_an_index_left_by_an_earlier_version() {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().join("repo");
    let mut a = Dev::new(root.path(), "a", &repo);
    let old = root.path().join("a/sync-index.json");
    std::fs::write(&old, r#"{"version":1,"records":{}}"#).unwrap();
    a.sync.init(&mut a.store, "Machine A").unwrap();
    assert!(root
        .path()
        .join("a/sync-index.before-enrolment.json")
        .exists());
    a.set("Example", "KEY", "synthetic");
    assert_eq!(a.push().counter, 1);
    // Enrolling again keeps the index this device wrote.
    a.sync.init(&mut a.store, "Machine A").unwrap();
    assert_eq!(a.push().counter, 2);
}

#[test]
fn refuses_concurrent_edits_until_accepted_and_keeps_a_backup() {
    let (root, _repo, mut a, mut b) = pair();
    a.set("Example", "KEY", "base");
    a.push();
    b.pull();
    a.set("Example", "KEY", "left");
    b.set("Example", "KEY", "right");
    b.set("Example", "KEY", "right-again");
    b.push();
    let e = a.sync.pull(&mut a.store, true, false).unwrap_err();
    assert_eq!((e.code, e.conflicts), ("CONFLICTS_PENDING", 1), "{e}");
    assert_eq!(a.value("Example", "KEY"), "left");
    let plan = a.accept();
    assert_eq!(plan.conflicts[0]["resolution"], "remote");
    assert_eq!(a.value("Example", "KEY"), "right-again");
    assert!(
        std::fs::read_dir(root.path().join("a/backups"))
            .unwrap()
            .count()
            > 0
    );
}

#[test]
fn a_one_sided_edit_is_an_update_and_a_kept_local_edit_is_pushed_next() {
    let (_root, _repo, mut a, mut b) = pair();
    a.set("Example", "KEY", "base");
    a.push();
    b.pull();
    a.set("Example", "KEY", "edited-on-a");
    a.push();
    assert!(b.pull().conflicts.is_empty());
    assert_eq!(b.value("Example", "KEY"), "edited-on-a");
    b.set("Example", "FROM_B", "one");
    b.push();
    a.pull();
    b.set("Example", "FROM_B", "two");
    b.push();
    assert!(a.pull().conflicts.is_empty());
    assert_eq!(a.value("Example", "FROM_B"), "two");
    a.set("Example", "KEY", "local-only");
    assert!(a.pull().conflicts.is_empty());
    assert_eq!(a.value("Example", "KEY"), "local-only");

    // A conflict that keeps the local edit leaves it for the next push.
    a.push();
    b.set("Example", "KEY", "edited-on-b");
    b.set("Example", "KEY", "edited-on-b-again");
    b.set("Example", "KEY", "edited-on-b-thrice");
    let plan = b.accept();
    assert_eq!(plan.conflicts[0]["resolution"], "local");
    assert_eq!(b.value("Example", "KEY"), "edited-on-b-thrice");
    assert_eq!(b.sync.status(&mut b.store).unwrap()["outgoing"], 1);
    assert_eq!(b.push().written, 1);
    a.accept();
    assert_eq!(a.value("Example", "KEY"), "edited-on-b-thrice");
    assert_eq!(a.fingerprint(), b.fingerprint());
    assert_eq!(
        b.push().written,
        0,
        "records the repository holds are not rewritten"
    );
}

#[test]
fn ties_resolve_to_the_same_winner_on_both_devices() {
    let (_root, _repo, mut a, mut b) = pair();
    a.set("Example", "KEY", "base");
    a.push();
    b.pull();
    let at = "2026-01-02T03:04:05.678Z";
    a.force("Example", "KEY", "tie-a", 2, at);
    b.force("Example", "KEY", "tie-b", 2, at);
    a.push();
    let plan = b.accept();
    b.push();
    a.accept();
    assert_eq!(plan.conflicts.len(), 1);
    assert_eq!(
        a.fingerprint(),
        b.fingerprint(),
        "both devices keep the same version"
    );
}

#[test]
fn a_new_device_receives_existing_records_re_encrypted() {
    let (root, repo, mut a, mut b) = pair();
    a.set("Example", "K", "existing-synthetic");
    a.push();
    b.pull();
    let mut c = Dev::new(root.path(), "c", &repo);
    let ic = c.sync.init(&mut c.store, "Machine C").unwrap();
    c.trust(&a.identity());
    a.trust(&ic);
    let wrote = a.push();
    assert!(wrote.reencrypted_for_new_recipients);
    c.pull();
    assert_eq!(c.value("Example", "K"), "existing-synthetic");
}

#[test]
fn project_deletions_propagate_once_the_project_is_empty() {
    let (_root, _repo, mut a, mut b) = pair();
    a.set("Doomed", "K", "synthetic");
    a.push();
    b.pull();
    a.store.delete_item("Doomed", "K", "human").unwrap();
    a.store.purge_item("Doomed", "K", "human").unwrap();
    a.store.delete_project("Doomed", "human").unwrap();
    a.push();
    let plan = b.sync.pull(&mut b.store, false, false).unwrap();
    assert_eq!(plan.deleted.len(), 1);
    assert_eq!(plan.deleted_projects.len(), 1);
    let plan = b.pull();
    assert_eq!(plan.deleted_projects.len(), 1, "{plan:?}");
    assert!(b.store.find_project("Doomed").unwrap().is_none());
}

#[test]
fn refuses_old_and_foreign_repositories_and_a_tampered_index() {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(
        repo.join("vaultos-sync.json"),
        br#"{"app":"VaultOS-Preview","version":1}"#,
    )
    .unwrap();
    let mut a = Dev::new(root.path(), "a", &repo);
    let e = a.sync.init(&mut a.store, "Machine A").unwrap_err();
    assert_eq!(e.code, "UNSUPPORTED_REPOSITORY");
    assert!(e.message.contains("new, empty repository"), "{e}");

    let other = root.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("README.md"), b"not sync").unwrap();
    let mut b = Dev::new(root.path(), "b", &other);
    let e = b.sync.init(&mut b.store, "Machine B").unwrap_err();
    assert!(e.message.contains("new, empty repository"), "{e}");

    let (root, _repo, mut a, _b) = pair();
    a.set("Example", "K", "synthetic");
    a.push();
    let index = root.path().join("a/sync-index.json");
    let mut idx: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&index).unwrap()).unwrap();
    idx["lastPush"]["counter"] = 99.into();
    std::fs::write(&index, serde_json::to_vec(&idx).unwrap()).unwrap();
    let e = a.sync.pull(&mut a.store, true, false).unwrap_err();
    assert!(e.message.contains("Invalid sync index"), "{e}");
}

// ── Over a real Git remote ──────────────────────────────────────────────────────────────

fn git(args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn configure(repo: &Path) {
    let r = repo.to_str().unwrap();
    for (k, v) in [
        ("user.name", "Synthetic Test"),
        ("user.email", "test@example.invalid"),
        ("commit.gpgsign", "false"),
    ] {
        git(&["-C", r, "config", k, v]);
    }
}

#[test]
fn unconfigured_pull_reports_fetch_errors_before_asking_for_sync_keys() {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().join("checkout");
    let remote = root.path().join("unreachable.git");
    let r = repo.to_str().unwrap();
    let url = remote.to_str().unwrap();
    git(&["init", "--quiet", "-b", "main", r]);
    git(&["-C", r, "remote", "add", "origin", url]);
    let mut a = Dev::new(root.path(), "a", &repo);
    a.set("Example", "K", "synthetic");
    let vault = a.store.data_dir().join(VAULT_FILE);
    let before = std::fs::read(&vault).unwrap();

    let e = a.sync.pull_remote(&mut a.store, false).unwrap_err();
    assert_eq!(e.code, "REMOTE_UNREACHABLE", "{e}");
    assert!(
        e.message.starts_with("cannot update the sync repo: "),
        "{e}"
    );
    assert!(e.message.contains("unreachable.git"), "{e}");
    assert!(std::fs::read(&vault).unwrap() == before);
    assert!(!a.store.data_dir().join("backups").exists());

    // Give origin a real sync checkout, still without enrolling this device.
    configure(&repo);
    a.sync.ensure_dirs().unwrap();
    git(&["-C", r, "add", "vaultos-sync.json"]);
    git(&["-C", r, "commit", "--quiet", "-m", "Sync repository"]);
    git(&["clone", "--quiet", "--bare", r, url]);
    let e = a.sync.pull_remote(&mut a.store, false).unwrap_err();
    assert!(a.sync.git.remote_head().is_some(), "origin was fetched");
    assert_eq!(e.code, "NOT_CONFIGURED", "{e}");
    assert!(
        e.message.contains("Initialize sync on this device first"),
        "{e}"
    );
    assert!(std::fs::read(&vault).unwrap() == before);
}

#[test]
fn pairs_two_devices_from_a_repository_address_and_a_compared_code() {
    let root = tempfile::tempdir().unwrap();
    let remote = root.path().join("remote.git");
    let url = remote.to_str().unwrap();
    git(&["init", "--quiet", "--bare", "--initial-branch=main", url]);

    // The first device finds an empty repository and starts it.
    let mut a = Dev::new(root.path(), "a", &root.path().join("checkout-a"));
    assert!(a
        .sync
        .setup(
            &mut a.store,
            "https://user:token@example.invalid/x.git",
            "A"
        )
        .is_err());
    let made = a.sync.setup(&mut a.store, url, "Machine A").unwrap();
    assert_eq!(made["joined"], false);
    let code_a = made["identity"]["code"].as_str().unwrap().to_owned();
    assert_eq!(code_a.len(), 19, "{code_a}");
    assert!(a.sync.setup(&mut a.store, url, "Machine A").is_err());
    a.set("Example", "K", "pairing-synthetic");
    assert_eq!(
        a.sync.push_remote(&mut a.store, None).unwrap()["delivered"],
        true
    );
    assert_eq!(
        a.sync.pending(&a.store).unwrap()["pending"],
        serde_json::json!([])
    );

    // The second device clones it, and sees the first waiting with the code A shows.
    let mut b = Dev::new(root.path(), "b", &root.path().join("checkout-b"));
    let joined = b.sync.setup(&mut b.store, url, "Machine B").unwrap();
    assert_eq!(joined["joined"], true);
    let code_b = joined["identity"]["code"].as_str().unwrap().to_owned();
    let waiting = b.sync.pending(&b.store).unwrap();
    assert_eq!(waiting["pending"][0]["label"], "Machine A");
    assert_eq!(waiting["pending"][0]["code"], code_a.as_str());
    let id_a = waiting["pending"][0]["id"].as_str().unwrap().to_owned();
    assert!(b.sync.approve(&mut b.store, &id_a, &code_b).is_err());
    b.sync
        .approve(&mut b.store, &id_a, &code_a.to_lowercase().replace(' ', ""))
        .unwrap();
    assert_eq!(
        b.sync.push_remote(&mut b.store, None).unwrap()["delivered"],
        true
    );
    // Nothing is readable here until the first device adds this one; that must not break it.
    let _ = b.sync.pull_remote(&mut b.store, false);

    // The first device fetches, approves the second by its code, and encrypts for it.
    a.sync.fetch().unwrap();
    let waiting = a.sync.pending(&a.store).unwrap();
    assert_eq!(waiting["pending"][0]["code"], code_b.as_str());
    let id_b = waiting["pending"][0]["id"].as_str().unwrap().to_owned();
    a.sync.approve(&mut a.store, &id_b, &code_b).unwrap();
    let pushed = a.sync.push_remote(&mut a.store, None).unwrap();
    assert_eq!(pushed["reencryptedForNewRecipients"], true, "{pushed}");
    a.sync.pull_remote(&mut a.store, false).unwrap();
    b.sync.pull_remote(&mut b.store, false).unwrap();
    assert_eq!(b.value("Example", "K"), "pairing-synthetic");
    for d in [&a, &b] {
        assert_eq!(
            d.sync.pending(&d.store).unwrap()["pending"],
            serde_json::json!([])
        );
    }
}

#[test]
fn syncs_two_devices_over_a_git_remote_and_refuses_what_it_did_not_write() {
    let root = tempfile::tempdir().unwrap();
    let remote = root.path().join("remote.git");
    let remote_s = remote.to_str().unwrap();
    git(&[
        "init",
        "--quiet",
        "--bare",
        "--initial-branch=main",
        remote_s,
    ]);
    let repo_a = root.path().join("checkout-a");
    git(&["init", "--quiet", "-b", "main", repo_a.to_str().unwrap()]);
    configure(&repo_a);
    git(&[
        "-C",
        repo_a.to_str().unwrap(),
        "remote",
        "add",
        "origin",
        remote_s,
    ]);

    let mut a = Dev::new(root.path(), "a", &repo_a);
    let ia = a.sync.init(&mut a.store, "Machine A").unwrap();
    a.set("Example", "K", "transport-synthetic");
    let r = a.sync.push_remote(&mut a.store, None).unwrap();
    assert_eq!(r["delivered"], true, "{r}");
    assert_eq!(r["remoteCommit"], r["sourceCommit"]);

    // A file only this checkout has is left alone: not published, not a reason to stop.
    std::fs::write(repo_a.join("unrelated.txt"), b"must not publish").unwrap();
    std::fs::write(repo_a.join("records/.DS_Store"), b"finder").unwrap();
    let r = a.sync.push_remote(&mut a.store, None).unwrap();
    assert_eq!(r["delivered"], true, "{r}");
    let published = git(&[
        "--git-dir",
        remote_s,
        "ls-tree",
        "-r",
        "--name-only",
        "HEAD",
    ]);
    assert!(
        !published.contains("unrelated") && !published.contains("DS_Store"),
        "{published}"
    );
    // Given to Git, it is a change sync did not make.
    git(&["-C", repo_a.to_str().unwrap(), "add", "unrelated.txt"]);
    let e = a.sync.push_remote(&mut a.store, None).unwrap_err();
    assert!(
        e.message
            .contains(r#"unrelated changes; refusing to commit: "unrelated.txt""#),
        "{e}"
    );
    git(&[
        "-C",
        repo_a.to_str().unwrap(),
        "rm",
        "--quiet",
        "--cached",
        "unrelated.txt",
    ]);

    // An ignore rule outside the checkout must not drop a file the manifest signs.
    let exclude = repo_a.join(".git/info/exclude");
    std::fs::write(&exclude, b"tombstones/\n").unwrap();
    a.set("Example", "GONE", "synthetic");
    a.store.delete_item("Example", "GONE", "human").unwrap();
    a.store.purge_item("Example", "GONE", "human").unwrap();
    let e = a.sync.push_remote(&mut a.store, None).unwrap_err();
    assert!(e.message.contains("Git ignores files sync wrote"), "{e}");
    std::fs::write(&exclude, b"").unwrap();
    // What that push wrote but could not commit goes out with the next round.
    let r = a.sync.pull_remote(&mut a.store, false).unwrap();
    assert_eq!(r["transport"], "ok", "{r}");
    assert_eq!(
        a.sync.push_remote(&mut a.store, None).unwrap()["delivered"],
        true
    );

    // A second device joins from a clone.
    let repo_b = root.path().join("checkout-b");
    git(&["clone", "--quiet", remote_s, repo_b.to_str().unwrap()]);
    configure(&repo_b);
    let mut b = Dev::new(root.path(), "b", &repo_b);
    let ib = b.sync.init(&mut b.store, "Machine B").unwrap();
    b.trust(&ia);
    assert_eq!(
        b.sync.push_remote(&mut b.store, None).unwrap()["delivered"],
        true
    );
    a.sync.pull_remote(&mut a.store, false).unwrap();
    a.trust(&ib);
    let r = a.sync.push_remote(&mut a.store, None).unwrap();
    assert_eq!(r["reencryptedForNewRecipients"], true, "{r}");
    b.sync.pull_remote(&mut b.store, false).unwrap();
    assert_eq!(b.value("Example", "K"), "transport-synthetic");
    b.sync.push_remote(&mut b.store, None).unwrap();
    a.sync.pull_remote(&mut a.store, false).unwrap();
    a.sync.push_remote(&mut a.store, None).unwrap();
    b.sync.pull_remote(&mut b.store, false).unwrap();
    let s = b.sync.status_remote(&mut b.store).unwrap();
    assert_eq!(s["state"], "IN_SYNC", "{s}");
    assert_eq!(s["peers"][0]["verified"], true, "{s}");

    // A stray file that arrives in a commit is refused, not ignored.
    let stray = repo_b.join("records/notes.txt");
    std::fs::write(&stray, b"planted").unwrap();
    let rb = repo_b.to_str().unwrap();
    git(&["-C", rb, "add", "-f", "records/notes.txt"]);
    git(&["-C", rb, "commit", "--quiet", "-m", "planted"]);
    git(&["-C", rb, "push", "--quiet", "origin", "HEAD:main"]);
    let e = a.sync.pull_remote(&mut a.store, false).unwrap_err();
    assert!(
        e.message.contains("Unexpected file in the sync repository"),
        "{e}"
    );
}

#[test]
fn refuses_git_rules_that_change_what_it_commits() {
    let root = tempfile::tempdir().unwrap();
    let remote = root.path().join("remote.git");
    let remote_s = remote.to_str().unwrap();
    git(&[
        "init",
        "--quiet",
        "--bare",
        "--initial-branch=main",
        remote_s,
    ]);
    let repo = root.path().join("checkout");
    let r = repo.to_str().unwrap();
    git(&["init", "--quiet", "-b", "main", r]);
    configure(&repo);
    git(&["-C", r, "remote", "add", "origin", remote_s]);
    let mut a = Dev::new(root.path(), "a", &repo);
    a.sync.init(&mut a.store, "Machine A").unwrap();
    a.set("Example", "K", "synthetic");
    assert_eq!(
        a.sync.push_remote(&mut a.store, None).unwrap()["delivered"],
        true
    );

    // A filter set outside the checkout would commit other bytes than the manifest signs.
    git(&["-C", r, "config", "filter.upper.clean", "tr a-z A-Z"]);
    let attributes = repo.join(".git/info/attributes");
    std::fs::write(&attributes, b"*.json filter=upper\n").unwrap();
    a.set("Example", "K", "synthetic-changed");
    let out = a.sync.push_remote(&mut a.store, None).unwrap();
    assert_eq!(out["transport"], "commit-failed", "{out}");
    assert!(
        out["error"]
            .as_str()
            .unwrap()
            .contains("Git would change the bytes"),
        "{out}"
    );
    std::fs::write(&attributes, b"").unwrap();
    let out = a.sync.push_remote(&mut a.store, None).unwrap();
    assert_eq!(out["delivered"], true, "{out}");

    // A control file that arrives in a commit is refused.
    std::fs::write(repo.join(".gitattributes"), b"*.age -text\n").unwrap();
    git(&["-C", r, "add", ".gitattributes"]);
    git(&["-C", r, "commit", "--quiet", "-m", "attributes"]);
    let problems = a.sync.verify_manifests(&a.store, false).unwrap();
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with("Git control files") && p.contains(".gitattributes")),
        "{problems:?}"
    );
}

fn trio() -> (tempfile::TempDir, PathBuf, Dev, Dev, Dev) {
    let (root, repo, mut a, b) = pair();
    let mut c = Dev::new(root.path(), "c", &repo);
    let ic = c.sync.init(&mut c.store, "Machine C").unwrap();
    c.trust(&a.identity());
    a.trust(&ic);
    (root, repo, a, b, c)
}

fn id_of(d: &Dev) -> String {
    d.identity()["id"].as_str().unwrap().to_owned()
}

fn record_files(repo: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    every_file(&repo.join("records"), &mut files);
    files.sort();
    files
}

#[test]
fn a_removed_device_stops_being_a_recipient_and_each_other_device_confirms_it() {
    let (_root, repo, mut a, mut b, mut c) = trio();
    a.set("Example", "K", "before-removal-synthetic");
    a.push();
    b.pull();
    c.pull();
    c.set("Example", "FROM_C", "written-by-c-synthetic");
    c.push();
    a.pull();
    b.pull();
    b.push();
    let cid = id_of(&c);
    let c_age = c.identity()["agePublicKey"].as_str().unwrap().to_owned();
    let c_manifest = repo.join("manifests").join(format!("{cid}.json"));
    let old_manifest = std::fs::read(&c_manifest).unwrap();
    let old_records: Vec<(PathBuf, Vec<u8>)> = record_files(&repo)
        .into_iter()
        .map(|f| {
            let bytes = std::fs::read(&f).unwrap();
            (f, bytes)
        })
        .collect();

    // A device cannot remove itself, and an unknown id is refused.
    let own = id_of(&a);
    assert!(a.sync.untrust(&mut a.store, &own).is_err());
    assert!(a.sync.untrust(&mut a.store, "0000000000000000").is_err());

    let out = a.sync.untrust(&mut a.store, &cid).unwrap();
    assert_eq!(out["label"], "Machine C");
    assert!(out["confirmedRemovalFrom"].is_null());
    let recipients = std::fs::read_to_string(repo.join("recipients.txt")).unwrap();
    assert!(!recipients.contains(&c_age) && !recipients.contains("Machine C"));
    assert!(!c_manifest.exists());
    assert!(!repo.join("machines").join(format!("{cid}.json")).exists());
    assert!(a.sync.devices(&a.store).unwrap()["removed"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["id"] == cid));

    // The next push encrypts every record again, for the devices that remain.
    let wrote = a.push();
    assert!(wrote.reencrypted_for_new_recipients);
    assert_eq!(wrote.written, 2);
    for (f, bytes) in &old_records {
        assert_ne!(&std::fs::read(f).unwrap(), bytes);
    }

    // The removed device is told, and can neither pull nor push.
    let e = c.sync.pull(&mut c.store, true, false).unwrap_err();
    assert!(e
        .message
        .contains("This device was removed from sync on Machine A"));
    assert!(c.sync.push_local(&c.store).is_err());

    // Another device stops until a human confirms the removal there too.
    let e = b.sync.pull(&mut b.store, true, false).unwrap_err();
    assert!(e.message.contains("Machine C"));
    assert!(e.message.contains(&format!("vaultos sync untrust {cid}")));
    assert!(b.sync.push_local(&b.store).is_err());
    let out = b.sync.untrust(&mut b.store, &cid).unwrap();
    assert_eq!(out["confirmedRemovalFrom"], "Machine A");
    b.pull();
    a.set("Example", "K", "after-removal-synthetic");
    a.push();
    b.pull();
    assert_eq!(b.value("Example", "K"), "after-removal-synthetic");
    assert_eq!(b.value("Example", "FROM_C"), "written-by-c-synthetic");
    b.push();
    a.pull();
    assert_eq!(a.fingerprint(), b.fingerprint());
    let devices = b.sync.devices(&b.store).unwrap();
    assert_eq!(devices["devices"].as_array().unwrap().len(), 2);
    assert_eq!(devices["removed"][0]["id"], cid.as_str());
    assert_eq!(devices["removed"][0]["confirmedHere"], true);

    // No manifest signs what was written before the removal: old ciphertext put back is refused.
    let (f, bytes) = &old_records[0];
    let current = std::fs::read(f).unwrap();
    std::fs::write(f, bytes).unwrap();
    let problems = a.sync.verify_manifests(&a.store, false).unwrap();
    assert!(!problems.is_empty());
    std::fs::write(f, current).unwrap();
    assert!(a.sync.verify_manifests(&a.store, false).unwrap().is_empty());

    // Its manifest coming back is an untrusted device's, and its key in the recipient list
    // stops every push.
    std::fs::write(&c_manifest, old_manifest).unwrap();
    let problems = a.sync.verify_manifests(&a.store, false).unwrap();
    assert!(problems
        .iter()
        .any(|p| p.contains("Untrusted sync machine")));
    std::fs::remove_file(&c_manifest).unwrap();
    std::fs::write(
        repo.join("recipients.txt"),
        format!(
            "{}{c_age}\n",
            std::fs::read_to_string(repo.join("recipients.txt")).unwrap()
        ),
    )
    .unwrap();
    a.set("Example", "K", "never-sent-synthetic");
    let e = a.sync.push_local(&a.store).unwrap_err();
    assert!(e.message.contains("Unapproved encryption recipient"));
}

#[test]
fn a_device_being_removed_cannot_remove_the_others() {
    let (_root, repo, mut a, mut b, mut c) = trio();
    a.set("Example", "K", "synthetic");
    a.push();
    b.pull();
    c.pull();
    let (aid, cid) = (id_of(&a), id_of(&c));
    let before = std::fs::read(repo.join("devices.json")).unwrap();
    let recipients = std::fs::read(repo.join("recipients.txt")).unwrap();
    let machine = std::fs::read(repo.join("machines").join(format!("{aid}.json"))).unwrap();
    let manifest = std::fs::read(repo.join("manifests").join(format!("{aid}.json"))).unwrap();
    let marker = std::fs::read(repo.join("vaultos-sync.json")).unwrap();
    let c_manifest = repo.join("manifests").join(format!("{cid}.json"));
    assert!(!c_manifest.exists());
    // C, lost or stolen, removes A.
    c.sync.untrust(&mut c.store, &aid).unwrap();
    let e = b.sync.pull(&mut b.store, true, false).unwrap_err();
    assert!(e.message.contains("Machine A") && e.message.contains("on Machine C"));
    // A change signed by a compromised owner requires restoring the
    // trusted prior history before B can remove it. B never silently
    // accepts C's removal as a side effect of issuing a different one.
    assert!(b.sync.untrust(&mut b.store, &cid).is_err());
    std::fs::remove_file(c_manifest).unwrap();
    std::fs::write(repo.join("vaultos-sync.json"), marker).unwrap();
    std::fs::write(repo.join("devices.json"), before).unwrap();
    std::fs::write(repo.join("recipients.txt"), recipients).unwrap();
    std::fs::write(repo.join("machines").join(format!("{aid}.json")), machine).unwrap();
    std::fs::write(repo.join("manifests").join(format!("{aid}.json")), manifest).unwrap();
    b.sync.untrust(&mut b.store, &cid).unwrap();
    let devices = b.sync.devices(&b.store).unwrap();
    let ids: Vec<&str> = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&aid.as_str()) && !ids.contains(&cid.as_str()));
}

#[test]
fn removing_the_device_that_signed_an_earlier_removal_keeps_that_removal() {
    let (_root, _repo, mut a, mut b, mut c) = trio();
    a.set("Example", "K", "synthetic");
    a.push();
    b.pull();
    c.pull();
    c.push();
    a.pull();
    b.pull();
    let (aid, cid) = (id_of(&a), id_of(&c));
    a.sync.untrust(&mut a.store, &cid).unwrap();
    a.push();
    b.sync.untrust(&mut b.store, &cid).unwrap();
    b.pull();
    b.push();
    // Later B removes A. A's earlier signed removal stays verifiable in the chain.
    b.sync.untrust(&mut b.store, &aid).unwrap();
    let devices = b.sync.devices(&b.store).unwrap();
    assert!(devices["removed"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["id"] == cid && r["confirmedHere"] == true));
    let wrote = b.push();
    assert!(wrote.reencrypted_for_new_recipients);
    assert!(b.sync.verify_manifests(&b.store, false).unwrap().is_empty());
}

#[test]
fn scoped_removal_requires_narrowing_and_accepts_confirmation_from_a_lagging_peer() {
    let (_root, _repo, mut a, mut b, mut c) = trio();
    let (aid, bid, cid) = (id_of(&a), id_of(&b), id_of(&c));
    a.set("Project", "FIRST", "synthetic");
    a.push();
    a.sync
        .scope_set(
            &mut a.store,
            "Project",
            &[aid.clone(), bid.clone(), cid.clone()],
        )
        .expect("initial list");
    b.pull();
    c.pull();
    c.set("Project", "SECOND", "synthetic-change");
    c.push();
    a.pull();
    assert!(b.sync.untrust(&mut b.store, &aid).is_err());
    assert!(a.sync.untrust(&mut a.store, &cid).is_err());
    a.sync
        .scope_set(&mut a.store, "Project", &[aid, bid])
        .expect("narrow");
    a.sync.untrust(&mut a.store, &cid).expect("remove");
    a.push();
    b.sync
        .untrust(&mut b.store, &cid)
        .expect("confirm without intervening pull");
    b.pull();
    assert_eq!(b.value("Project", "SECOND"), "synthetic-change");
    b.push();
    assert!(c.sync.pull(&mut c.store, true, false).is_err());
    assert_eq!(a.fingerprint(), b.fingerprint());
}

#[test]
fn conflicting_overrides_need_review_and_leave_link_approvals_intact() {
    use vaultos_core::environments::Lookup;

    let (_root, repo, mut a, mut b) = pair();
    a.set("Provider", "IMPORTED", "synthetic-base");
    a.set("Consumer", "OTHER", "synthetic-other");
    for p in ["Provider", "Consumer"] {
        a.store
            .configure_environment(p, "protected-test", Some(true), "human")
            .unwrap();
    }
    a.store
        .link_item("Consumer", "SHARED", "Provider", "IMPORTED", false, "human")
        .unwrap();
    let select = Lookup::named("protected-test");
    let edit = |d: &mut Dev, value: &str| {
        d.store
            .set_item_in(
                "Provider",
                &Fields {
                    key: "IMPORTED".into(),
                    value: Some(SecretString::new(value)),
                    ..Default::default()
                },
                Some("protected-test"),
                "human",
            )
            .unwrap();
    };
    let value = |d: &mut Dev| {
        d.store
            .reveal_in("Consumer", "SHARED", &select, "human")
            .unwrap()
            .value
    };
    edit(&mut a, "synthetic-before");
    a.push();
    b.pull();
    assert!(value(&mut b).expose() == "synthetic-before");
    edit(&mut a, "synthetic-local");
    edit(&mut b, "synthetic-remote");
    edit(&mut b, "synthetic-newest");
    b.push();
    let err = a.sync.pull(&mut a.store, true, false).unwrap_err();
    assert_eq!((err.code, err.conflicts), ("CONFLICTS_PENDING", 1));
    assert!(value(&mut a).expose() == "synthetic-local");
    let plan = a.accept();
    assert_eq!(plan.conflicts[0]["resolution"], "remote");
    assert!(value(&mut a).expose() == "synthetic-newest");
    assert!(a.value("Consumer", "SHARED") == "synthetic-base");
    for private in ["protected-test", "IMPORTED", "SHARED", "synthetic-newest"] {
        assert!(contains(&repo, private).is_empty());
    }
}

#[path = "sync/project_values.rs"]
mod project_values;

#[test]
fn folder_sync_ignores_only_generated_temporary_names_and_prunes_stale_files() {
    let (_root, repo, mut a, mut b) = pair();
    a.set("Example", "BEFORE", "synthetic");
    a.push();
    let temp = |dir: &str, name: &str| repo.join(dir).join(format!(".{name}.{}", "ab".repeat(12)));
    let old = temp("records", &format!("{}.age", "a".repeat(64)));
    let fresh = temp("manifests", &format!("{}.json", "1".repeat(16)));
    vaultos_core::fs_safe::atomic_write(&old, b"interrupted").unwrap();
    let stale = std::fs::File::options().write(true).open(&old).unwrap();
    stale
        .set_modified(std::time::SystemTime::UNIX_EPOCH)
        .unwrap();
    drop(stale);
    std::fs::write(&fresh, b"partial").unwrap();
    let target = format!("{}.age", "b".repeat(64));
    let records = repo.join("records");
    let live = vaultos_core::fs_safe::StagedWrite::new(&records.join(&target), b"pending").unwrap();
    let active = records
        .read_dir()
        .unwrap()
        .flatten()
        .find(|f| vaultos_core::fs_safe::StagedWrite::is_temporary_for(&f.file_name(), &target))
        .unwrap()
        .path();
    std::fs::File::options()
        .write(true)
        .open(&active)
        .unwrap()
        .set_modified(std::time::SystemTime::UNIX_EPOCH)
        .unwrap();
    b.pull();
    assert!(
        active.exists(),
        "leave a live writer alone despite an old timestamp"
    );
    drop(live);
    #[cfg(unix)]
    assert!(!old.exists());
    assert!(fresh.exists());
    b.set("Example", "AFTER", "synthetic");
    b.push();
    a.pull();
    assert!(a.keys("Example").contains(&"AFTER".into()));
    let unrelated = temp("records", "notes");
    std::fs::write(&unrelated, b"leave").unwrap();
    assert!(b.sync.pull(&mut b.store, true, false).is_err());
    assert!(unrelated.exists());
}

#[cfg(unix)]
#[test]
fn unsafe_audit_log_is_preserved_without_following_links_or_blocking_pull() {
    let (root, _repo, mut a, mut b) = pair();
    let external = root.path().join("external");
    std::fs::write(&external, b"untouched").unwrap();
    let file = b.store.data_dir().join(vaultos_core::audit::FILE);
    for key in ["LARGE", "LINK", "DIRECTORY"] {
        a.set("Example", key, "synthetic");
        a.push();
        b.store.lock();
        if file.exists() {
            std::fs::remove_file(&file).unwrap();
        }
        match key {
            "LARGE" => std::fs::File::create(&file)
                .unwrap()
                .set_len(256 * 1024 * 1024 + 1)
                .unwrap(),
            "LINK" => std::os::unix::fs::symlink(&external, &file).unwrap(),
            _ => std::fs::create_dir(&file).unwrap(),
        }
        b.store
            .unlock(&SecretString::new("synthetic-sync-password"), None)
            .unwrap();
        assert!(b.store.audit_problem().is_some());
        assert!(b
            .pull()
            .activity_warnings
            .iter()
            .any(|p| p.message.contains("local audit log")));
        assert!(b.keys("Example").contains(&key.into()));
        assert_eq!(std::fs::read(&external).unwrap(), b"untouched");
        assert_eq!(
            b.store.verify_audit().unwrap().1[0].action,
            vaultos_core::audit::RESET
        );
        assert!(b.push().activity_warning.is_none());
        assert!(a.pull().activity_warnings.iter().any(|p| p.restart));
    }
}

#[test]
fn failed_audit_reset_during_pull_keeps_the_original_vault_anchor() {
    let (_root, _repo, mut a, mut b) = pair();
    b.store
        .audit("reveal", "Example/ANCHORED", "human")
        .unwrap();
    b.store.create_project("Local", "human").unwrap();
    let log = b.store.data_dir().join(vaultos_core::audit::FILE);
    let lock = b
        .store
        .data_dir()
        .join(format!(".{}.flock", vaultos_core::audit::FILE));
    b.store.lock();
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    let password = SecretString::new("synthetic-sync-password");
    b.store.unlock(&password, None).unwrap();
    assert!(b.store.audit_problem().is_some());
    a.set("Example", "NEW", "synthetic");
    a.push();
    assert!(!b.pull().activity_warnings.is_empty());
    assert!(b.keys("Example").contains(&"NEW".into()));
    assert!(b.store.audit_problem().is_some());
    b.store.lock();
    std::fs::remove_dir(lock).unwrap();
    std::fs::remove_file(log).unwrap();
    b.store.unlock(&password, None).unwrap();
    assert!(
        b.store.audit_problem().is_some(),
        "the original anchor still detects deletion"
    );
}
