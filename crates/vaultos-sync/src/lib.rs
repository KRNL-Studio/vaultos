//! End-to-end encrypted Git sync, repository format 4 (vault format 4).
//!
//! Every device signs a snapshot, including opaque files belonging to other projects.
//! Only the originating writer can authorize a new ciphertext. See `scope` for the
//! membership rules, scope rotations and the explicit upgrade from repository formats 2 and 3.

pub mod activity;
pub mod approvals;
mod authority;
mod conflicts;
mod control;
mod git;
mod journal;
pub mod nudge;
mod pairing;
mod project_values;
mod scope;

pub use authority::Role;
use authority::{Authority, Change, Device, History, AUTHORITY};
pub use conflicts::{
    Choice, Conflict, ConflictChoice, ConflictReview, ConflictSide, Resolution, Side,
};
pub use git::{validate_url, GitRepo};
pub use scope::MigrationReview;
use scope::{project_tag, scope_error, Scopes, Transition};

use age::secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use vaultos_core::canon::{canonical_json, record_hash};
use vaultos_core::crypto::{
    b64, ed25519_public, hex, hkdf, hmac_sha256, random_array, sha256_hex, sign_ed25519, unb64,
    unb64_array, verify_ed25519,
};
use vaultos_core::fs_safe::{atomic_write, read_regular, regular_file, MAX_VAULT_BYTES};
use vaultos_core::model::{now_iso, parse_iso, Record};
use vaultos_core::secret::{Key32, SecretValue};
use vaultos_core::store::{check_record, SyncChanges, SyncRecord, SyncRecovery, VAULT_FILE};
use vaultos_core::{validate, Store};
use zeroize::Zeroizing;

const APP: &str = "VaultOS-Preview";
const MARKER: &str = "vaultos-sync.json";
const MARKER_VERSION: u64 = 4;
const FORMAT: u64 = 4;
// A signed minor version, still using format 4's marker, authority, signature domain,
// file bindings and counters. An unpatched client rejects this *before* a push, even if
// all the extended records are opaque to it. The requirement follows future snapshots.
const PROJECT_VALUES_VERSION: &str = "4.2";
const DIRS: [&str; 6] = [
    "records",
    "tombstones",
    "machines",
    "manifests",
    "peers",
    "revoked",
];
const MAX_SYNC_FILE: u64 = 4 * 1024 * 1024;
const MAX_MANIFEST: u64 = 16 * 1024 * 1024;
const MAX_SMALL: u64 = 64 * 1024;
const LEGACY_MANIFEST_CONTEXT: &[u8] = b"vaultos/v4/sync-manifest\0";
const SCOPED_MANIFEST_CONTEXT: &[u8] = b"vaultos/v4/sync-manifest/3\0";
const MANIFEST_CONTEXT: &[u8] = b"vaultos/v4/sync-manifest/4\0";
const HEARTBEAT_CONTEXT: &[u8] = b"vaultos/v4/sync-heartbeat\0";
const HEARTBEAT_REFRESH_MS: i128 = 15 * 60 * 1000;
const REVOCATION_CONTEXT: &[u8] = b"vaultos/v4/sync-revocation\0";
/// The local sync index, in the data folder.
pub const INDEX_FILE: &str = "sync-index.json";
/// Authenticated paths and intended counter of an unfinished data push.
const JOURNAL_FILE: &str = "sync-push.journal";

// A pull that changes the vault first copies vault.enc to backups/<ms>-<id>.enc. The newest
// BACKUPS_KEPT of those, and any younger than BACKUP_DAYS, are kept; other files there are
// never touched.
const BACKUPS_KEPT: usize = 20;
const BACKUP_DAYS: i128 = 30;

// ── Errors ──────────────────────────────────────────────────────────────────────────────

/// A sync failure, with the state autosync and the API report for it.
#[derive(Debug)]
pub struct SyncError {
    pub message: String,
    pub code: &'static str,
    pub status: u16,
    pub conflicts: usize,
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SyncError {}

impl SyncError {
    pub fn new(code: &'static str, message: impl Into<String>) -> SyncError {
        SyncError {
            message: message.into(),
            code,
            status: 409,
            conflicts: 0,
        }
    }

    fn plain(message: impl Into<String>) -> SyncError {
        SyncError {
            status: 400,
            ..SyncError::new("ERROR", message)
        }
    }

    fn refusal(problems: &[String]) -> SyncError {
        SyncError::new(
            "SIGNATURE_INVALID",
            format!("refusing to pull: {}", problems.join("; ")),
        )
    }

    fn locked() -> SyncError {
        SyncError {
            status: 423,
            ..SyncError::new("PAUSED_LOCKED", "Vault is locked")
        }
    }

    fn busy() -> SyncError {
        SyncError::new(
            "VAULT_BUSY",
            "Another process is still saving the vault; the next round syncs its copy",
        )
    }
}

impl From<vaultos_core::Error> for SyncError {
    fn from(e: vaultos_core::Error) -> SyncError {
        use vaultos_core::Error as E;
        match e {
            E::Locked => SyncError::locked(),
            E::Busy | E::Stale => SyncError::busy(),
            other => SyncError {
                status: other.status(),
                ..SyncError::new("ERROR", other.to_string())
            },
        }
    }
}

pub type Result<T> = std::result::Result<T, SyncError>;

// ── Names ───────────────────────────────────────────────────────────────────────────────

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The short code people compare between two devices: the first 64 bits of a device's
/// fingerprint, in four groups.
pub fn code(fingerprint: &str) -> String {
    let head: String = fingerprint.chars().take(16).collect();
    head.to_ascii_uppercase()
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// What a device's fingerprint is taken over: its id, label and two public keys.
fn identity_entry(identity: &Value) -> Value {
    json!({
        "id": str_of(identity, "id"),
        "label": str_of(identity, "label"),
        "signingPublicKey": str_of(identity, "signingPublicKey"),
        "agePublicKey": str_of(identity, "agePublicKey"),
    })
}

fn named(file: &str, len: usize, ext: &str) -> bool {
    file.strip_suffix(ext).is_some_and(|stem| is_hex(stem, len))
}

/// A record's or tombstone's file name: public, the same on every device, and unlinkable to
/// anything but the random ids inside the ciphertext.
pub fn opaque(reference: &str) -> String {
    sha256_hex(reference.as_bytes())
}

/// The files sync writes, by repository path. Anything else in its folders (Finder's
/// .DS_Store or an editor's backup) is never signed, decrypted or committed.
fn sync_file(rel: &str) -> bool {
    if matches!(rel, "recipients.txt" | MARKER | AUTHORITY) {
        return true;
    }
    let Some((dir, file)) = rel.split_once('/') else {
        return false;
    };
    match dir {
        "records" | "tombstones" => named(file, 64, ".age"),
        "machines" | "manifests" | "peers" | "revoked" => named(file, 16, ".json"),
        _ => false,
    }
}

/// A shared folder has no Git index to distinguish an interrupted
/// atomic write from an unexpected file. Accept only our exact staging
/// names for valid targets and never follow links or touch fresh writes.
fn folder_temporary(repo: &Path, rel: &str) -> bool {
    let Some((dir, name)) = rel.split_once('/') else {
        return false;
    };
    let Some((target, _)) = name.strip_prefix('.').and_then(|s| s.rsplit_once('.')) else {
        return false;
    };
    if !sync_file(&format!("{dir}/{target}"))
        || !vaultos_core::fs_safe::StagedWrite::is_temporary_for(name.as_ref(), target)
    {
        return false;
    }
    let path = repo.join(rel);
    if !matches!(regular_file(&path, true, MAX_VAULT_BYTES), Ok(Some(_))) {
        return false;
    }
    #[cfg(unix)]
    vaultos_core::fs_safe::StagedWrite::prune_temporary(&path, target);
    true
}

fn in_sync_dir(rel: &str) -> bool {
    rel.split_once('/').is_some_and(|(d, _)| DIRS.contains(&d))
}

fn stray(rel: &str) -> bool {
    in_sync_dir(rel) && !sync_file(rel)
}

/// Git's own control files. One in the checkout changes what Git commits (a .gitignore can
/// keep out a record that this device's manifest signs) or the bytes it stores.
fn git_control(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    matches!(name, ".gitignore" | ".gitattributes" | ".gitmodules")
}

fn valid_reference(r: &str) -> bool {
    let ok = |id: &str| vaultos_core::format::check_id(id).is_ok();
    match r.split_once(':') {
        Some(("project", pid)) => ok(pid),
        Some((pid, rid)) => ok(pid) && ok(rid),
        None => false,
    }
}

fn ms(s: &str) -> Option<i128> {
    parse_iso(s).map(|t| t.unix_timestamp_nanos() / 1_000_000)
}

/// `Date.parse(x || 0)` in the JavaScript merge: a missing time counts as the epoch.
fn ms_or_epoch(s: &str) -> Option<i128> {
    if s.is_empty() {
        Some(0)
    } else {
        ms(s)
    }
}

fn later(a: Option<i128>, b: Option<i128>) -> bool {
    matches!((a, b), (Some(a), Some(b)) if a > b)
}

fn quoted(files: &[String]) -> String {
    files
        .iter()
        .take(3)
        .map(|f| Value::String(f.clone()).to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn read_json(file: &Path, max: u64) -> Result<Value> {
    let bytes = read_regular(file, max)?;
    serde_json::from_slice(&bytes)
        .map_err(|_| SyncError::plain(format!("{} is not valid JSON", file.display())))
}

fn json_bytes(v: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(v).map_err(|e| SyncError::plain(e.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_json(file: &Path, v: &impl Serialize) -> Result<()> {
    Ok(atomic_write(file, &json_bytes(v)?)?)
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn private_mkdir(dir: &Path) -> Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
        .map_err(|e| SyncError::plain(format!("cannot create {}: {e}", dir.display())))
}

fn list_dir(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn file_digest(file: &Path) -> Result<String> {
    Ok(sha256_hex(&read_regular(file, MAX_SYNC_FILE)?))
}

fn now_ms() -> i128 {
    time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000
}

// ── Keys and the local index ────────────────────────────────────────────────────────────

/// This device's sync identity and private keys, kept in the vault.
struct Keys {
    machine_id: String,
    label: String,
    age: age::x25519::Identity,
    seed: Key32,
    // The group and the exact state verified at admission live inside the vault.
    group: Option<String>,
    anchor: Option<String>,
    activity_start: Option<vaultos_core::format::AuditHead>,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keys")
            .field("machine_id", &self.machine_id)
            .finish_non_exhaustive()
    }
}

impl Keys {
    fn generate(label: &str) -> Keys {
        Keys {
            machine_id: hex(&random_array::<8>()),
            label: label.to_owned(),
            age: age::x25519::Identity::generate(),
            seed: Key32::from_bytes(random_array()),
            group: None,
            anchor: None,
            activity_start: None,
        }
    }

    fn from_value(v: &Value) -> Result<Keys> {
        let bad =
            || SyncError::plain("This vault's sync keys are damaged; restore a trusted backup");
        let machine_id = str_of(v, "machineId");
        if !is_hex(machine_id, 16) || v.get("format").and_then(Value::as_u64) != Some(FORMAT) {
            return Err(bad());
        }
        let age = str_of(v, "ageIdentity")
            .parse::<age::x25519::Identity>()
            .map_err(|_| bad())?;
        let seed =
            Key32::from_bytes(unb64_array(str_of(v, "signingSeed"), "seed").map_err(|_| bad())?);
        Ok(Keys {
            machine_id: machine_id.to_owned(),
            label: str_of(v, "label").to_owned(),
            age,
            seed,
            group: v.get("group").and_then(Value::as_str).map(str::to_owned),
            anchor: v.get("anchor").and_then(Value::as_str).map(str::to_owned),
            activity_start: v
                .get("activityStart")
                .and_then(|a| serde_json::from_value(a.clone()).ok()),
        })
    }

    fn to_value(&self) -> SecretValue {
        SecretValue::new(json!({
            "format": FORMAT,
            "machineId": self.machine_id,
            "label": self.label,
            "ageIdentity": self.age.to_string().expose_secret(),
            "signingSeed": b64(self.seed.expose()),
            "group": self.group,
            "anchor": self.anchor,
            "activityStart": self.activity_start,
        }))
    }

    fn age_public(&self) -> String {
        self.age.to_public().to_string()
    }

    fn signing_public(&self) -> String {
        b64(&ed25519_public(&self.seed))
    }

    fn index_key(&self, purpose: &str) -> Key32 {
        hkdf(
            self.seed.expose(),
            self.machine_id.as_bytes(),
            format!("vaultos/v4/sync-index/{purpose}").as_bytes(),
        )
    }

    /// What the index stores for a record's hash: keyed, so the file beside the vault never
    /// holds a plain hash of a secret value that a weak value could be guessed from.
    fn keyed(&self, hash: &str) -> String {
        hex(&hmac_sha256(&self.index_key("hash"), hash.as_bytes()))
    }

    fn sign(&self, context: &[u8], v: &Value) -> String {
        let mut msg = context.to_vec();
        msg.extend_from_slice(canonical_json(v).as_bytes());
        b64(&sign_ed25519(&self.seed, &msg))
    }
}

// A format 2 client must reject a scoped manifest even if the remote
// downgrades the unsigned repository marker.
fn manifest_context(m: &Value) -> &'static [u8] {
    match m.get("syncVersion") {
        None => LEGACY_MANIFEST_CONTEXT,
        Some(v) if v == 3 => SCOPED_MANIFEST_CONTEXT,
        _ => MANIFEST_CONTEXT,
    }
}

fn verify_signed(public_b64: &str, context: &[u8], v: &Value, sig_b64: &str) -> bool {
    let Ok(public) = unb64_array::<32>(public_b64, "key") else {
        return false;
    };
    let Ok(sig) = unb64(sig_b64, "signature") else {
        return false;
    };
    let mut msg = context.to_vec();
    msg.extend_from_slice(canonical_json(v).as_bytes());
    verify_ed25519(&public, &msg, &sig)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastPush {
    pub counter: u64,
    pub at: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Seen {
    counter: u64,
    hash: String,
    at: String,
}

/// One file as a manifest lists it: its digest and the push (device and counter) that wrote
/// that ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    project: String,
    epoch: u64,
    digest: String,
    by: String,
    counter: u64,
}

impl Entry {
    fn to_json(&self) -> Value {
        json!({ "digest": self.digest, "by": self.by, "counter": self.counter, "project": self.project, "epoch": self.epoch })
    }
}

/// A manifest whose signature verified: its counter, the newest push of every other device
/// it had accepted when it was made, and its files.
#[derive(Debug)]
struct Accepted {
    project_values: bool,
    version: u64,
    authority: Option<String>,
    scopes: Scopes,
    frozen: BTreeMap<String, String>,
    id: String,
    counter: u64,
    hash: String,
    pushed_at: String,
    seen: BTreeMap<String, u64>,
    files: BTreeMap<String, Entry>,
}

impl Accepted {
    fn parse(id: &str, m: &Value) -> std::result::Result<Accepted, &'static str> {
        let counter = m.get("counter").and_then(Value::as_u64).unwrap_or(0);
        let (Some(files), Some(seen)) = (
            m.get("files").and_then(Value::as_object),
            m.get("seen").and_then(Value::as_object),
        ) else {
            return Err("Unsupported manifest");
        };
        if counter < 1 || m.get("format").and_then(Value::as_u64) != Some(FORMAT) {
            return Err("Unsupported manifest");
        }
        let push = |by: &str, c: Option<u64>| {
            c.filter(|c| *c >= 1 && is_hex(by, 16) && (by != id || *c <= counter))
        };
        let version = match m.get("syncVersion") {
            None => 2,
            Some(n) if n.as_u64() == Some(3) => 3,
            Some(n)
                if n.as_u64() == Some(MARKER_VERSION)
                    || matches!(n.as_str(), Some("4.1" | PROJECT_VALUES_VERSION)) =>
            {
                MARKER_VERSION
            }
            _ => return Err("Unsupported sync manifest version"),
        };
        let legacy = version == 2;
        let authority = if version == MARKER_VERSION {
            Some(
                m["authority"]
                    .as_str()
                    .filter(|h| is_hex(h, 64))
                    .ok_or("Invalid signed device history reference")?
                    .to_owned(),
            )
        } else {
            None
        };
        let mut a = Accepted {
            project_values: m["syncVersion"].is_string(),
            version,
            authority,
            scopes: if legacy {
                Scopes::default()
            } else {
                serde_json::from_value(m["scopes"].clone()).map_err(|_| "Invalid project scopes")?
            },
            frozen: if legacy {
                BTreeMap::new()
            } else {
                serde_json::from_value(m["frozen"].clone())
                    .map_err(|_| "Invalid migration snapshot")?
            },
            id: id.to_owned(),
            counter,
            hash: sha256_hex(canonical_json(m).as_bytes()),
            pushed_at: str_of(m, "pushedAt").to_owned(),
            seen: BTreeMap::new(),
            files: BTreeMap::new(),
        };
        for (device, c) in seen {
            let c = push(device, c.as_u64()).filter(|_| device != id);
            a.seen.insert(device.clone(), c.ok_or("Invalid manifest")?);
        }
        for (name, e) in files {
            let sound = name.split_once('/').is_some_and(|(d, f)| {
                matches!(d, "records" | "tombstones") && named(f, 64, ".age")
            });
            let digest = str_of(e, "digest");
            let by = str_of(e, "by");
            let c = push(by, e.get("counter").and_then(Value::as_u64));
            match c {
                Some(counter) if sound && is_hex(digest, 64) => {
                    a.files.insert(
                        name.clone(),
                        Entry {
                            project: if legacy {
                                String::new()
                            } else {
                                e["project"]
                                    .as_str()
                                    .filter(|v| is_hex(v, 64))
                                    .ok_or("Invalid project tag")?
                                    .to_owned()
                            },
                            epoch: if legacy {
                                0
                            } else {
                                e["epoch"].as_u64().ok_or("Invalid scope epoch")?
                            },
                            digest: digest.to_owned(),
                            by: by.to_owned(),
                            counter,
                        },
                    );
                }
                _ => return Err("Invalid manifest"),
            }
        }
        Ok(a)
    }

    /// Whether this manifest's device had accepted `device`'s push `counter` when it made it.
    fn saw(&self, device: &str, counter: u64) -> bool {
        if self.id == device {
            self.counter >= counter
        } else {
            self.seen.get(device).is_some_and(|c| *c >= counter)
        }
    }
}

/// What verification found: its problems, every file's entries that no later push replaced,
/// and each device's newest accepted counter.
#[derive(Debug, Default)]
struct Checked {
    batches: BTreeMap<String, approvals::Batch>,
    outbox: Vec<String>,
    project_values: bool,
    authority: Option<Authority>,
    scopes: Scopes,
    frozen: BTreeMap<String, String>,
    /// Verified entry for each actual file, including files we cannot open.
    files: BTreeMap<String, Entry>,
    /// Signed candidates for journaled paths. Never used as merge input.
    originals: BTreeMap<String, Vec<Entry>>,
    /// Our verified manifest already witnesses these exact files and policy.
    current_snapshot: Option<u64>,
    /// Retiring one of these writers here would discard the only verifiable
    /// copy of a file handed to a project this device cannot access.
    needed_writers: BTreeSet<String>,
    problems: Vec<String>,
    latest: BTreeMap<String, u64>,
    /// Devices removed from sync, with the last push of each that its remover had accepted.
    retired: BTreeMap<String, u64>,
}

impl Checked {
    fn require_clean(self) -> Result<Self> {
        if self.problems.is_empty() {
            Ok(self)
        } else {
            Err(SyncError::refusal(&self.problems))
        }
    }

    fn sign(
        &self,
        keys: &Keys,
        counter: u64,
        files: Map<String, Value>,
        record_count: usize,
    ) -> Value {
        // A removed device's last push stays seen, so what it wrote stays superseded.
        let seen: Map<String, Value> = self
            .retired
            .iter()
            .filter(|(_, c)| **c >= 1)
            .chain(self.latest.iter())
            .filter(|(d, _)| **d != keys.machine_id)
            .map(|(d, c)| (d.clone(), json!(c)))
            .collect();
        let pushed_at = now_iso();
        let mut frozen = self.frozen.clone();
        frozen.remove(&keys.machine_id);
        let mut manifest = json!({
            "syncVersion": if self.project_values { json!(PROJECT_VALUES_VERSION) } else { json!(MARKER_VERSION) },
            "authority": self.authority.as_ref().map(Authority::head),
            "scopes": self.scopes,
            "frozen": frozen,
            "format": FORMAT,
            "machineId": keys.machine_id,
            "counter": counter,
            "pushedAt": pushed_at,
            "recordCount": record_count,
            "seen": seen,
            "files": files,
        });
        if !self.outbox.is_empty() {
            manifest["approvals"] = json!(self.outbox);
        }
        json!({ "manifest": manifest, "signature": keys.sign(MANIFEST_CONTEXT, &manifest) })
    }
}

/// A device's removal from sync, signed by a device this one trusts.
#[derive(Clone, Debug)]
struct Revocation {
    label: String,
    by: String,
    by_label: String,
    last_counter: u64,
}

/// What this device last knew the repository held: per record file, the keyed hash of the
/// record it holds; per tombstone file, its deletion time; and per device, the newest manifest
/// seen, so a manifest that goes back is refused.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Index {
    // Omitted on old indexes so their MAC still verifies. A missing
    // optional archive must never look like an empty first installation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    activity_archive_expected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authority: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    confirmed: BTreeSet<String>,
    // Pin an old holder's one permitted re-encryption. A newer manifest
    // cannot reuse that counter to change the contents again.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    relayed: BTreeMap<String, Entry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sync_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Scopes::is_empty")]
    scopes: Scopes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transition: Option<Transition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unverified_pull: Option<control::UnverifiedPull>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    abandoned_heads: Vec<control::AbandonedHead>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    discarded_changes: Vec<control::Discarded>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    acknowledged_delivered: Vec<control::Discarded>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    control_audit: Vec<control::Outcome>,
    format: u64,
    records: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value_bases: Option<vaultos_core::crypto::Sealed>,
    tombstones: BTreeMap<String, String>,
    last_push: Option<LastPush>,
    seen_manifests: BTreeMap<String, Seen>,
    recipients_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac: Option<String>,
}

impl Index {
    fn mac(&self, keys: &Keys) -> Result<String> {
        let mut unsigned = self.clone();
        unsigned.mac = None;
        let v = serde_json::to_value(&unsigned).map_err(|e| SyncError::plain(e.to_string()))?;
        Ok(b64(&hmac_sha256(
            &keys.index_key("mac"),
            canonical_json(&v).as_bytes(),
        )))
    }
}

// ── Plans and results ───────────────────────────────────────────────────────────────────

/// A record as another device pushed it.
#[derive(Clone, Debug)]
pub struct Payload {
    pub reference: String,
    pub project_id: String,
    pub project_name: String,
    pub record: Record,
    pub hash: String,
    pub pushed_by: String,
    pub pushed_at: String,
}

#[derive(Clone, Debug)]
struct RemoteTomb {
    deleted_at: String,
    by: String,
}

struct OpenedFile {
    plain: Zeroizing<Vec<u8>>,
    payload: BoundFile,
}

enum BoundFile {
    Record(Box<Payload>),
    Tombstone(String, RemoteTomb),
}

impl BoundFile {
    /// Pulls and every recipient rotation check the same bindings. In
    /// particular, a signed copy of opaque bytes is not evidence that those
    /// bytes belong to the writer's claimed project or path.
    fn parse(rel: &str, entry: &Entry, p: &Value) -> Result<Self> {
        let reference = str_of(p, "ref").to_owned();
        let name = format!("{}.age", opaque(&reference));
        let format_ok = p.get("format").and_then(Value::as_u64) == Some(FORMAT);
        if let Some(file) = rel.strip_prefix("records/") {
            let binding = || SyncError::plain("Invalid record binding");
            let record = Record::deserialize(&p["record"]).map_err(|_| binding())?;
            let project_id = str_of(p, "projectId").to_owned();
            if !format_ok
                || file != name
                || reference != format!("{project_id}:{}", record.id)
                || project_id == "project"
                || vaultos_core::format::check_id(&project_id).is_err()
                || (!entry.project.is_empty() && entry.project != project_tag(&project_id))
                || record_hash(&record) != str_of(p, "hash")
            {
                return Err(binding());
            }
            check_record(&record)?;
            return Ok(Self::Record(Box::new(Payload {
                reference,
                project_id,
                project_name: str_of(p, "projectName").to_owned(),
                hash: str_of(p, "hash").to_owned(),
                pushed_by: str_of(p, "pushedBy").to_owned(),
                pushed_at: str_of(p, "pushedAt").to_owned(),
                record,
            })));
        }
        let by = str_of(p, "by");
        if !format_ok
            || rel.strip_prefix("tombstones/") != Some(name.as_str())
            || !valid_reference(&reference)
            || (!entry.project.is_empty() && entry.project != scope::tomb_tag(&reference)?)
            || ms(str_of(p, "deletedAt")).is_none()
            || validate::text(by, "tombstone author", 256, true).is_err()
        {
            return Err(SyncError::plain("Invalid tombstone binding"));
        }
        Ok(Self::Tombstone(
            reference,
            RemoteTomb {
                deleted_at: str_of(p, "deletedAt").to_owned(),
                by: by.to_owned(),
            },
        ))
    }
}

/// The repository's records and tombstones by reference, and the files that would not decrypt.
type Decoded = (
    BTreeMap<String, Payload>,
    BTreeMap<String, RemoteTomb>,
    Vec<Value>,
);

/// Kept only while preparing or applying a merge, never sent to a page.
struct Merge {
    keys: Keys,
    checked: Checked,
    remote: BTreeMap<String, Payload>,
    remote_tombs: BTreeMap<String, RemoteTomb>,
    local: BTreeMap<String, SyncRecord>,
    local_tombs: BTreeMap<String, String>,
    disputes: Vec<Dispute>,
    value_choices: BTreeMap<String, (Record, Record)>,
    catalogs: BTreeMap<String, vaultos_core::environments::Catalog>,
    plan: Plan,
}

struct Dispute {
    reference: String,
    /// Present only when two devices independently created the same name.
    local_creation: Option<String>,
    remote_deleted: bool,
    remote_wins: bool,
}

impl Dispute {
    fn local_reference(&self) -> &str {
        self.local_creation.as_deref().unwrap_or(&self.reference)
    }

    fn edits(local_reference: &str, lo: &SyncRecord, rp: &Payload) -> Self {
        let (lrev, rrev) = (lo.record.rev.max(1), rp.record.rev.max(1));
        let lts = ms_or_epoch(&lo.record.updated_at);
        let rts = ms_or_epoch(&rp.record.updated_at);
        // Equal revision and timestamp must break the same way on every
        // device, or accepting the automatic winners never converges.
        let remote_wins = rrev > lrev
            || (rrev == lrev
                && (later(rts, lts) || (rts.is_some() && rts == lts && rp.hash > lo.hash)));
        Self {
            reference: rp.reference.clone(),
            local_creation: (local_reference != rp.reference).then(|| local_reference.to_owned()),
            remote_deleted: false,
            remote_wins,
        }
    }
}

impl Merge {
    fn require_resolved(&self) -> Result<()> {
        if !self.disputes.is_empty() {
            return Err(SyncError {
                conflicts: self.disputes.len(),
                ..SyncError::new(
                    "CONFLICTS_PENDING",
                    "Concurrent changes need review. Use vaultos sync conflicts or review them in Settings → Sync.",
                )
            });
        }
        self.check_names()
    }
}

/// What a pull would change, or changed.
#[derive(Debug, Default)]
pub struct Plan {
    /// Only populated by a verified, applied pull at the fetched Git tip.
    /// Neither the public plan nor status reports expose these messages.
    pub approvals: Option<approvals::Inbox>,
    pub added: Vec<Payload>,
    pub updated: Vec<Payload>,
    pub deleted: Vec<String>,
    pub conflicts: Vec<Value>,
    pub unchanged: usize,
    pub pending_rotation: usize,
    pub unreadable: Vec<Value>,
    pub deleted_projects: Vec<(String, String)>,
    pub activity_warnings: Vec<vaultos_core::activity::Problem>,
}

impl Plan {
    pub fn changes(&self) -> bool {
        !(self.added.is_empty()
            && self.updated.is_empty()
            && self.deleted.is_empty()
            && self.deleted_projects.is_empty())
    }

    /// Counts, as `vaultos sync pull` prints them.
    pub fn summary(&self) -> Value {
        json!({
            "added": self.added.len(),
            "updated": self.updated.len(),
            "deleted": self.deleted.len(),
            "conflicts": self.conflicts,
            "pendingRotation": self.pending_rotation,
            "activityWarnings": self.activity_warnings,
        })
    }

    /// Names, as `vaultos sync plan` prints them. Never values.
    pub fn detail(&self) -> Value {
        let names = |v: &[Payload]| {
            v.iter()
                .map(|x| json!({ "project": x.project_name, "key": x.record.key }))
                .collect::<Vec<_>>()
        };
        json!({
            "added": names(&self.added),
            "updated": names(&self.updated),
            "deleted": self.deleted,
            "deletedProjects": self.deleted_projects.iter().map(|(id, name)| json!({ "id": id, "name": name })).collect::<Vec<_>>(),
            "conflicts": self.conflicts,
            "unreadable": self.unreadable,
            "pendingRotation": self.pending_rotation,
        })
    }
}

/// What a push wrote locally.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Wrote {
    pub written: usize,
    pub unchanged: usize,
    pub removed: usize,
    pub counter: u64,
    pub reencrypted_for_new_recipients: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_warning: Option<String>,
}

/// A push written and committed locally, ready to deliver.
#[derive(Clone, Debug)]
pub struct Staged {
    pub wrote: Wrote,
    fingerprint: String,
    machine_id: String,
    no_git: bool,
    failed: Option<String>,
    commit: Option<git::Commit>,
    nudges: Option<nudge::Targets>,
    control: Option<control::Delivery>,
}

#[derive(Clone, Debug, Default)]
struct Changes {
    own: Vec<String>,
    stray: Vec<String>,
    unrelated: Vec<String>,
}

/// One remote operation per repository at a time: autosync and a manual sync never overlap
/// in one checkout.
fn repo_lock(repo: &Path) -> &'static Mutex<()> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, &'static Mutex<()>>>> = OnceLock::new();
    let mut map = LOCKS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    map.entry(repo.to_owned())
        .or_insert_with(|| Box::leak(Box::new(Mutex::new(()))))
}

/// Where the sync checkout is: `VAULTOS_SYNC_REPO`, or `sync-repository` in the data folder.
/// A relative path would name a different checkout in each process's working directory, so
/// it is refused.
pub fn default_repo(data_dir: &Path) -> Result<PathBuf> {
    match std::env::var_os("VAULTOS_SYNC_REPO").filter(|v| !v.is_empty()) {
        Some(v) if Path::new(&v).is_absolute() => Ok(PathBuf::from(v)),
        Some(_) => Err(SyncError::plain(
            "VAULTOS_SYNC_REPO must be an absolute path",
        )),
        None => Ok(data_dir.join("sync-repository")),
    }
}

// ── The engine ──────────────────────────────────────────────────────────────────────────

/// Sync between this vault and one Git checkout. Local steps take the store; network steps
/// do not, so an owner can serve requests while Git waits on the network.
#[derive(Debug)]
pub struct Sync {
    repo: PathBuf,
    data_dir: PathBuf,
    pub git: GitRepo,
}

impl Sync {
    pub fn new(data_dir: &Path, repo: &Path) -> Sync {
        Sync {
            repo: repo.to_owned(),
            data_dir: data_dir.to_owned(),
            git: GitRepo::new(repo),
        }
    }

    pub fn repo(&self) -> &Path {
        &self.repo
    }

    /// Holds this checkout for one remote operation.
    pub fn hold(&self) -> MutexGuard<'static, ()> {
        repo_lock(&self.repo)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The desktop already holds the store here. Autosync takes the
    /// checkout first and then the store, so waiting here would deadlock.
    pub fn try_hold(&self) -> Result<MutexGuard<'static, ()>> {
        match repo_lock(&self.repo).try_lock() {
            Ok(guard) => Ok(guard),
            Err(std::sync::TryLockError::Poisoned(e)) => Ok(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => Err(SyncError::new(
                "VAULT_BUSY",
                "Another sync round is running. Try again when it finishes",
            )),
        }
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.repo.join(name)
    }

    fn rel(&self, rel: &str) -> PathBuf {
        self.repo.join(rel)
    }

    fn index_path(&self) -> PathBuf {
        self.data_dir.join(INDEX_FILE)
    }

    /// Whether this device can sync: a sync checkout under Git, and keys in the vault.
    pub fn configured(&self, store: &Store) -> bool {
        self.dir(MARKER).exists()
            && self.git.is_repo()
            && store.sync_keys().ok().flatten().is_some()
    }

    fn keys(&self, store: &Store) -> Result<Keys> {
        match store.sync_keys()? {
            Some(v) => Keys::from_value(&v.open()),
            None => Err(SyncError::new(
                "NOT_CONFIGURED",
                "Initialize sync on this device first: vaultos sync init <machine-label>",
            )),
        }
    }

    fn read_index(&self, keys: &Keys) -> Result<Index> {
        let path = self.index_path();
        if regular_file(&path, true, MAX_VAULT_BYTES)?.is_none() {
            return Ok(Index {
                format: FORMAT,
                ..Index::default()
            });
        }
        let invalid = || SyncError::plain("Invalid sync index; restore a trusted backup");
        let idx: Index = serde_json::from_slice(&read_regular(&path, MAX_VAULT_BYTES)?)
            .map_err(|_| invalid())?;
        if idx.format != FORMAT || idx.mac.as_deref() != Some(idx.mac(keys)?.as_str()) {
            return Err(invalid());
        }
        Ok(idx)
    }

    fn write_index(&self, keys: &Keys, idx: &mut Index) -> Result<()> {
        idx.format = FORMAT;
        idx.mac = None;
        idx.mac = Some(idx.mac(keys)?);
        write_json(&self.index_path(), idx)?;
        #[cfg(all(test, debug_assertions))]
        vaultos_core::fs_safe::test_io::step("index_write");
        Ok(())
    }

    /// Creates the repository layout in a new, empty checkout, or checks an existing one.
    pub fn ensure_dirs(&self) -> Result<()> {
        self.ensure_version(MARKER_VERSION)
    }

    fn ensure_version(&self, version: u64) -> Result<()> {
        let marker = self.dir(MARKER);
        if regular_file(&marker, true, 1024)?.is_none() {
            if version != MARKER_VERSION || list_dir(&self.repo).iter().any(|n| n != ".git") {
                return Err(SyncError::plain("Use a new, empty repository for sync"));
            }
            private_mkdir(&self.repo)?;
            atomic_write(
                &marker,
                canonical_json(&json!({ "app": APP, "version": MARKER_VERSION })).as_bytes(),
            )?;
        }
        let m = read_json(&marker, 1024)?;
        if str_of(&m, "app") != APP {
            return Err(SyncError::plain("Not a VaultOS sync repository"));
        }
        match m.get("version").and_then(Value::as_u64) {
            Some(v) if v == version => {}
            Some(2 | 3) => return Err(SyncError::new(
                "UNSUPPORTED_REPOSITORY",
                "Sync formats 2 and 3 require an explicit upgrade. Pause and update all devices, \
                     then run `vaultos sync migrate` on one fully synced device. See docs/SYNC.md",
            )),
            Some(MARKER_VERSION) => {
                return Err(SyncError::new(
                    "UNSUPPORTED_REPOSITORY",
                    "This repository already uses sync format 4",
                ))
            }
            Some(1) => {
                return Err(SyncError::new(
                    "UNSUPPORTED_REPOSITORY",
                    "This sync repository was made by the VaultOS 0.2 preview (sync format 1), \
                     which this version cannot read or write. Start a new, empty repository and \
                     run `vaultos sync init` on each device; see docs/SYNC.md",
                ))
            }
            _ => {
                return Err(SyncError::new(
                    "UNSUPPORTED_REPOSITORY",
                    "This sync repository needs a newer VaultOS",
                ))
            }
        }
        for d in DIRS {
            let dir = self.dir(d);
            private_mkdir(&dir)?;
            if std::fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(SyncError::plain(
                    "Sync directories cannot be symbolic links",
                ));
            }
        }
        Ok(())
    }

    // ── Format 2/3 removal verification, used only during migration ───────────────────

    /// The removals in `revoked/` that a device in `trusted` signed, by removed device.
    fn revocations(&self, trusted: &Map<String, Value>) -> BTreeMap<String, Revocation> {
        let shown = |s: &str, fallback: &str| {
            let s: String = s.chars().filter(|c| !c.is_control()).take(100).collect();
            if s.is_empty() {
                fallback.to_owned()
            } else {
                s
            }
        };
        let mut out = BTreeMap::new();
        for file in list_dir(&self.dir("revoked")) {
            if !named(&file, 16, ".json") {
                continue;
            }
            let Ok(signed) = read_json(&self.dir("revoked").join(&file), MAX_SMALL) else {
                continue;
            };
            let r = signed.get("revocation").cloned().unwrap_or(Value::Null);
            let id = str_of(&r, "machineId");
            let by = str_of(&r, "revokedBy");
            let Some(signer) = trusted.get(by) else {
                continue;
            };
            if file != format!("{id}.json")
                || id == by
                || r.get("format").and_then(Value::as_u64) != Some(FORMAT)
                || !verify_signed(
                    str_of(signer, "signingPublicKey"),
                    REVOCATION_CONTEXT,
                    &r,
                    str_of(&signed, "signature"),
                )
            {
                continue;
            }
            out.insert(
                id.to_owned(),
                Revocation {
                    label: shown(str_of(&r, "label"), id),
                    by: by.to_owned(),
                    by_label: shown(str_of(signer, "label"), by),
                    last_counter: r.get("lastCounter").and_then(Value::as_u64).unwrap_or(0),
                },
            );
        }
        out
    }

    /// Match the public list to the private trust pins before selecting project recipients.
    fn recipients(&self, keys: &Keys, trusted: &Map<String, Value>) -> Result<scope::Recipients> {
        let path = self.dir("recipients.txt");
        if regular_file(&path, true, MAX_SMALL)?.is_none() {
            return Err(SyncError::plain(
                "no recipients.txt. Run: vaultos sync init <machine-label>",
            ));
        }
        let count = trusted.len();
        let approved: BTreeMap<String, String> = trusted
            .iter()
            .map(|(id, v)| (str_of(v, "agePublicKey").to_owned(), id.clone()))
            .collect();
        let text = String::from_utf8_lossy(&read_regular(&path, MAX_SMALL)?).into_owned();
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        let unapproved =
            || SyncError::plain("Unapproved encryption recipient; verify and trust the peer first");
        if approved.len() != count
            || lines.len() != count
            || lines.iter().copied().collect::<BTreeSet<_>>().len() != count
            || lines.iter().any(|l| !approved.contains_key(*l))
        {
            return Err(unapproved());
        }
        if !lines.contains(&keys.age_public().as_str()) {
            return Err(scope_error("This device is missing from recipients.txt"));
        }
        lines
            .iter()
            .map(|l| {
                l.parse::<age::x25519::Recipient>()
                    .map(|r| (approved[*l].clone(), r))
                    .map_err(|_| unapproved())
            })
            .collect()
    }

    fn encrypt(recipients: &[&age::x25519::Recipient], plain: &[u8]) -> Result<Vec<u8>> {
        let fail = |e: &dyn std::fmt::Display| SyncError::plain(format!("cannot encrypt: {e}"));
        let enc =
            age::Encryptor::with_recipients(recipients.iter().map(|r| *r as &dyn age::Recipient))
                .map_err(|e| fail(&e))?;
        let mut out = Vec::new();
        let mut w = enc.wrap_output(&mut out).map_err(|e| fail(&e))?;
        w.write_all(plain).map_err(|e| fail(&e))?;
        w.finish().map_err(|e| fail(&e))?;
        if out.len() as u64 > MAX_SYNC_FILE {
            return Err(SyncError::plain("Encrypted sync file too large"));
        }
        Ok(out)
    }

    /// Decrypt a committed `.age` blob at `merge_base` to restore merge-base
    /// record/tombstone index entries when dropping unpushed local data commits.
    pub(crate) fn decrypt_base_record(
        keys: &Keys,
        bytes: &[u8],
    ) -> Option<(String, Option<project_values::Parts>)> {
        let plain = Zeroizing::new(age::decrypt(&keys.age, bytes).ok()?);
        let mut value: Value = serde_json::from_slice(&plain).ok()?;
        let out = value.get("hash").and_then(Value::as_str).map(|h| {
            let parts = value
                .get("record")
                .and_then(|v| serde_json::from_value::<Record>(v.clone()).ok())
                .filter(|r| r.environment_catalog.is_none())
                .map(|r| project_values::Parts::new(keys, h, &r));
            (keys.keyed(h), parts)
        });
        vaultos_core::secret::scrub_json(&mut value);
        out
    }

    pub(crate) fn decrypt_base_meta(keys: &Keys, rel: &str, bytes: &[u8]) -> Option<String> {
        let plain = Zeroizing::new(age::decrypt(&keys.age, bytes).ok()?);
        let mut value: Value = serde_json::from_slice(&plain).ok()?;
        let out = if rel.starts_with("records/") {
            value
                .get("hash")
                .and_then(Value::as_str)
                .map(|h| keys.keyed(h))
        } else if rel.starts_with("tombstones/") {
            value
                .get("deletedAt")
                .and_then(Value::as_str)
                .map(str::to_owned)
        } else {
            None
        };
        vaultos_core::secret::scrub_json(&mut value);
        out
    }

    fn decrypt(&self, keys: &Keys, rel: &str, entry: &Entry) -> Result<Option<OpenedFile>> {
        let bytes = read_regular(&self.rel(rel), MAX_SYNC_FILE)?;
        if sha256_hex(&bytes) != entry.digest {
            return Err(SyncError::refusal(&["Modified ciphertext".into()]));
        }
        match age::decrypt(&keys.age, &bytes) {
            Ok(bytes) => {
                let plain = Zeroizing::new(bytes);
                let mut value = serde_json::from_slice(&plain)
                    .map_err(|_| SyncError::plain("Invalid sync payload"))?;
                let payload = BoundFile::parse(rel, entry, &value);
                vaultos_core::secret::scrub_json(&mut value);
                Ok(Some(OpenedFile {
                    plain,
                    payload: payload?,
                }))
            }
            // A device awaiting the next re-encryption has no stanza yet.
            Err(age::DecryptError::NoMatchingKeys) => Ok(None),
            Err(_) => Err(SyncError::new(
                "UNREADABLE_RECORDS",
                "Invalid age ciphertext",
            )),
        }
    }

    // ── Verification ────────────────────────────────────────────────────────────────────

    /// Checks every manifest's signature and counter, and that every record and tombstone
    /// file is one a trusted device wrote and no later push replaced or removed. With
    /// `remember`, a clean result records the manifests seen, so none can go back later.
    pub fn verify_manifests(&self, store: &Store, remember: bool) -> Result<Vec<String>> {
        self.ensure_dirs()?;
        Ok(self.check(store, remember, &BTreeSet::new())?.problems)
    }

    /// Only journal recovery may exclude files. A partial result is never
    /// used for a merge. Recheck all restored files before comparing records.
    fn check(&self, store: &Store, remember: bool, excused: &BTreeSet<String>) -> Result<Checked> {
        self.check_version(store, &self.keys(store)?, remember, excused, MARKER_VERSION)
    }

    fn check_version(
        &self,
        store: &Store,
        keys: &Keys,
        remember: bool,
        excused: &BTreeSet<String>,
        version: u64,
    ) -> Result<Checked> {
        let mut idx = if remember {
            self.reconcile_control(keys, control::Intent::Observe)?
        } else {
            self.read_index(keys)?
        };
        if idx.transition.as_ref().is_some_and(|t| t.control.is_none()) {
            return Err(scope_error(
                "Interrupted sync update. Finish with vaultos sync push",
            ));
        }
        let authority = if version == MARKER_VERSION {
            let auth = self.authority(keys)?;
            auth.require_member(keys)?;
            Some(auth)
        } else {
            if keys.group.is_some()
                || idx.authority.is_some()
                || idx.sync_version.is_some_and(|v| v > version)
            {
                return Err(scope_error(
                    "ROLLBACK: this device has already accepted a newer sync format",
                ));
            }
            None
        };
        let trusted = match &authority {
            Some(auth) => auth.trusted(),
            None => store.sync_trust()?,
        };
        let mut problems = Vec::new();
        let retired = if let Some(auth) = &authority {
            for (id, r) in &auth.removed {
                if !idx.confirmed.contains(id) {
                    problems.push(format!(
                        "{} ({id}) was removed from sync on {}. If you did that, confirm it on this device: vaultos sync untrust {id}",
                        r.label, r.by_label
                    ));
                }
            }
            auth.retired.clone()
        } else {
            self.revocations(&trusted)
                .into_iter()
                .map(|(id, r)| {
                    if trusted.contains_key(&id) {
                        problems.push(format!(
                            "Resolve the removal signed by {} before migration",
                            r.by
                        ));
                    }
                    (id, r.last_counter)
                })
                .collect()
        };
        // The public recipient list is redundant. It must agree exactly with
        // the verified device records, including on pull and during migration.
        self.recipients(keys, &trusted)?;
        for (id, pin) in &trusted {
            let machine = read_json(&self.dir("machines").join(format!("{id}.json")), MAX_SMALL)?;
            if identity_entry(&machine) != *pin || machine.get("role").is_some() {
                problems.push("Changed device identity or unsigned role".into());
            }
        }
        let mut accepted: Vec<Accepted> = Vec::new();
        let mut batches = BTreeMap::new();
        let mut present = BTreeSet::new();
        // Sync never reads a file under a name it does not write. If only this checkout has
        // one, this account made it and it is ignored. One that arrived in a commit came from
        // a peer or the remote and is refused like any unsigned change, as is every one when
        // Git cannot say.
        let git = self.git.is_repo();
        let tracked = if git {
            self.git
                .tracked_paths(&["records", "tombstones", "manifests"])
                .ok()
        } else {
            None
        };
        let refused = |name: &str| {
            if !git && folder_temporary(&self.repo, name) {
                return false;
            }
            tracked.as_ref().is_none_or(|t| {
                t.iter()
                    .any(|f| f == name || f.strip_prefix(name).is_some_and(|r| r.starts_with('/')))
            })
        };
        let mut problem = |p: String| {
            if !problems.contains(&p) {
                problems.push(p);
            }
        };
        // A committed .gitignore or .gitattributes, wherever it is, changes which files a
        // checkout gets or their bytes, so a peer's or the remote's one is refused too.
        if self.git.is_repo() {
            match self.git.tracked_paths(&["."]) {
                Ok(all) => {
                    let control: Vec<String> = all.into_iter().filter(|f| git_control(f)).collect();
                    if !control.is_empty() {
                        problem(format!(
                            "Git control files in the sync repository change what it commits; remove them with git rm: {}",
                            quoted(&control)
                        ));
                    }
                }
                Err(_) => problem("Cannot list the sync repository's files".into()),
            }
        }
        for file in list_dir(&self.dir("manifests")) {
            if !named(&file, 16, ".json") {
                if refused(&format!("manifests/{file}")) {
                    problem("Invalid manifest filename".into());
                }
                continue;
            }
            let Ok(signed) = read_json(&self.dir("manifests").join(&file), MAX_MANIFEST) else {
                problem("Invalid manifest".into());
                continue;
            };
            let m = signed.get("manifest").cloned().unwrap_or(Value::Null);
            let id = str_of(&m, "machineId").to_owned();
            present.insert(id.clone());
            let Some(peer) = trusted.get(&id).filter(|_| file == format!("{id}.json")) else {
                problem("Untrusted sync machine".into());
                continue;
            };
            if !verify_signed(
                str_of(peer, "signingPublicKey"),
                manifest_context(&m),
                &m,
                str_of(&signed, "signature"),
            ) {
                problem("BAD SIGNATURE".into());
                continue;
            }
            let a = match Accepted::parse(&id, &m) {
                Ok(a) => a,
                Err(e) => {
                    problem(e.into());
                    continue;
                }
            };
            if let Some(seen) = idx.seen_manifests.get(&id) {
                if a.counter < seen.counter || (a.counter == seen.counter && seen.hash != a.hash) {
                    problem("ROLLBACK or manifest equivocation".into());
                    continue;
                }
            }
            if authority
                .as_ref()
                .is_some_and(|h| a.authority.as_deref() == Some(h.head()))
            {
                if let Some(batch) = approvals::Batch::read(&m, &a) {
                    batches.insert(a.id.clone(), batch);
                }
            }
            accepted.push(a);
        }
        for id in idx.seen_manifests.keys() {
            if !present.contains(id) && !retired.contains_key(id) {
                problem("Previously seen manifest is missing".into());
            }
        }
        let latest: BTreeMap<String, u64> =
            accepted.iter().map(|a| (a.id.clone(), a.counter)).collect();
        // Every push a manifest names must be one this checkout still has: a manifest that
        // saw a newer push of a device than that device's manifest here, or names a device
        // whose manifest is gone, means a manifest was rolled back or removed.
        for a in &accepted {
            let pushes = a
                .seen
                .iter()
                .map(|(d, c)| (d, *c))
                .chain(a.files.values().map(|e| (&e.by, e.counter)));
            for (device, counter) in pushes {
                match latest.get(device) {
                    Some(l) if counter <= *l => {}
                    Some(_) => problem("ROLLBACK or manifest equivocation".into()),
                    // A removed device has no manifest; what it pushed stays superseded by
                    // the manifests that saw it.
                    None if retired.contains_key(device) => {}
                    None => problem("A signed manifest is missing".into()),
                }
            }
        }
        let scopes = if let Some(auth) = &authority {
            auth.verify_snapshots(&accepted, &idx, &mut problem);
            auth.scopes.clone()
        } else {
            scope::verify_legacy(&accepted, &idx, version == 2, &mut problem)
        };
        let frozen = accepted
            .iter()
            .filter(|a| a.version != MARKER_VERSION)
            .map(|a| (a.id.clone(), a.hash.clone()))
            .collect();
        // A file's entry is current unless a manifest that saw the push which wrote it lists
        // the file differently or not at all: that later push replaced or removed it. So an
        // older ciphertext put back from history is refused, even though a manifest made
        // before the change still signs it.
        let mut valid: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
        let mut superseded: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
        for a in &accepted {
            for (name, e) in &a.files {
                // An observer may carry an entry forward. It cannot supersede one
                // by omission, even by claiming to have seen its writer's push.
                let replaced = accepted.iter().any(|b| {
                    b.saw(&e.by, e.counter)
                        && b.files.get(name) != Some(e)
                        && (version == 2
                            || scopes.allows(&e.project, &b.id)
                            || b.files.get(name).is_some_and(|new| {
                                new.by == b.id
                                    && new.project == e.project
                                    && new.epoch > e.epoch
                                    && authority
                                        .as_ref()
                                        .is_some_and(|auth| auth.authorizes(name, new))
                            }))
                });
                let list = if replaced {
                    &mut superseded
                } else {
                    &mut valid
                }
                .entry(name.clone())
                .or_default();
                if !list.contains(e) {
                    list.push(e.clone());
                }
            }
        }
        let listed = |m: &BTreeMap<String, Vec<Entry>>, rel: &str, h: &str| {
            m.get(rel).is_some_and(|v| v.iter().any(|e| e.digest == h))
        };
        let mut files = BTreeMap::new();
        let mut needed_writers = BTreeSet::new();
        for dir in ["records", "tombstones"] {
            for file in list_dir(&self.dir(dir)) {
                let rel = format!("{dir}/{file}");
                if !sync_file(&rel) {
                    if refused(&rel) {
                        problem(format!(
                            "Unexpected file in the sync repository: {}",
                            Value::String(rel)
                        ));
                    }
                    continue;
                }
                if excused.contains(&rel) {
                    continue;
                }
                match file_digest(&self.rel(&rel)) {
                    Ok(h) if listed(&valid, &rel, &h) => {
                        let mut matches = valid[&rel].iter().filter(|e| e.digest == h);
                        if let Some(e) = matches.next() {
                            let rotation = authority
                                .as_ref()
                                .and_then(|auth| auth.rotations.get(&e.project));
                            // A retired writer needs a member's signed copy
                            // and the signed retirement bound. A pending
                            // transfer freezes the old holders' exact entry.
                            let witnessed = accepted.iter().any(|a| {
                                (scopes.allows(&e.project, &a.id)
                                    || rotation.is_some_and(|r| r.needs_holder(&rel, e, &a.id)))
                                    && a.files.get(&rel) == Some(e)
                            });
                            if !witnessed && !scopes.allows(&e.project, &keys.machine_id) {
                                needed_writers.insert(e.by.clone());
                            }
                            let vouched = accepted
                                .iter()
                                .any(|a| a.id == e.by && a.files.get(&rel) == Some(e))
                                || (witnessed
                                    && retired.get(&e.by).is_some_and(|last| e.counter <= *last));
                            if version != 2
                                && (matches.next().is_some()
                                    || e.project.is_empty()
                                    || !authority.as_ref().map_or_else(
                                        || scopes.authorized(e),
                                        |auth| auth.authorizes(&rel, e),
                                    )
                                    || !vouched)
                            {
                                problem("Unauthorized sync writer or stale project scope".into());
                            }
                            if let Some(rotation) = rotation {
                                if rotation.is_relay(&rel, e, &scopes) {
                                    if idx.relayed.get(&rel).is_some_and(|old| {
                                        old.project == e.project && old.epoch == e.epoch && old != e
                                    }) {
                                        problem("Reused final project transfer".into());
                                    }
                                    idx.relayed.insert(rel.clone(), e.clone());
                                }
                            }
                            files.insert(rel, e.clone());
                        }
                    }
                    Ok(h) if listed(&superseded, &rel, &h) => problem(
                        "ROLLBACK: ciphertext that a later push replaced or removed is back".into(),
                    ),
                    Ok(_) => problem("Unsigned or modified ciphertext".into()),
                    Err(_) => problem("Invalid sync file".into()),
                }
            }
        }
        // A push that removes a file lists it no more, which supersedes its entry; a file
        // with a current entry was never removed by a device, so it must be here.
        for (name, entries) in &valid {
            if excused.contains(name)
                && entries
                    .iter()
                    .any(|e| !scopes.allows(&e.project, &keys.machine_id))
            {
                problem("Interrupted push overlaps an excluded project".into());
            }
            if entries.len() > 1 && entries.iter().any(|e| e.epoch != 0) {
                problem("Conflicting entries for a restricted project".into());
            }
            for e in entries {
                if e.epoch != 0
                    && accepted.iter().any(|a| {
                        a.saw(&e.by, e.counter)
                            && a.files.get(name) != Some(e)
                            && !scopes.allows(&e.project, &a.id)
                    })
                {
                    problem("Unauthorized omission of project ciphertext".into());
                }
            }
            if !excused.contains(name) && !self.rel(name).exists() {
                problem("Signed ciphertext is missing".into());
            }
        }
        if problems.is_empty() && remember {
            idx.sync_version = Some(MARKER_VERSION);
            idx.unverified_pull = None;
            idx.relayed
                .retain(|_, e| e.epoch == scopes.epoch(&e.project));
            idx.scopes = scopes.clone();
            idx.authority = authority.as_ref().map(|auth| auth.head().to_owned());
            let mut newly_delivered = Vec::new();
            let mut retired_transition = None;
            if let Some(auth) = &authority {
                idx.promote_superseded_discards(auth)?;
                newly_delivered = idx.mark_delivered_discards(auth);
                if !newly_delivered.is_empty()
                    && idx.transition.as_ref().is_some_and(|t| {
                        t.control.as_ref().is_some_and(|p| p.superseded)
                            && t.control_history()
                                .is_ok_and(|h| auth.contains_head(h.head()))
                    })
                {
                    retired_transition = idx.transition.take();
                }
            }
            for a in &accepted {
                idx.seen_manifests.insert(
                    a.id.clone(),
                    Seen {
                        counter: a.counter,
                        hash: a.hash.clone(),
                        at: a.pushed_at.clone(),
                    },
                );
            }
            self.write_index(keys, &mut idx)?;
            if let Some(old_t) = retired_transition {
                self.cleanup_transition(&old_t);
            }
            if !newly_delivered.is_empty() {
                return Err(control::delivered_error(&newly_delivered, &keys.machine_id));
            }
        } else if problems.is_empty() {
            if let Some(auth) = &authority {
                idx.check_withheld_delivered(auth, &keys.machine_id)?;
            }
        }
        // A change to another device's counter alone must not provoke an
        // endless exchange of acknowledgements. Every *new* snapshot still
        // includes all observed counters, and the index pins them on pull.
        let current_snapshot = accepted
            .iter()
            .find(|a| {
                a.id == keys.machine_id
                    && a.version == MARKER_VERSION
                    && a.authority.as_deref() == authority.as_ref().map(Authority::head)
                    && a.frozen == frozen
                    && a.files == files
            })
            .map(|a| a.counter);
        let originals = excused
            .iter()
            .filter_map(|path| valid.remove_entry(path))
            .collect();
        Ok(Checked {
            originals,
            outbox: batches
                .get(&keys.machine_id)
                .map_or_else(Vec::new, |b| b.messages.clone()),
            batches,
            project_values: accepted.iter().any(|a| a.project_values),
            authority,
            current_snapshot,
            problems,
            files,
            needed_writers,
            scopes,
            frozen,
            latest,
            retired,
        })
    }

    // ── Push ────────────────────────────────────────────────────────────────────────────

    fn sync_files(&self, dir: &str) -> Vec<String> {
        list_dir(&self.dir(dir))
            .into_iter()
            .filter(|f| sync_file(&format!("{dir}/{f}")))
            .collect()
    }

    /// Writes changes and deletions in this device's projects, carries opaque
    /// entries forward unchanged and signs the snapshot. Local only.
    pub fn push_local(&self, store: &Store) -> Result<Wrote> {
        self.write_snapshot(store, None)
    }

    fn write_snapshot(
        &self,
        store: &Store,
        messages: Option<&[approvals::Packet]>,
    ) -> Result<Wrote> {
        let keys = self.keys(store)?;
        self.finish_transition(&keys)?;
        if self.read_index(&keys)?.transition.is_some() {
            return Err(scope_error(
                "Deliver the pending control change with vaultos sync push",
            ));
        }
        self.ensure_dirs()?;
        self.recover_push(store)?;
        // Fetching a review or refusing a pull can leave Git up to date while
        // the vault still has a different edit. Compare the complete signed
        // snapshot before writing even a recipient refresh.
        let checked = self.check(store, true, &BTreeSet::new())?;
        if !checked.problems.is_empty() {
            return Err(SyncError::new(
                "SIGNATURE_INVALID",
                checked.problems.join("; "),
            ));
        }
        #[cfg(test)]
        journal::fault::after("preflight index")?;
        let merge = self.compare(store, checked)?;
        merge.require_resolved()?;
        self.write_push(
            store,
            merge.keys,
            merge.checked,
            merge.local,
            &BTreeSet::new(),
            messages,
        )
    }

    /// A normal push, or just the unsigned files left by an old, non-Git
    /// checkout which predated saved copies of the previous ciphertext.
    fn write_push(
        &self,
        store: &Store,
        keys: Keys,
        mut checked: Checked,
        local: BTreeMap<String, SyncRecord>,
        leftover: &BTreeSet<String>,
        messages: Option<&[approvals::Packet]>,
    ) -> Result<Wrote> {
        let recipients_hash = Some(file_digest(&self.dir("recipients.txt"))?);
        let previous = self.read_index(&keys)?.recipients_hash;
        let changed = previous.is_some() && previous != recipients_hash;
        let rotated = if leftover.is_empty() {
            self.rotate_waiting(&keys, &mut checked, changed)?
        } else {
            0
        };
        if rotated > 0 {
            checked = self.check(store, true, &BTreeSet::new())?.require_clean()?;
        }
        let mut idx = self.read_index(&keys)?;
        // A counter never goes back, even when the index was restored from an older backup
        // or lost: the manifest already in the repository says where this device got to.
        if let Some(messages) = messages {
            checked.outgoing(&keys, messages)?;
        }
        let counter = checked.next_counter(&keys, &idx)?;
        let mut fresh = BTreeMap::new();
        let scopes = &checked.scopes;
        let allowed = |tag: &str| scopes.allows(tag, &keys.machine_id);
        let local: Vec<_> = local
            .into_values()
            .filter(|r| allowed(&project_tag(&r.project_id)))
            .collect();
        checked.project_values |= local.iter().any(|r| {
            let record = &r.record;
            record.environment_catalog.is_some()
                || record.link.is_some()
                || !record.shares.is_empty()
                || !record.overrides.is_empty()
        });
        let auth = checked
            .authority
            .as_ref()
            .ok_or_else(authority::owner_required)?;
        let recipients = self.recipients(&keys, &auth.trusted())?;
        // A recipient refresh changes only the encryption of the remote
        // payload. Keep the local merge baseline so stale copies cannot
        // overwrite a more recent remote edit during that refresh.
        let had: Vec<String> = idx.records.keys().cloned().collect();
        let mut wrote = Wrote {
            written: rotated,
            reencrypted_for_new_recipients: changed,
            ..Wrote::default()
        };
        // Every file this push will write or remove is named in the journal before the
        // first of them changes, and the journal goes once the manifest signs them.
        let mut tombstones = Vec::new();
        for t in store.tombstones()? {
            if allowed(&scope::tomb_tag(&t.reference)?) {
                tombstones.push(t);
            }
        }
        let record_rel = |name: &str| format!("records/{name}.age");
        let tomb_rel = |name: &str| format!("tombstones/{name}.age");
        let record_kept = |idx: &Index, name: &str, keyed: &str| {
            idx.records.get(name).map(String::as_str) == Some(keyed)
                && self.rel(&record_rel(name)).exists()
                && !leftover.contains(&record_rel(name))
        };
        let tomb_kept = |idx: &Index, name: &str, at: &str| {
            idx.tombstones.get(name).map(String::as_str) == Some(at)
                && self.rel(&tomb_rel(name)).exists()
                && !leftover.contains(&tomb_rel(name))
        };
        let names: BTreeSet<String> = local
            .iter()
            .map(|r| opaque(&format!("{}:{}", r.project_id, r.record.id)))
            .collect();
        let tomb_names: BTreeSet<String> =
            tombstones.iter().map(|t| opaque(&t.reference)).collect();
        let stem = |rel: &str, dir: &str| {
            rel.strip_prefix(dir)
                .and_then(|f| f.strip_suffix(".age"))
                .map(str::to_owned)
        };
        let gone: BTreeSet<String> = had
            .into_iter()
            .chain(leftover.iter().filter_map(|rel| stem(rel, "records/")))
            // The index also remembers items held before this device lost
            // access. Never treat an excluded item as a local deletion.
            .filter(|n| {
                !names.contains(n)
                    && checked
                        .files
                        .get(&record_rel(n))
                        .is_none_or(|e| allowed(&e.project))
            })
            .collect();
        let gone_tombs: BTreeSet<String> = leftover
            .iter()
            .filter_map(|rel| stem(rel, "tombstones/"))
            .filter(|n| !tomb_names.contains(n))
            .collect();
        let mut pending = leftover.clone();
        for r in &local {
            let name = opaque(&format!("{}:{}", r.project_id, r.record.id));
            if !record_kept(&idx, &name, &keys.keyed(&r.hash)) {
                pending.insert(record_rel(&name));
            }
        }
        for t in &tombstones {
            let name = opaque(&t.reference);
            if !tomb_kept(&idx, &name, &t.deleted_at) {
                pending.insert(tomb_rel(&name));
            }
        }
        pending.extend(gone.iter().map(|n| record_rel(n)));
        pending.extend(gone_tombs.iter().map(|n| tomb_rel(n)));
        // Even a device inside the default audience can be waiting for a
        // recipient refresh. Never replace an opaque file from a stale vault.
        let mut opaque_files = BTreeSet::new();
        for rel in &pending {
            if let Some(entry) = checked.files.get(rel) {
                if !allowed(&entry.project) || self.decrypt(&keys, rel, entry)?.is_none() {
                    opaque_files.insert(rel.clone());
                }
            }
        }
        pending.retain(|rel| {
            !opaque_files.contains(rel) && (leftover.is_empty() || leftover.contains(rel))
        });
        if self.git.is_repo() && pending.is_empty() && leftover.is_empty() {
            if let Some(current) = checked.current_snapshot.filter(|&current| {
                idx.last_push
                    .as_ref()
                    .is_some_and(|last| last.counter == current)
            }) {
                // Polling an unchanged checkout is not a new data push.
                // A rotation can already have signed the required snapshot.
                if idx.recipients_hash != recipients_hash {
                    idx.recipients_hash = recipients_hash;
                    self.write_index(&keys, &mut idx)?;
                }
                wrote.unchanged = local.len();
                wrote.counter = current;
                return Ok(wrote);
            }
        }
        if !pending.is_empty() && leftover.is_empty() {
            self.begin_push(&keys, &checked, &pending, counter)?;
            #[cfg(test)]
            journal::fault::after("journal")?;
        }
        for r in &local {
            let reference = format!("{}:{}", r.project_id, r.record.id);
            let name = opaque(&reference);
            let file = self.dir("records").join(format!("{name}.age"));
            let keyed = keys.keyed(&r.hash);
            if !pending.contains(&record_rel(&name)) {
                wrote.unchanged += 1;
                continue;
            }
            let payload = json!({
                "format": FORMAT,
                "ref": reference,
                "projectId": r.project_id,
                "projectName": r.project_name,
                "record": r.record,
                "hash": r.hash,
                "pushedBy": keys.machine_id,
                "pushedAt": now_iso(),
            });
            let tag = project_tag(&r.project_id);
            let plain = Zeroizing::new(canonical_json(&payload));
            atomic_write(
                &file,
                &Self::encrypt(&scopes.recipients(&tag, &recipients)?, plain.as_bytes())?,
            )?;
            fresh.insert(format!("records/{name}.age"), tag);
            idx.records.insert(name, keyed);
            #[cfg(test)]
            journal::fault::after("record")?;
            wrote.written += 1;
        }
        for name in gone {
            if !pending.contains(&record_rel(&name)) {
                continue;
            }
            self.remove_ciphertext(&record_rel(&name))?;
            idx.records.remove(&name);
            #[cfg(test)]
            journal::fault::after("remove")?;
            wrote.removed += 1;
        }
        for name in gone_tombs {
            self.remove_ciphertext(&tomb_rel(&name))?;
            idx.tombstones.remove(&name);
            #[cfg(test)]
            journal::fault::after("remove tombstone")?;
        }
        for t in tombstones {
            let name = opaque(&t.reference);
            let file = self.dir("tombstones").join(format!("{name}.age"));
            if !pending.contains(&tomb_rel(&name)) {
                continue;
            }
            let payload = json!({ "format": FORMAT, "ref": t.reference, "deletedAt": t.deleted_at, "by": t.by });
            let tag = scope::tomb_tag(&t.reference)?;
            let plain = Zeroizing::new(canonical_json(&payload));
            atomic_write(
                &file,
                &Self::encrypt(&scopes.recipients(&tag, &recipients)?, plain.as_bytes())?,
            )?;
            fresh.insert(format!("tombstones/{name}.age"), tag);
            idx.tombstones.insert(name, t.deleted_at.clone());
            #[cfg(test)]
            journal::fault::after("tombstone")?;
        }
        // Each file names the push that wrote it: this one, or the earlier push whose
        // ciphertext it still is.
        let mut files = Map::new();
        for dir in ["records", "tombstones"] {
            for f in self.sync_files(dir) {
                let rel = format!("{dir}/{f}");
                let digest = file_digest(&self.rel(&rel))?;
                let entry = if let Some(tag) = fresh.get(&rel) {
                    Entry {
                        project: tag.clone(),
                        epoch: scopes.epoch(tag),
                        digest,
                        by: keys.machine_id.clone(),
                        counter,
                    }
                } else {
                    checked
                        .files
                        .get(&rel)
                        .filter(|e| e.digest == digest)
                        .cloned()
                        .ok_or_else(|| {
                            SyncError::new("SIGNATURE_INVALID", "Unsigned or modified ciphertext")
                        })?
                };
                files.insert(rel, entry.to_json());
            }
        }
        let signed = checked.sign(&keys, counter, files, local.len());
        let pushed_at = str_of(&signed["manifest"], "pushedAt").to_owned();
        if serde_json::to_vec_pretty(&signed).map_or(true, |v| v.len() as u64 >= MAX_MANIFEST) {
            return Err(SyncError::plain("Sync manifest too large"));
        }
        write_json(
            &self
                .dir("manifests")
                .join(format!("{}.json", keys.machine_id)),
            &signed,
        )?;
        #[cfg(test)]
        journal::fault::after("manifest")?;
        idx.seen_manifests.insert(
            keys.machine_id.clone(),
            Seen {
                counter,
                at: pushed_at.clone(),
                hash: sha256_hex(canonical_json(&signed["manifest"]).as_bytes()),
            },
        );
        idx.last_push = Some(LastPush {
            counter,
            at: pushed_at,
        });
        idx.recipients_hash = recipients_hash;
        idx.remember_values(
            &keys,
            local.iter().map(|r| (&r.project_id, &r.hash, &r.record)),
        )?;
        self.write_index(&keys, &mut idx)?;
        #[cfg(test)]
        journal::fault::after("index")?;
        self.clear_journal()?;
        #[cfg(test)]
        journal::fault::after("clear")?;
        wrote.counter = counter;
        if !self.git.is_repo() {
            self.local_activity(store, &keys, &mut wrote);
        }
        Ok(wrote)
    }

    /// The checkout's changes that matter to a push, or None if Git cannot say: sync's own
    /// files, which it commits, and changes it refuses to commit beside. A file sync did not
    /// write in one of its folders, and any file only this checkout has, is left alone.
    fn changes(&self) -> Option<Changes> {
        let changed = self.git.changed_paths().ok()?;
        let tracked = self.git.tracked_paths(&["."]).ok()?;
        // Optional audit paths are committed only by activity_heartbeat
        // after building a signed batch. Never sweep in existing changes.
        let alone = |f: &str| {
            !git_control(f) && (in_sync_dir(f) || f.starts_with("audit/") || !tracked.contains(f))
        };
        Some(Changes {
            own: changed.iter().filter(|f| sync_file(f)).cloned().collect(),
            stray: changed.iter().filter(|f| stray(f)).cloned().collect(),
            unrelated: changed
                .iter()
                .filter(|f| !sync_file(f) && !alone(f))
                .cloned()
                .collect(),
        })
    }

    /// Changed paths that a push still has to commit or that stop it.
    fn unsent(&self) -> Option<Vec<String>> {
        self.changes()
            .map(|c| c.own.into_iter().chain(c.unrelated).collect())
    }

    /// Writes a push and commits it: sync's files by name, then this device's signed
    /// heartbeat. Local only; [`Sync::deliver`] sends it.
    pub fn stage_push(&self, store: &Store, message: Option<&str>) -> Result<Staged> {
        self.stage_with_approvals(store, message, None)
    }

    /// Replacing this device's batch also removes finished requests. With
    /// no change, push_local's idle-snapshot optimization still applies.
    pub fn stage_with_approvals(
        &self,
        store: &Store,
        message: Option<&str>,
        messages: Option<&[approvals::Packet]>,
    ) -> Result<Staged> {
        self.stage_round(store, message, messages, true)
    }

    /// A timer round flushes activity only alongside a refreshed heartbeat.
    pub fn stage_poll(&self, store: &Store, message: Option<&str>) -> Result<Staged> {
        self.stage_round(store, message, None, false)
    }

    pub fn stage_round(
        &self,
        store: &Store,
        message: Option<&str>,
        messages: Option<&[approvals::Packet]>,
        manual: bool,
    ) -> Result<Staged> {
        if let Some(staged) = self.prepare_control(store, message)? {
            return Ok(staged);
        }
        let keys = self.keys(store)?;
        let idx = self.read_index(&keys)?;
        if idx.has_unacknowledged_delivery() {
            return Err(control::unacknowledged_delivery_error(
                &idx,
                &keys.machine_id,
            ));
        }
        if self.git.is_repo()
            && (!idx.acknowledged_delivered.is_empty()
                || !idx.discarded_changes.is_empty()
                || !idx.abandoned_heads.is_empty())
        {
            if let Some(remote_head) = self.git.remote_head() {
                if self.git.head().as_deref() != Some(remote_head.as_str()) {
                    if let (Ok(local_auth), Ok(remote_auth)) =
                        (self.read_history(), self.read_remote_history())
                    {
                        let hidden_unwanted = idx
                            .acknowledged_delivered
                            .iter()
                            .chain(&idx.discarded_changes)
                            .flat_map(|d| d.heads.iter())
                            .chain(&idx.abandoned_heads)
                            .any(|h| {
                                local_auth.contains_head(&h.head)
                                    && !remote_auth.contains_head(&h.head)
                            });
                        if hidden_unwanted {
                            return Err(SyncError::new(
                                "CONTROL_DELIVERED",
                                "Local checkout contains an unwanted access change that the remote hid; refusing to republish it. Run vaultos sync cancel to abandon it.",
                            ));
                        }
                    }
                }
            }
        }
        let wrote = self.write_snapshot(store, messages)?;
        self.commit_round(store, message, wrote, manual)
    }

    fn commit_push(&self, store: &Store, message: Option<&str>, wrote: Wrote) -> Result<Staged> {
        self.commit_round(store, message, wrote, true)
    }

    fn commit_round(
        &self,
        store: &Store,
        message: Option<&str>,
        wrote: Wrote,
        manual: bool,
    ) -> Result<Staged> {
        let keys = self.keys(store)?;
        let mut staged = Staged {
            fingerprint: store.content_fingerprint()?,
            machine_id: keys.machine_id.clone(),
            no_git: !self.git.is_repo(),
            failed: None,
            commit: None,
            nudges: None,
            control: None,
            wrote,
        };
        if staged.no_git {
            return Ok(staged);
        }
        self.recover_activity(&keys);
        let msg = message.map_or_else(
            || {
                format!(
                    "vault sync: {} record(s) from {}",
                    staged.wrote.written, keys.machine_id
                )
            },
            str::to_owned,
        );
        let changes = self.changes().ok_or_else(|| {
            SyncError::plain("Cannot list the sync repository's changes; refusing to commit")
        })?;
        if !changes.unrelated.is_empty() {
            return Err(SyncError::plain(format!(
                "Sync repository contains unrelated changes; refusing to commit: {}",
                quoted(&changes.unrelated)
            )));
        }
        // An ignore rule outside the checkout (.git/info/exclude, a global excludes file)
        // hides a file sync wrote from `git status`. Committed without it, this device's
        // manifest would sign a file no peer receives, and every peer would refuse.
        let mut roots: Vec<&str> = DIRS.to_vec();
        roots.extend(["recipients.txt", MARKER, AUTHORITY]);
        let ignored = self.git.ignored_paths(&roots).map_err(|e| {
            SyncError::plain(format!("cannot list the sync repository's files: {e}"))
        })?;
        let hidden: Vec<String> = ignored.into_iter().filter(|f| sync_file(f)).collect();
        if !hidden.is_empty() {
            return Err(SyncError::plain(format!(
                "Git ignores files sync wrote; refusing to commit: {}",
                quoted(&hidden)
            )));
        }
        // Sync's own files by name, never whole folders. A stray file Git already tracks is
        // taken out of the repository instead; the local copy stays, untracked and ignored.
        let tracked = self.git.tracked_paths(&DIRS).map_err(|e| {
            SyncError::plain(format!("cannot list the sync repository's files: {e}"))
        })?;
        let untrack: Vec<String> = changes
            .stray
            .iter()
            .cloned()
            .chain(tracked)
            .filter(|f| stray(f))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let heartbeat = format!("peers/{}.json", keys.machine_id);
        let own: Vec<String> = changes
            .own
            .into_iter()
            .filter(|f| *f != heartbeat)
            .collect();
        let commit = self.git.commit_paths(&own, &msg, &untrack);
        #[cfg(test)]
        journal::fault::after("commit")?;
        let refreshed = self.refresh_heartbeat(store)?;
        #[cfg(test)]
        journal::fault::after("heartbeat")?;
        let beat = self.activity_heartbeat(
            store,
            &keys,
            if commit.ok {
                refreshed
            } else {
                activity::Refresh::Idle
            },
            commit.ok && manual,
            &mut staged.wrote,
        );
        #[cfg(test)]
        journal::fault::after("heartbeat commit")?;
        // The next round commits whatever a failed commit left (commit_leftovers), so a
        // failed commit is worth retrying rather than a reason to stop.
        staged.failed = if !commit.ok {
            Some(commit.error.clone())
        } else if !beat.ok {
            Some(format!("could not commit the sync receipt: {}", beat.error))
        } else {
            None
        };
        if self.git.head() != self.git.remote_head() {
            staged.nudges = nudge::Targets::verified(self, store);
        }
        staged.commit = Some(if beat.committed { beat } else { commit });
        Ok(staged)
    }

    fn receipt(&self, fingerprint: Option<&str>, counter: u64, machine_id: &str) -> Value {
        let repo = self.git.is_repo();
        let div = if repo {
            self.git.divergence().ok()
        } else {
            None
        };
        json!({
            "sourceFingerprint": fingerprint,
            "manifestCounter": counter,
            "machineId": machine_id,
            "sourceCommit": if repo { self.git.head() } else { None },
            "remoteCommit": if repo { self.git.remote_head() } else { None },
            "ahead": div.map(|d| d.ahead),
            "behind": div.map(|d| d.behind),
            "uncommitted": if repo { self.unsent().map(|u| u.len()) } else { None },
        })
    }

    /// Sends a staged push: no store needed while Git waits on the network.
    pub fn deliver(&self, staged: &Staged) -> Value {
        let mut out = serde_json::to_value(&staged.wrote).unwrap_or_else(|_| json!({}));
        let receipt = |s: &Sync| {
            s.receipt(
                Some(&staged.fingerprint),
                staged.wrote.counter,
                &staged.machine_id,
            )
        };
        let mut set = |pairs: Vec<(&str, Value)>| {
            if let Value::Object(m) = &mut out {
                for (k, v) in pairs {
                    m.insert(k.into(), v);
                }
            }
        };
        if staged.no_git {
            set(vec![
                ("transport", json!("none")),
                ("delivered", json!(false)),
                (
                    "warning",
                    json!(format!(
                        "{} is not a git repo, so nothing left this machine",
                        self.repo.display()
                    )),
                ),
                ("receipt", receipt(self)),
            ]);
            return out;
        }
        if let Some(e) = &staged.failed {
            set(vec![
                ("transport", json!("commit-failed")),
                ("code", json!("COMMIT_FAILED")),
                ("delivered", json!(false)),
                ("error", json!(e)),
                ("receipt", receipt(self)),
            ]);
            return out;
        }
        let commit = staged.commit.as_ref();
        let committed = commit.is_some_and(|c| c.committed);
        let pushed = match &staged.control {
            Some(control) => control.deliver(self),
            None => self.git.push(),
        };
        if staged.control.is_some() {
            let discarded = pushed.code == "REMOTE_CHANGED";
            set(vec![
                ("pending", json!(!pushed.ok && !discarded)),
                ("discarded", json!(discarded)),
            ]);
        }
        if !pushed.ok {
            set(vec![
                ("transport", json!("push-failed")),
                ("delivered", json!(false)),
                ("code", json!(pushed.code)),
                ("error", json!(pushed.error)),
                ("committed", json!(committed)),
                ("sourceCommit", json!(commit.and_then(|c| c.sha.clone()))),
                ("receipt", receipt(self)),
            ]);
            return out;
        }
        if let Some(nudges) = &staged.nudges {
            nudges.send();
        }
        let head = self.git.head();
        set(vec![
            ("transport", json!("ok")),
            ("delivered", json!(true)),
            ("committed", json!(committed)),
            ("sourceCommit", json!(head)),
            ("remoteCommit", json!(pushed.remote_sha)),
            ("rebased", json!(head != commit.and_then(|c| c.sha.clone()))),
            ("receipt", receipt(self)),
        ]);
        out
    }

    /// Writes, commits and sends a push, holding the store throughout (the CLI's way).
    pub fn push_remote(&self, store: &mut Store, message: Option<&str>) -> Result<Value> {
        let _held = self.try_hold()?;
        self.push_and_audit(store, message)
    }

    /// Also used after a guided merge, which already holds the sync lock.
    fn push_and_audit(&self, store: &mut Store, message: Option<&str>) -> Result<Value> {
        let mut result = self.push_remote_locked(store, message);
        self.flush_control_audit(store)?;
        if let Ok(out) = &mut result {
            let discarded = self.discarded_changes(store)?;
            if !discarded.is_empty() {
                out["discardedChanges"] = json!(discarded);
            }
        }
        result
    }

    fn push_remote_locked(&self, store: &Store, message: Option<&str>) -> Result<Value> {
        let keys = self.keys(store)?;
        // A manual push must not stage new files for a stale audience.
        // Autosync already fetches and verifies immediately before staging.
        if self.git.is_repo() && self.git.remote_head().is_some() {
            self.recover_activity(&keys);
            let fetched = self.git.fetch();
            if !fetched.ok {
                if self.read_index(&keys)?.control_pending() {
                    return Ok(json!({"delivered":false, "pending":true,
                        "code":"REMOTE_UNREACHABLE", "error":fetched.error}));
                }
                return Err(SyncError::new("REMOTE_UNREACHABLE", fetched.error));
            }
            self.rewind_unverified_pull(store)?;
            self.reconcile_control(&keys, control::Intent::Publish)?;
            if !self.git.divergence().is_ok_and(|d| d.behind == 0) {
                return Err(SyncError::new(
                    "BEHIND_REMOTE",
                    "Pull and verify the latest sync state before pushing",
                ));
            }
        }
        self.finish_transition(&keys)?;
        let auth = self.authority(&keys)?;
        if !auth.devices.contains_key(&keys.machine_id)
            && !auth.retired.contains_key(&keys.machine_id)
        {
            return self.publish_request(store, &keys);
        }
        let staged = self.stage_push(store, message)?;
        Ok(self.deliver(&staged))
    }

    // ── Pull ────────────────────────────────────────────────────────────────────────────

    /// A round that stops between writing its files and committing them (a failed commit, a
    /// crash) leaves them in the working tree, and Git will not rebase onto a peer's commits
    /// until they are committed. They are this device's own output, so the next round commits
    /// them before it fetches, if they verify and nothing else changed.
    pub fn commit_leftovers(&self, store: &Store) -> Result<()> {
        if self.git.is_repo() {
            if let Ok(keys) = self.keys(store) {
                self.recover_activity(&keys);
            }
        }
        // Only the authenticated index can hold a pending migration or rotation.
        // A fresh checkout must be able to fetch before it needs device keys.
        if regular_file(&self.index_path(), true, MAX_VAULT_BYTES)?.is_some() {
            self.finish_transition(&self.keys(store)?)?;
        }
        self.recover_push(store)?;
        if !self.git.is_repo() {
            return Ok(());
        }
        let Some(changes) = self.changes() else {
            return Ok(());
        };
        if !changes.unrelated.is_empty() || changes.own.is_empty() {
            return Ok(());
        }
        let keys = self.keys(store)?;
        let trusted = self.authority(&keys)?.trusted();
        let id = keys.machine_id;
        // This device's own output: its manifest, heartbeat and ciphertext, and what removing
        // a device leaves (the recipient list, the signed removal, and the files of a device
        // that is no longer trusted, deleted).
        let own = |f: &str| {
            f == MARKER
                || f == AUTHORITY
                || f == format!("manifests/{id}.json")
                || f == format!("peers/{id}.json")
                || f == "recipients.txt"
                || f.split_once('/').is_some_and(|(d, n)| match d {
                    "records" | "tombstones" => named(n, 64, ".age"),
                    "revoked" => named(n, 16, ".json"),
                    "machines" | "manifests" | "peers" => {
                        named(n, 16, ".json")
                            && !trusted.contains_key(&n[..16])
                            && !self.rel(f).exists()
                    }
                    _ => false,
                })
        };
        if !changes.own.iter().all(|f| own(f)) {
            return Ok(());
        }
        // Checked, not remembered: if this round then halts and a human drops the commit,
        // the older manifest must not read as a rollback.
        let problems = self.verify_manifests(store, false)?;
        if !problems.is_empty() {
            return Err(SyncError::refusal(&problems));
        }
        let c = self.git.commit_paths(
            &changes.own,
            &format!(
                "vault sync: {} file(s) left uncommitted by an earlier round from {id}",
                changes.own.len()
            ),
            &[],
        );
        if !c.ok {
            return Err(SyncError::new(
                "COMMIT_FAILED",
                format!("cannot commit what an earlier round left: {}", c.error),
            ));
        }
        Ok(())
    }

    fn remote_result(r: git::Remote) -> Result<bool> {
        if !r.ok {
            return Err(SyncError::new(
                if r.code.is_empty() {
                    "REMOTE_UNREACHABLE"
                } else {
                    r.code
                },
                format!("cannot update the sync repo: {}", r.error),
            ));
        }
        Ok(r.changed)
    }

    /// Fetches remote tracking refs without moving `HEAD` or touching the
    /// working tree. Network only; returns whether the remote tip changed.
    pub fn fetch(&self) -> Result<bool> {
        let before = self.git.remote_head();
        self.fetch_refs()?;
        Ok(self.git.remote_head() != before)
    }

    /// Fetches remote tracking refs without changing `HEAD` or the working tree.
    pub fn fetch_refs(&self) -> Result<()> {
        Self::remote_result(self.git.fetch_branch()).map(|_| ())
    }

    /// Fast-forwards or rebases onto the already-fetched remote tracking branch.
    pub fn merge_fetched(&self) -> Result<bool> {
        Self::remote_result(self.git.merge_fetched())
    }

    fn decode(&self, keys: &Keys, checked: &Checked) -> Result<Decoded> {
        let mut remote = BTreeMap::new();
        let mut tombs = BTreeMap::new();
        let mut unreadable = Vec::new();
        for (rel, entry) in &checked.files {
            if !checked.scopes.allows(&entry.project, &keys.machine_id) {
                continue;
            }
            let Some(opened) = self.decrypt(keys, rel, entry)? else {
                if entry.project.is_empty() {
                    unreadable.push(
                        json!({"file": rel, "error": "No matching recipient during migration"}),
                    );
                }
                continue;
            };
            match opened.payload {
                BoundFile::Record(record) => {
                    remote.insert(record.reference.clone(), *record);
                }
                BoundFile::Tombstone(reference, tomb) => {
                    tombs.insert(reference, tomb);
                }
            }
        }
        Ok((remote, tombs, unreadable))
    }

    /// The merge against the repository as it is in the checkout. Without `apply`, only the
    /// plan. With it, conflicts stop the merge unless `accept_conflicts`, and the vault is
    /// backed up before anything changes, in one save.
    pub fn pull(&self, store: &mut Store, apply: bool, accept_conflicts: bool) -> Result<Plan> {
        let mut merge = self.prepare_merge(store, apply)?;
        if !apply {
            return Ok(merge.plan);
        }
        let reviewed = if accept_conflicts && !merge.disputes.is_empty() {
            Some(merge.accept_winners()?)
        } else {
            merge.require_resolved()?;
            None
        };
        // Only deliver approvals after a verified pull at the advertised tip.
        // Status, preview, push preflights and ahead checkouts carry no inbox.
        if self
            .git
            .head()
            .is_some_and(|head| Some(head) == self.git.remote_head())
        {
            merge.plan.approvals = Some(merge.checked.inbox(&merge.keys));
        }
        self.apply_merge(store, merge, reviewed)
    }

    /// The verified three-way comparison shared by automatic pulls, the old
    /// accept-conflicts command and guided review.
    fn prepare_merge(&self, store: &mut Store, remember: bool) -> Result<Merge> {
        self.ensure_dirs()?;
        if remember {
            self.recover_push(store)?;
        }
        let checked = self.check(store, remember, &BTreeSet::new());
        if remember {
            self.flush_control_audit(store)?;
        }
        self.compare(store, checked?)
    }

    /// Use the same verified three-way comparison for pulls and push staging.
    fn compare(&self, store: &Store, checked: Checked) -> Result<Merge> {
        if !checked.problems.is_empty() {
            return Err(SyncError::refusal(&checked.problems));
        }
        let keys = self.keys(store)?;
        let (remote, remote_tombs, unreadable) = self.decode(&keys, &checked)?;
        let local: BTreeMap<String, SyncRecord> = store
            .sync_records()?
            .into_iter()
            .map(|r| (format!("{}:{}", r.project_id, r.record.id), r))
            .collect();
        let local_tombs: BTreeMap<String, String> = store
            .tombstones()?
            .iter()
            .map(|t| (t.reference.clone(), t.deleted_at.clone()))
            .collect();
        // What this device last knew the repository held, per record: the merge base.
        let index = self.read_index(&keys)?;
        let mut values = project_values::Merge::new(&keys, &index, &local, &remote)?;
        let base = &index.records;
        let base_is =
            |reference: &str, hash: &str| base.get(&opaque(reference)) == Some(&keys.keyed(hash));
        let mut plan = Plan {
            unreadable,
            pending_rotation: checked
                .files
                .values()
                .filter(|e| e.epoch != checked.scopes.epoch(&e.project))
                .count(),
            ..Plan::default()
        };
        let mut disputes = Vec::new();
        for (reference, rp) in &remote {
            let Some(lo) = local.get(reference) else {
                // A deletion yields only to a later edit. A device that had not seen the
                // deletion can push the old record again (a new recipient, a lost file), with
                // a new push time but the same edit time, and it must stay deleted.
                let edited = ms_or_epoch(&rp.record.updated_at);
                let deleted_here = local_tombs
                    .get(reference)
                    .is_some_and(|d| later(ms(d), edited));
                let deleted_there = remote_tombs
                    .get(reference)
                    .is_some_and(|t| later(ms(&t.deleted_at), edited));
                // A local permanent deletion and a new edit of the same
                // shared base require a decision too. An old re-push, or a
                // re-creation after an already published deletion, does not.
                if local_tombs.contains_key(reference)
                    && !deleted_there
                    && base.contains_key(&opaque(reference))
                    && !base_is(reference, &rp.hash)
                {
                    disputes.push(Dispute {
                        reference: reference.clone(),
                        local_creation: None,
                        remote_deleted: false,
                        remote_wins: !deleted_here,
                    });
                }
                if !(deleted_here || deleted_there) {
                    plan.added.push(rp.clone());
                }
                continue;
            };
            if lo.hash == rp.hash {
                plan.unchanged += 1;
                continue;
            }
            // An effective remote deletion is handled in the tombstone
            // pass below, even if a stale copy of its record still exists.
            if remote_tombs
                .get(reference)
                .is_some_and(|t| later(ms(&t.deleted_at), ms_or_epoch(&rp.record.updated_at)))
            {
                continue;
            }
            let lrev = lo.record.rev.max(1);
            let rrev = rp.record.rev.max(1);
            // Three-way check against the merge base: a record changed on one side only since
            // the last sync is an ordinary update, not a conflict. The revision must agree
            // too, so a damaged index can never let an older copy replace a newer local edit.
            if base_is(reference, &lo.hash) && rrev > lrev {
                plan.updated.push(rp.clone());
                continue;
            }
            if base_is(reference, &rp.hash) && lrev > rrev {
                plan.unchanged += 1;
                continue;
            }
            let dispute = Dispute::edits(reference, lo, rp);
            if values.concurrent(store, lo, rp, dispute.remote_wins, &mut plan)? {
                continue;
            }
            if dispute.remote_wins {
                plan.updated.push(rp.clone());
            }
            disputes.push(dispute);
        }
        for (reference, t) in &remote_tombs {
            let Some(lo) = local.get(reference) else {
                continue;
            };
            let edited_there = remote
                .get(reference)
                .is_some_and(|rp| !later(ms(&t.deleted_at), ms_or_epoch(&rp.record.updated_at)));
            if edited_there {
                continue;
            }
            let remote_wins = later(ms(&t.deleted_at), ms_or_epoch(&lo.record.updated_at));
            if base.contains_key(&opaque(reference)) && !base_is(reference, &lo.hash) {
                disputes.push(Dispute {
                    reference: reference.clone(),
                    local_creation: None,
                    remote_deleted: true,
                    remote_wins,
                });
            }
            if remote_wins {
                plan.deleted.push(reference.clone());
            }
        }
        values.reconcile(&local, &remote, &mut plan)?;
        // Two new IDs can occupy the same project/key. Only pair items
        // absent on the other side and without a shared base or deletion.
        // A rename or a concurrent edit of an existing ID is handled above.
        if !plan.added.is_empty() {
            let mut new_here: BTreeMap<_, _> = local
                .iter()
                .filter(|(reference, _)| {
                    !remote.contains_key(*reference)
                        && !remote_tombs.contains_key(*reference)
                        && !local_tombs.contains_key(*reference)
                        && !base.contains_key(&opaque(reference))
                })
                .map(|(reference, lo)| ((&lo.project_id, &lo.record.key), (reference, lo)))
                .collect();
            for rp in &plan.added {
                if local_tombs.contains_key(&rp.reference)
                    || remote_tombs.contains_key(&rp.reference)
                    || base.contains_key(&opaque(&rp.reference))
                {
                    continue;
                }
                if let Some((reference, lo)) = new_here.remove(&(&rp.project_id, &rp.record.key)) {
                    disputes.push(Dispute::edits(reference, lo, rp));
                }
            }
        }
        // One review per item, even if multiple value slots are disputed.
        // The plan retains the individual environment and removal details.
        for reference in values.choices.keys() {
            if disputes.iter().any(|d| d.reference == *reference) {
                continue;
            }
            let details = plan
                .conflicts
                .iter()
                .find(|row| row["ref"] == *reference)
                .ok_or_else(|| SyncError::plain("Missing value conflict"))?;
            disputes.push(Dispute {
                reference: reference.clone(),
                local_creation: None,
                remote_deleted: false,
                remote_wins: details["resolution"] == "remote",
            });
        }
        let value_choices = values.choices;
        let catalogs = values.catalogs;
        for dispute in &disputes {
            let reference = &dispute.reference;
            if value_choices.contains_key(reference) {
                continue;
            }
            let lo = local.get(dispute.local_reference());
            let rp = remote.get(reference).filter(|_| !dispute.remote_deleted);
            plan.conflicts.push(json!({
                "ref": reference,
                "key": lo.map(|l| &l.record.key).or_else(|| rp.map(|r| &r.record.key)),
                "project": lo.map(|l| &l.project_name).or_else(|| rp.map(|r| &r.project_name)),
                "localRev": lo.map(|l| l.record.rev),
                "remoteRev": rp.map(|r| r.record.rev),
                "localUpdatedAt": lo.map(|l| &l.record.updated_at).or_else(|| local_tombs.get(reference)),
                "remoteUpdatedAt": rp.map(|r| &r.record.updated_at).or_else(|| remote_tombs.get(reference).map(|t| &t.deleted_at)),
                "resolution": if dispute.remote_wins { "remote" } else { "local" },
            }));
        }
        let project_tombs: Vec<String> = remote_tombs
            .keys()
            .filter_map(|r| r.strip_prefix("project:").map(str::to_owned))
            .collect();
        // Projects deleted elsewhere that would be empty here once the merge is done.
        let mut doomed = Vec::new();
        for p in store.list_projects()? {
            if !project_tombs.contains(&p.id) {
                continue;
            }
            let incoming = plan
                .added
                .iter()
                .chain(&plan.updated)
                .any(|x| x.project_id == p.id);
            let live = local
                .keys()
                .filter(|r| r.split_once(':').is_some_and(|(pid, _)| pid == p.id))
                .any(|r| !plan.deleted.contains(r));
            if !incoming && !live {
                doomed.push((p.id.clone(), p.name.clone()));
            }
        }
        plan.deleted_projects = doomed;
        Ok(Merge {
            keys,
            checked,
            remote,
            remote_tombs,
            local,
            local_tombs,
            disputes,
            value_choices,
            catalogs,
            plan,
        })
    }

    fn apply_merge(
        &self,
        store: &mut Store,
        merge: Merge,
        reviewed: Option<SyncRecovery>,
    ) -> Result<Plan> {
        let Merge {
            keys,
            remote,
            remote_tombs,
            mut plan,
            disputes,
            checked,
            ..
        } = merge;
        if !plan.unreadable.is_empty() {
            let files: Vec<String> = plan
                .unreadable
                .iter()
                .map(|u| str_of(u, "file").to_owned())
                .collect();
            return Err(SyncError::new(
                "UNREADABLE_RECORDS",
                format!(
                    "{} record file(s) in the sync repo could not be decrypted: {}",
                    files.len(),
                    files.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
                ),
            ));
        }
        let mut excluded: Vec<_> = store
            .list_projects()?
            .into_iter()
            .filter(|p| !checked.scopes.allows(&project_tag(&p.id), &keys.machine_id))
            .map(|p| p.id)
            .collect();
        excluded.sort();
        // Optional receipt failures never veto or change a secret merge.
        if let Some(auth) = &checked.authority {
            plan.activity_warnings = self.receive_activity(&keys, auth);
        }
        if store.audit_problem().is_some() {
            plan.activity_warnings
                .push(vaultos_core::activity::Problem::new(
                    1,
                    "This device could not verify its local audit log. Check Activity",
                ));
        }
        let resolved = if reviewed.is_some() {
            &disputes[..]
        } else {
            &[]
        };
        if excluded == store.excluded_link_projects()? && !plan.changes() {
            self.mark_merged(store, &keys, &remote, &plan, resolved)?;
            return Ok(plan);
        }
        self.backup()?;
        let changes = SyncChanges {
            upsert: plan
                .added
                .iter()
                .chain(&plan.updated)
                .map(|p| SyncRecord {
                    project_id: p.project_id.clone(),
                    project_name: p.project_name.clone(),
                    record: p.record.clone(),
                    hash: p.hash.clone(),
                })
                .collect(),
            delete: plan
                .deleted
                .iter()
                .map(|r| {
                    (
                        r.clone(),
                        remote_tombs
                            .get(r)
                            .map_or_else(|| "sync".to_owned(), |t| t.by.clone()),
                    )
                })
                .collect(),
            delete_projects: remote_tombs
                .keys()
                .filter_map(|r| r.strip_prefix("project:").map(str::to_owned))
                .collect(),
            excluded_link_projects: Some(excluded),
        };
        plan.deleted_projects = match reviewed {
            Some(recovery) => store.apply_reviewed_sync(&changes, &recovery)?,
            None => store.apply_sync(&changes)?,
        };
        self.mark_merged(store, &keys, &remote, &plan, resolved)?;
        Ok(plan)
    }

    /// The index describes the last known repository version. A differing
    /// local edit must stay publishable, and a second pull before that push
    /// still needs the same shared base to recognize a one-sided edit.
    fn mark_merged(
        &self,
        store: &Store,
        keys: &Keys,
        remote: &BTreeMap<String, Payload>,
        plan: &Plan,
        resolved: &[Dispute],
    ) -> Result<()> {
        let mut idx = self.read_index(keys)?;
        // A newly paired owner can approve the next device before its
        // first push. Remember the audience of the files it just merged.
        if idx.recipients_hash.is_none() {
            idx.recipients_hash = Some(file_digest(&self.dir("recipients.txt"))?);
        }
        let merged: BTreeMap<_, _> = store
            .sync_records()?
            .into_iter()
            .map(|r| {
                (
                    format!("{}:{}", r.project_id, r.record.id),
                    (r.hash, r.record.rev),
                )
            })
            .collect();
        for (reference, rp) in remote {
            let Some((hash, rev)) = merged.get(reference) else {
                continue;
            };
            let name = opaque(reference);
            let remote_hash = keys.keyed(&rp.hash);
            if *hash == rp.hash || *rev > rp.record.rev {
                idx.records.insert(name, remote_hash);
            } else if idx.records.get(&name) != Some(&remote_hash) {
                idx.records.remove(&name);
            }
        }
        for reference in merged
            .keys()
            .filter(|r| !remote.contains_key(*r))
            .chain(&plan.deleted)
        {
            idx.records.remove(&opaque(reference));
        }
        // An accepted decision makes a new local revision on top of the
        // reviewed remote version. Retain that base until the next signed
        // push, including when the decision removes a remote record.
        for d in resolved {
            if d.remote_deleted && merged.contains_key(&d.reference) {
                // The remote base was a tombstone, even if an older record
                // file is still present alongside it.
                idx.records.remove(&opaque(&d.reference));
            } else if let Some(r) = remote.get(&d.reference) {
                idx.records
                    .insert(opaque(&d.reference), keys.keyed(&r.hash));
            }
        }
        idx.remember_values(
            keys,
            remote.values().map(|r| (&r.project_id, &r.hash, &r.record)),
        )?;
        self.write_index(keys, &mut idx)
    }

    fn backup(&self) -> Result<()> {
        let dir = self.data_dir.join("backups");
        private_mkdir(&dir)?;
        let bytes = read_regular(&self.data_dir.join(VAULT_FILE), MAX_VAULT_BYTES)?;
        atomic_write(
            &dir.join(format!("{}-{}.enc", now_ms(), hex(&random_array::<8>()))),
            &bytes,
        )?;
        prune_backups(&dir, now_ms());
        Ok(())
    }

    /// Fetches, then merges, holding the store throughout (the CLI's way).
    pub fn pull_remote(&self, store: &mut Store, accept_conflicts: bool) -> Result<Value> {
        let _held = self.try_hold()?;
        if !self.git.is_repo() {
            let plan = self.pull(store, true, accept_conflicts)?;
            let mut out = plan.summary();
            out["transport"] = json!("none");
            out["warning"] = json!(format!(
                "{} is not a git repo; merged only what was already local",
                self.repo.display()
            ));
            let discarded = self.discarded_changes(store)?;
            if !discarded.is_empty() {
                out["discardedChanges"] = json!(discarded);
            }
            return Ok(out);
        }
        self.commit_leftovers(store)?;
        let fetched = match self.fetch_and_prepare(store) {
            Ok(f) => f,
            Err(e) => {
                let _ = self.flush_control_audit(store);
                return Err(e);
            }
        };
        let plan = self.reload_and_pull(store, accept_conflicts);
        let _ = self.flush_control_audit(store);
        let plan = plan?;
        let mut out = plan.summary();
        out["transport"] = json!("ok");
        out["fetched"] = json!(fetched);
        let discarded = self.discarded_changes(store)?;
        if !discarded.is_empty() {
            out["discardedChanges"] = json!(discarded);
        }
        Ok(out)
    }

    /// After a fetch: picks up a save another process made while Git waited, then merges.
    pub fn reload_and_pull(&self, store: &mut Store, accept_conflicts: bool) -> Result<Plan> {
        if !store.is_unlocked() {
            return Err(SyncError::locked());
        }
        match store.reload_if_changed() {
            Ok(_) => {}
            Err(vaultos_core::Error::Busy) => return Err(SyncError::busy()),
            Err(e) => return Err(e.into()),
        }
        self.pull(store, true, accept_conflicts)
    }

    // ── Heartbeats and status ───────────────────────────────────────────────────────────

    /// Refresh the signed report on a material change or after 15 minutes.
    pub fn publish_heartbeat(&self, store: &Store) -> Result<()> {
        self.refresh_heartbeat(store).map(|_| ())
    }

    fn refresh_heartbeat(&self, store: &Store) -> Result<activity::Refresh> {
        self.ensure_dirs()?;
        let keys = self.keys(store)?;
        let idx = self.read_index(&keys)?;
        let repo = self.git.is_repo();
        let unsent = if repo { self.unsent() } else { None };
        let nudge = (store
            .settings()?
            .get("autoSync")
            .is_some_and(|a| a["enabled"] == true))
        .then(nudge::local_address)
        .flatten();
        let mut beat = json!({
            "nudge": nudge,
            "format": FORMAT,
            "machineId": keys.machine_id,
            "records": store.sync_records()?.len(),
            "manifestCounter": idx.last_push.as_ref().map_or(0, |p| p.counter),
            "uncommitted": unsent.map(|u| u.iter().filter(|f| !f.starts_with("peers/")).count()),
            "sourceCommit": if repo { self.git.last_commit(&format!("manifests/{}.json", keys.machine_id)) } else { None },
        });
        let path = self.dir("peers").join(format!("{}.json", keys.machine_id));
        let mut refresh = activity::Refresh::Due;
        if let Ok(previous) = read_json(&path, MAX_SMALL) {
            let old = &previous["beat"];
            if str_of(old, "machineId") == keys.machine_id
                && verify_signed(
                    &keys.signing_public(),
                    HEARTBEAT_CONTEXT,
                    old,
                    str_of(&previous, "signature"),
                )
            {
                beat["at"] = old["at"].clone();
                if let Some(progress) = old.get("activity") {
                    beat["activity"] = progress.clone();
                }
                if ms(str_of(old, "at"))
                    .is_some_and(|at| (0..HEARTBEAT_REFRESH_MS).contains(&(now_ms() - at)))
                {
                    if old == &beat {
                        return Ok(activity::Refresh::Idle);
                    }
                    refresh = activity::Refresh::Changed;
                }
            }
        }
        beat["at"] = json!(now_iso());
        let signed = json!({ "beat": beat, "signature": keys.sign(HEARTBEAT_CONTEXT, &beat) });
        write_json(&path, &signed)?;
        Ok(refresh)
    }

    /// The other devices' heartbeats, verified against their trusted keys.
    pub fn read_peers(&self, store: &Store) -> Result<Vec<Value>> {
        let keys = self.keys(store)?;
        let trusted = self.authority(&keys)?.trusted();
        let own = keys.machine_id;
        let mut out = Vec::new();
        for f in list_dir(&self.dir("peers")) {
            if !f.ends_with(".json") {
                continue;
            }
            let Ok(signed) = read_json(&self.dir("peers").join(&f), MAX_SMALL) else {
                continue;
            };
            let beat = signed.get("beat").cloned().unwrap_or(Value::Null);
            let id = str_of(&beat, "machineId").to_owned();
            if !is_hex(&id, 16) || id == own || f != format!("{id}.json") {
                continue;
            }
            let mut label = id.clone();
            let mut verified = false;
            if self.dir("machines").join(format!("{id}.json")).exists() {
                let Some(machine) = trusted.get(&id) else {
                    out.push(json!({ "label": id, "verified": false }));
                    continue;
                };
                label = Some(str_of(machine, "label"))
                    .filter(|l| !l.is_empty())
                    .unwrap_or(&id)
                    .to_owned();
                verified = verify_signed(
                    str_of(machine, "signingPublicKey"),
                    HEARTBEAT_CONTEXT,
                    &beat,
                    str_of(&signed, "signature"),
                );
            }
            let age_hours = ms(str_of(&beat, "at"))
                .map(|at| ((now_ms() - at) as f64 / 3_600_000.0 * 10.0).round() / 10.0);
            let mut entry = beat.clone();
            if let Value::Object(m) = &mut entry {
                m.insert("label".into(), json!(label));
                m.insert("verified".into(), json!(verified));
                m.insert("ageHours".into(), json!(age_hours));
            }
            out.push(entry);
        }
        Ok(out)
    }

    pub fn peer_problems(&self, store: &Store) -> Vec<String> {
        const STALE_HOURS: f64 = 48.0;
        let mut problems = Vec::new();
        for p in self.read_peers(store).unwrap_or_default() {
            let label = str_of(&p, "label");
            if p.get("verified") != Some(&json!(true)) {
                problems.push(format!(
                    "{label}: heartbeat signature could not be verified"
                ));
                continue;
            }
            if let Some(n) = p
                .get("uncommitted")
                .and_then(Value::as_u64)
                .filter(|n| *n > 0)
            {
                problems.push(format!(
                    "{label} has {n} record file(s) written but never committed - they have not left that machine"
                ));
            }
            if let Some(h) = p
                .get("ageHours")
                .and_then(Value::as_f64)
                .filter(|h| *h > STALE_HOURS)
            {
                problems.push(format!("{label} has not reported for {}h", h.round()));
            }
        }
        problems
    }

    /// The local view: what a pull would change and how many records a push would send.
    pub fn status(&self, store: &mut Store) -> Result<Value> {
        let keys = self.keys(store)?;
        let local = store.sync_records()?;
        let (plan, error, code) = match self.pull(store, false, false) {
            Ok(p) => (Some(p), None, None),
            Err(e) => (None, Some(e.message), Some(e.code)),
        };
        let idx = self.read_index(&keys)?;
        let outgoing = plan.as_ref().map(|_| {
            local
                .iter()
                .filter(|r| {
                    idx.scopes
                        .allows(&project_tag(&r.project_id), &keys.machine_id)
                        && idx
                            .records
                            .get(&opaque(&format!("{}:{}", r.project_id, r.record.id)))
                            != Some(&keys.keyed(&r.hash))
                })
                .count()
        });
        Ok(json!({
            "machineId": keys.machine_id,
            "localRecords": local.len(),
            "repoRecords": self.sync_files("records").len(),
            "fingerprint": store.content_fingerprint()?,
            "lastPush": idx.last_push,
            "controlPending": idx.control_pending(),
            "unverifiedPull": idx.unverified_pull.is_some(),
            "discardedChanges": idx.discarded_changes.iter().map(|d| d.summary(&keys.machine_id)).collect::<Vec<_>>(),
            "incoming": plan.as_ref().map(|p| json!({
                "added": p.added.len(),
                "updated": p.updated.len(),
                "deleted": p.deleted.len(),
                "conflicts": p.conflicts.len(),
            })),
            "outgoing": outgoing,
            "conflicts": plan.as_ref().map_or_else(Vec::new, |p| p.conflicts.clone()),
            "unreadable": plan.as_ref().map_or_else(Vec::new, |p| p.unreadable.clone()),
            "pendingRotation": plan.as_ref().map(|p| p.pending_rotation),
            "error": error,
            "code": code,
        }))
    }

    /// The local view plus the remote's: fetches, then names one state for the whole.
    pub fn status_remote(&self, store: &mut Store) -> Result<Value> {
        let _held = self.try_hold()?;
        let active_gen = self
            .keys(store)
            .ok()
            .and_then(|k| self.read_index(&k).ok())
            .and_then(|i| i.transition)
            .filter(|t| t.control.is_some())
            .and_then(|t| t.marker["generation"].as_str().map(str::to_owned));
        self.sweep_orphan_stages(active_gen.as_deref());
        let mut out = self.status(store)?;
        let set = |out: &mut Value, k: &str, v: Value| out[k] = v;
        if !self.git.is_repo() {
            set(&mut out, "state", json!("NO_GIT_REPO"));
            set(&mut out, "remoteReachable", json!(false));
            set(
                &mut out,
                "detail",
                json!(format!(
                    "{} is not a git repo; records go nowhere",
                    self.repo.display()
                )),
            );
            return Ok(out);
        }
        let f = self.git.fetch();
        let unsent = self.unsent();
        let div = if f.ok {
            self.git.divergence().ok()
        } else {
            None
        };
        set(&mut out, "remoteReachable", json!(f.ok));
        set(&mut out, "remote", json!(self.git.remote_name()));
        set(&mut out, "sourceCommit", json!(self.git.head()));
        set(
            &mut out,
            "remoteCommit",
            json!(if f.ok { self.git.remote_head() } else { None }),
        );
        set(&mut out, "ahead", json!(div.map(|d| d.ahead)));
        set(&mut out, "behind", json!(div.map(|d| d.behind)));
        set(
            &mut out,
            "uncommittedFiles",
            json!(unsent.clone().unwrap_or_default()),
        );
        let state = |out: &mut Value, s: &str, detail: Option<String>| {
            out["state"] = json!(s);
            if let Some(d) = detail {
                out["detail"] = json!(d);
            }
        };
        if !f.ok {
            state(&mut out, "REMOTE_UNREACHABLE", Some(f.error));
            return Ok(out);
        }
        if let Some(u) = unsent.filter(|u| !u.is_empty()) {
            state(
                &mut out,
                "LOCAL_SYNC_REPO_DIRTY",
                Some(format!("{} record file(s) written but never committed, so they have not left this machine", u.len())),
            );
            return Ok(out);
        }
        match div {
            Some(d) if d.ahead > 0 && d.behind > 0 => {
                state(&mut out, "GIT_HISTORY_DIVERGED", None);
                return Ok(out);
            }
            Some(d) if d.ahead > 0 => {
                state(&mut out, "UNPUSHED_COMMITS", None);
                return Ok(out);
            }
            Some(d) if d.behind > 0 => {
                if let Ok(keys) = self.keys(store) {
                    if let Ok(idx) = self.read_index(&keys) {
                        let check_remote = idx.authority.is_some()
                            || self
                                .git
                                .remote_file(AUTHORITY, MAX_SYNC_FILE as usize)
                                .is_ok();
                        if check_remote {
                            let remote_check = self
                                .read_remote_history()
                                .and_then(|auth| auth.verify_pin(&keys, &idx).map(|_| auth));
                            if let Err(e) = remote_check {
                                let code = match e.code {
                                    "PAIRING_REQUIRED" => "PAIRING_REQUIRED",
                                    "UNSUPPORTED_REPOSITORY" => "UNSUPPORTED_REPOSITORY",
                                    _ => "SIGNATURE_INVALID",
                                };
                                state(&mut out, code, Some(e.message));
                                return Ok(out);
                            }
                        }
                    }
                }
                state(&mut out, "BEHIND_REMOTE", None);
                return Ok(out);
            }
            _ => {}
        }
        if let Some(e) = out.get("error").and_then(Value::as_str).map(str::to_owned) {
            let code = match str_of(&out, "code") {
                "PAIRING_REQUIRED" => "PAIRING_REQUIRED",
                "UNSUPPORTED_REPOSITORY" => "UNSUPPORTED_REPOSITORY",
                "CONTROL_DELIVERED" => "CONTROL_DELIVERED",
                _ => "SIGNATURE_INVALID",
            };
            state(&mut out, code, Some(e));
            return Ok(out);
        }
        let unreadable: Vec<String> = out["unreadable"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|u| str_of(u, "file").to_owned())
            .collect();
        if !unreadable.is_empty() {
            state(
                &mut out,
                "UNREADABLE_RECORDS",
                Some(format!(
                    "{} file(s) in the sync repo will not decrypt: {}",
                    unreadable.len(),
                    unreadable
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                )),
            );
            return Ok(out);
        }
        out["peers"] = json!(self.read_peers(store)?);
        let problems = self.peer_problems(store);
        let n = |k: &str| out["incoming"][k].as_u64().unwrap_or(0);
        let drift =
            out["outgoing"].as_u64().unwrap_or(0) + n("added") + n("updated") + n("deleted");
        let idx_now = self.keys(store).and_then(|k| self.read_index(&k)).ok();
        let has_transition = idx_now.as_ref().is_some_and(|i| i.transition.is_some());
        let has_unverified_pull = idx_now
            .as_ref()
            .is_some_and(|i| i.unverified_pull.is_some());
        if n("conflicts") > 0 {
            let detail = self
                .read_index(&self.keys(store)?)?
                .blocked_review()
                .unwrap_or_else(|| "Review concurrent changes with vaultos sync conflicts".into());
            state(&mut out, "CONFLICTS_PENDING", Some(detail));
        } else if out["controlPending"] == true {
            state(
                &mut out,
                "CONTROL_PENDING",
                Some(
                    "A signed access change is awaiting delivery. Run vaultos sync push, or vaultos sync cancel to abandon it"
                        .into(),
                ),
            );
        } else if out["discardedChanges"]
            .as_array()
            .is_some_and(|a| a.iter().any(|c| c["deliveredOnRemote"] == true))
        {
            state(
                &mut out,
                "CONTROL_DELIVERED",
                Some(
                    "A canceled or discarded access change took effect and is pinned. Review access and run its undo command, or acknowledge it with vaultos sync dismiss / cancel"
                        .into(),
                ),
            );
        } else if out["discardedChanges"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
        {
            state(
                &mut out,
                "CONTROL_DISCARDED",
                Some("Access change discarded. Review the current access and retry, or run vaultos sync dismiss DEVICE_ID_OR_PROJECT_TAG".into()),
            );
        } else if has_transition {
            state(
                &mut out,
                "CONTROL_PENDING",
                Some(
                    "A signed access change is awaiting delivery. Run vaultos sync push, or vaultos sync cancel to abandon it"
                        .into(),
                ),
            );
        } else if has_unverified_pull {
            state(
                &mut out,
                "RECORDS_OUT_OF_SYNC",
                Some(
                    "An interrupted sync pull has not been verified yet. Run vaultos sync pull"
                        .into(),
                ),
            );
        } else if out["pendingRotation"].as_u64().is_some_and(|n| n > 0) {
            state(
                &mut out,
                "ROTATION_PENDING",
                Some(
                    "A previous recipient must pull and push to finish changing project access"
                        .into(),
                ),
            );
        } else if drift != 0 {
            state(&mut out, "RECORDS_OUT_OF_SYNC", None);
        } else if !problems.is_empty() {
            state(&mut out, "PEER_STALLED", Some(problems.join("; ")));
        } else {
            state(&mut out, "IN_SYNC", None);
        }
        Ok(out)
    }
}

/// Keeps the newest [`BACKUPS_KEPT`] pull backups and any younger than [`BACKUP_DAYS`].
pub fn prune_backups(dir: &Path, now: i128) {
    let mut found: Vec<(i128, String)> = list_dir(dir)
        .into_iter()
        .filter_map(|name| {
            let (stamp, rest) = name.split_once('-')?;
            let ms: i128 = stamp
                .parse()
                .ok()
                .filter(|_| stamp.bytes().all(|b| b.is_ascii_digit()))?;
            named(rest, 16, ".enc").then_some((ms, name))
        })
        .filter(|(ms, _)| *ms > 0)
        .collect();
    found.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (ms, name) in found.into_iter().skip(BACKUPS_KEPT) {
        if now - ms > BACKUP_DAYS * 86_400_000 {
            let _ = std::fs::remove_file(dir.join(name));
        }
    }
}

#[cfg(test)]
mod role_tests;

#[cfg(test)]
mod control_model_tests;
#[cfg(test)]
mod delivery_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(sync_file(&format!("records/{}.age", "a".repeat(64))));
        assert!(sync_file("manifests/0123456789abcdef.json"));
        assert!(!sync_file("records/.DS_Store"));
        assert!(stray("records/.DS_Store"));
        assert!(!stray("README.md"));
        assert!(git_control("records/.gitignore"));
        assert!(valid_reference("p1:r1") && valid_reference("project:p1"));
        assert!(!valid_reference("p1") && !valid_reference("a:b/c"));
    }

    pub(super) fn device(
        root: &Path,
        name: &str,
        repo: &Path,
        label: &str,
    ) -> (Store, Sync, Value) {
        let dir = root.join(name);
        let mut store = Store::new(&dir).unwrap_or_else(|e| panic!("{e}"));
        store
            .create(
                &vaultos_core::SecretString::new("synthetic-sync-password"),
                None,
                vaultos_core::KdfParams::FLOOR,
            )
            .unwrap_or_else(|e| panic!("{e}"));
        let sync = Sync::new(&dir, repo);
        let identity = sync
            .init(&mut store, label)
            .unwrap_or_else(|e| panic!("{e}"));
        (store, sync, identity)
    }

    pub(super) fn set(store: &mut Store, key: &str, value: &str) {
        if store.find_project("Example").ok().flatten().is_none() {
            store
                .create_project("Example", "human")
                .unwrap_or_else(|e| panic!("{e}"));
        }
        let f = vaultos_core::Fields {
            key: key.into(),
            value: Some(vaultos_core::SecretString::new(value)),
            ..Default::default()
        };
        store
            .set_item("Example", &f, "human")
            .unwrap_or_else(|e| panic!("{e}"));
    }

    /// The state a push leaves when it stops after writing ciphertext and before signing its
    /// manifest: the new files, the journal that names them, the old manifest and index.
    #[test]
    fn a_push_that_stopped_before_its_manifest_is_finished_and_tampering_is_still_refused() {
        let root = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let repo = root.path().join("repo");
        let (mut a, sa, ia) = device(root.path(), "a", &repo, "Machine A");
        let (mut b, sb, ib) = device(root.path(), "b", &repo, "Machine B");
        sa.trust(&mut a, &ib, str_of(&ib, "code"), Role::AgentServer)
            .unwrap_or_else(|e| panic!("{e}"));
        sb.trust(&mut b, &ia, str_of(&ia, "code"), Role::Owner)
            .unwrap_or_else(|e| panic!("{e}"));
        set(&mut a, "KEPT", "kept-synthetic");
        set(&mut a, "EDITED", "first-synthetic");
        set(&mut a, "DELETED", "to-delete-synthetic");
        sa.push_local(&a).unwrap_or_else(|e| panic!("{e}"));
        sb.pull(&mut b, true, false)
            .unwrap_or_else(|e| panic!("{e}"));

        let keys = sa.keys(&a).unwrap_or_else(|e| panic!("{e}"));
        let manifest = sa
            .dir("manifests")
            .join(format!("{}.json", keys.machine_id));
        let before_manifest = std::fs::read(&manifest).unwrap_or_default();
        let before_index = std::fs::read(sa.index_path()).unwrap_or_default();
        let before: BTreeMap<String, String> = sa
            .sync_files("records")
            .into_iter()
            .map(|f| {
                let digest = file_digest(&sa.dir("records").join(&f)).unwrap_or_default();
                (f, digest)
            })
            .collect();

        set(&mut a, "EDITED", "second-synthetic");
        set(&mut a, "ADDED", "added-synthetic");
        sa.push_local(&a).unwrap_or_else(|e| panic!("{e}"));
        let changed: BTreeSet<String> = sa
            .sync_files("records")
            .into_iter()
            .filter(|f| before.get(f) != file_digest(&sa.dir("records").join(f)).ok().as_ref())
            .map(|f| format!("records/{f}"))
            .collect();
        assert_eq!(changed.len(), 2);
        std::fs::write(&manifest, &before_manifest).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(sa.index_path(), &before_index).unwrap_or_else(|e| panic!("{e}"));
        sa.write_journal(&keys, &changed, None)
            .unwrap_or_else(|e| panic!("{e}"));

        // Nothing but the push that finishes it accepts the unsigned files.
        let problems = sa.verify_manifests(&a, false).unwrap_or_default();
        assert!(
            problems.iter().any(|p| p.contains("Unsigned")),
            "{problems:?}"
        );
        assert!(sb.pull(&mut b, true, false).is_err());

        // A record removed in between has its unsigned file removed, not signed.
        a.delete_item("Example", "ADDED", "human")
            .unwrap_or_else(|e| panic!("{e}"));
        a.purge_item("Example", "ADDED", "human")
            .unwrap_or_else(|e| panic!("{e}"));
        sa.commit_leftovers(&a).unwrap_or_else(|e| panic!("{e}"));
        assert!(!sa.journal_path().exists());
        assert!(sa
            .verify_manifests(&a, false)
            .unwrap_or(vec!["?".into()])
            .is_empty());
        sb.pull(&mut b, true, false)
            .unwrap_or_else(|e| panic!("{e}"));
        let value = b
            .reveal("Example", "EDITED", "human")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(value.value.expose(), "second-synthetic");
        assert!(b.find_item("Example", "ADDED").ok().flatten().is_none());

        // A journal does not excuse a file it does not name, and one that fails its MAC
        // excuses nothing.
        let kept = sa
            .sync_files("records")
            .into_iter()
            .next()
            .unwrap_or_default();
        let named: BTreeSet<String> = [format!("records/{kept}")].into();
        std::fs::write(sa.dir("records").join(&kept), b"tampered")
            .unwrap_or_else(|e| panic!("{e}"));
        let other: BTreeSet<String> = [format!("records/{}.age", "0".repeat(64))].into();
        sa.write_journal(&keys, &other, None)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(sa.push_local(&a).is_err());
        sa.write_journal(&keys, &named, None)
            .unwrap_or_else(|e| panic!("{e}"));
        let forged = std::fs::read_to_string(sa.journal_path())
            .unwrap_or_default()
            .replace(&kept, &"1".repeat(64));
        std::fs::write(sa.journal_path(), forged).unwrap_or_else(|e| panic!("{e}"));
        assert!(sa.read_journal(&keys).is_none());
        assert!(sa.push_local(&a).is_err());
    }

    #[test]
    fn prunes_only_old_backups_beyond_the_newest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let day = 86_400_000i128;
        let now = 100 * day;
        for i in 0..25 {
            let name = format!("{}-{}.enc", now - i * 2 * day, "0".repeat(16));
            std::fs::write(dir.path().join(name), b"x").expect("write");
        }
        std::fs::write(dir.path().join("notes.txt"), b"x").expect("write");
        prune_backups(dir.path(), now);
        let left = list_dir(dir.path());
        // 20 newest kept; of the other 5 (40..48 days old) all are past 30 days.
        assert_eq!(left.len(), 21, "{left:?}");
        assert!(left.contains(&"notes.txt".to_owned()));
    }
    pub(super) fn signed_by(sync: &Sync, keys: &Keys, m: &Value) {
        let file = sync
            .dir("manifests")
            .join(format!("{}.json", keys.machine_id));
        let signed = json!({"manifest":m, "signature":keys.sign(manifest_context(m), m)});
        write_json(&file, &signed).expect("write manifest");
    }

    pub(super) fn manifest(sync: &Sync, keys: &Keys) -> Value {
        let file = sync
            .dir("manifests")
            .join(format!("{}.json", keys.machine_id));
        read_json(&file, MAX_MANIFEST).expect("manifest")["manifest"].take()
    }

    #[test]
    fn pull_finishes_a_pending_migration_before_verifying_leftovers() {
        let root = tempfile::tempdir().expect("root");
        let repo = root.path().join("repo");
        let remote = root.path().join("remote.git");
        assert!(std::process::Command::new("git")
            .args(["init", "--quiet", "--bare", "-b", "main"])
            .arg(&remote)
            .status()
            .expect("git init")
            .success());
        git::prepare(&repo, remote.to_str().expect("path"), false).expect("checkout");
        let (mut store, sync, _) = device(root.path(), "a", &repo, "A");
        let keys = sync.keys(&store).expect("keys");
        let marker = repo.join(MARKER);
        write_json(&marker, &json!({"app":APP,"version":2})).expect("v2 marker");
        let paths = sync.git.changed_paths().expect("paths");
        assert!(sync.git.commit_paths(&paths, "Format 2", &[]).ok);
        assert!(sync.git.push().ok);

        // The migration saved its signed snapshot in the index and stopped
        // after writing the manifest, with the old marker still in the checkout.
        let signed = Checked {
            authority: Some(sync.read_history().expect("signed devices")),
            ..Checked::default()
        }
        .sign(&keys, 1, Map::new(), 0);
        let mut idx = sync.read_index(&keys).expect("index");
        idx.transition = Some(
            serde_json::from_value(json!({
                "signed": signed, "previous": null, "old": {},
                "marker": {"app": APP, "version": MARKER_VERSION}
            }))
            .expect("transition"),
        );
        sync.write_index(&keys, &mut idx)
            .expect("pending migration");
        let manifest = sync
            .dir("manifests")
            .join(format!("{}.json", keys.machine_id));
        write_json(&manifest, &signed).expect("new manifest");

        sync.pull_remote(&mut store, false)
            .expect("recover and pull");
        assert_eq!(
            read_json(&marker, 1024).expect("marker")["version"],
            MARKER_VERSION
        );
        assert!(sync.read_index(&keys).expect("index").transition.is_none());
        assert!(sync.git.changed_paths().expect("committed").is_empty());
    }

    #[test]
    fn migrates_verified_v2_once_and_refuses_mixed_versions() {
        let root = tempfile::tempdir().expect("root");
        let repo = root.path().join("repo");
        let (mut a, sa, ia) = device(root.path(), "a", &repo, "A");
        let (mut b, sb, ib) = device(root.path(), "b", &repo, "B");
        sa.trust(&mut a, &ib, str_of(&ib, "code"), Role::AgentServer)
            .expect("trust");
        sb.trust(&mut b, &ia, str_of(&ia, "code"), Role::Owner)
            .expect("trust");
        let ka = sa.keys(&a).expect("a");
        let kb = sb.keys(&b).expect("b");
        set(&mut a, "KEPT", "synthetic-kept");
        set(&mut a, "GONE", "synthetic-gone");
        a.delete_item("Example", "GONE", "human").expect("trash");
        a.purge_item("Example", "GONE", "human").expect("purge");
        sa.push_local(&a).expect("initial push");
        sb.pull(&mut b, true, false).expect("initial pull");
        sb.push_local(&b).expect("initial push");
        // Same v4 vault, payloads, counters, keys and MAC as the old binary.
        // Reconstruct its exact manifest schema and index without v3 fields.
        let pins = sa.read_history().expect("history").trusted();
        let old_a = sa.keys(&a).expect("a");
        let old_b = sb.keys(&b).expect("b");
        for (store, mut keys) in [(&mut a, old_a), (&mut b, old_b)] {
            keys.group = None;
            keys.anchor = None;
            store.set_sync_keys(keys.to_value()).expect("old keys");
            store.set_sync_trust(pins.clone()).expect("old trust");
        }
        std::fs::remove_file(repo.join(AUTHORITY)).expect("old directory");
        for keys in [&ka, &kb] {
            let mut m = manifest(&sa, keys);
            let obj = m.as_object_mut().expect("manifest");
            for k in ["authority", "scopes", "frozen", "syncVersion"] {
                obj.remove(k);
            }
            for entry in obj["files"].as_object_mut().expect("files").values_mut() {
                let e = entry.as_object_mut().expect("entry");
                e.remove("epoch");
                e.remove("project");
            }
            signed_by(&sa, keys, &m);
        }
        for (sync, keys) in [(&sa, &ka), (&sb, &kb)] {
            let mut idx = sync.read_index(keys).expect("index");
            idx.sync_version = None;
            idx.authority = None;
            for (id, seen) in &mut idx.seen_manifests {
                let k = if id == &ka.machine_id { &ka } else { &kb };
                seen.hash = sha256_hex(canonical_json(&manifest(sync, k)).as_bytes());
            }
            sync.write_index(keys, &mut idx).expect("index");
        }
        let marker = repo.join(MARKER);
        write_json(&marker, &json!({"app":APP,"version":2})).expect("marker");
        let e = sa.push_local(&a).expect_err("v2 push");
        assert!(e.message.contains("sync migrate"));
        assert_eq!(
            sb.pull(&mut b, true, false).expect_err("v2 pull").code,
            "UNSUPPORTED_REPOSITORY"
        );
        let old_b = manifest(&sb, &kb);
        let file = sa.dir("records").join(&sa.sync_files("records")[0]);
        let before = std::fs::read(&file).expect("read");
        std::fs::write(&file, b"modified").expect("tamper");
        assert!(sa.migrate(&mut a).is_err());
        assert_eq!(read_json(&marker, 1024).expect("marker")["version"], 2);
        std::fs::write(&file, &before).expect("restore");
        let upgraded = sa.migrate(&mut a).expect("verified migration");
        let migration_code = str_of(&upgraded, "migrationCode");
        assert_eq!(read_json(&marker, 1024).expect("marker")["version"], 4);
        assert!(sb.pull(&mut b, true, false).is_err());
        assert!(sb
            .confirm_migration(&mut b, "wrong", std::slice::from_ref(&ka.machine_id))
            .is_err());
        assert!(sb.confirm_migration(&mut b, migration_code, &[]).is_err());
        sb.confirm_migration(&mut b, migration_code, std::slice::from_ref(&ka.machine_id))
            .expect("confirm");
        let upgraded = read_json(
            &sa.dir("manifests").join(format!("{}.json", ka.machine_id)),
            MAX_MANIFEST,
        )
        .expect("manifest");
        assert!(!verify_signed(
            &ka.signing_public(),
            LEGACY_MANIFEST_CONTEXT,
            &upgraded["manifest"],
            str_of(&upgraded, "signature")
        ));
        assert_eq!(std::fs::read(&file).expect("read"), before);
        assert!(sa.migrate(&mut a).is_err());
        sb.pull(&mut b, true, false).expect("read migrated files");
        let mut changed = old_b.clone();
        changed["counter"] = json!(2);
        signed_by(&sb, &kb, &changed);
        assert!(sa
            .pull(&mut a, true, false)
            .expect_err("new old-format push")
            .message
            .contains("Mixed sync formats"));
        signed_by(&sb, &kb, &old_b);
        assert_eq!(sb.push_local(&b).expect("upgraded peer").counter, 2);
        set(&mut b, "NEW", "synthetic-new");
        sb.push_local(&b).expect("push");
        assert_eq!(sa.pull(&mut a, true, false).expect("pull").added.len(), 1);
        assert_eq!(
            a.content_fingerprint().expect("a"),
            b.content_fingerprint().expect("b")
        );
        write_json(&marker, &json!({"app":APP,"version":2})).expect("marker");
        assert!(sa
            .migrate(&mut a)
            .expect_err("downgrade")
            .message
            .contains("ROLLBACK"));
    }

    #[test]
    fn rotation_covers_remote_only_tombs_and_stale_local_edits_cannot_replace_opaque_files() {
        let root = tempfile::tempdir().expect("root");
        let repo = root.path().join("repo");
        let (mut a, sa, ia) = device(root.path(), "a", &repo, "A");
        let (mut b, sb, ib) = device(root.path(), "b", &repo, "B");
        sa.trust(&mut a, &ib, str_of(&ib, "code"), Role::AgentServer)
            .expect("trust");
        sb.trust(&mut b, &ia, str_of(&ia, "code"), Role::Owner)
            .expect("trust");
        set(&mut a, "KEPT", "synthetic-original");
        sa.push_local(&a).expect("push");
        sb.pull(&mut b, true, false).expect("pull");
        set(&mut b, "GONE", "synthetic-gone");
        b.delete_item("Example", "GONE", "human").expect("trash");
        b.purge_item("Example", "GONE", "human").expect("purge");
        sb.push_local(&b).expect("push");
        let kb = sb.keys(&b).expect("b");
        let ka = sa.keys(&a).expect("a");
        let record = sa.dir("records").join(&sa.sync_files("records")[0]);
        let tomb = sa.dir("tombstones").join(&sa.sync_files("tombstones")[0]);
        let read = |path: &Path| std::fs::read(path).expect("file");
        let old = read(&record);
        assert!(age::decrypt(&kb.age, &read(&tomb)).is_ok());
        assert!(a.tombstones().expect("tombs").is_empty());
        sa.scope_set(&mut a, "Example", &["A".into()])
            .expect("narrow");
        let current = [read(&record), read(&tomb)];
        assert_ne!(current[0], old);
        for file in &current {
            assert!(age::decrypt(&ka.age, file).is_ok());
            assert!(age::decrypt(&kb.age, file).is_err());
        }
        b.delete_project("Example", "human")
            .expect("stale deletion");
        sb.push_local(&b).expect("opaque push");
        assert_eq!([read(&record), read(&tomb)], current);
        assert_eq!(sb.sync_files("tombstones").len(), 1);
        assert!(!sb.pull(&mut b, true, false).expect("opaque pull").changes());
        assert!(!sa.pull(&mut a, true, false).expect("unchanged").changes());
        assert!(age::decrypt(&kb.age, &old).is_ok());
        sa.scope_set(&mut a, "Example", &["all".into()])
            .expect("widen");
        assert!(age::decrypt(&kb.age, &read(&record)).is_ok());
    }

    #[test]
    fn valid_peer_signature_cannot_widen_forge_writes_or_hide_deletions() {
        let root = tempfile::tempdir().expect("root");
        let repo = root.path().join("repo");
        let (mut a, sa, ia) = device(root.path(), "a", &repo, "A");
        let (mut b, sb, ib) = device(root.path(), "b", &repo, "B");
        sa.trust(&mut a, &ib, str_of(&ib, "code"), Role::AgentServer)
            .expect("trust");
        sb.trust(&mut b, &ia, str_of(&ia, "code"), Role::Owner)
            .expect("trust");
        set(&mut a, "ONE", "synthetic");
        sa.push_local(&a).expect("push");
        sb.pull(&mut b, true, false).expect("pull");
        sa.scope_set(&mut a, "Example", &["A".into(), "B".into()])
            .expect("explicit");
        assert!(sb.scope_set(&mut b, "Example", &["all".into()]).is_err());
        sa.scope_set(&mut a, "Example", &["A".into()])
            .expect("narrow");
        assert!(sb.scope_set(&mut b, "Example", &["B".into()]).is_err());
        sb.push_local(&b).expect("witness");
        let kb = sb.keys(&b).expect("b");
        let ka = sa.keys(&a).expect("a");
        let original = manifest(&sb, &kb);
        let tag = project_tag(
            &a.find_project("Example")
                .expect("project")
                .expect("exists")
                .0,
        );
        let rel = format!("records/{}", sa.sync_files("records")[0]);
        let mut forged = original.clone();
        forged["counter"] = json!(2);
        let refuse = |a: &mut Store, m: &Value| {
            signed_by(&sb, &kb, m);
            let e = sa.pull(a, true, true).expect_err("unauthorized change");
            assert_eq!(e.code, "SIGNATURE_INVALID");
            assert!(!e.message.contains("BAD SIGNATURE"));
        };
        let mut m = forged.clone();
        m["scopes"][&tag]["devices"] = json!("all");
        refuse(&mut a, &m);
        m["scopes"][&tag]["controller"] = json!(kb.machine_id);
        m["scopes"][&tag]["epoch"] = json!(2);
        refuse(&mut a, &m);
        let mut m = forged.clone();
        m["files"][&rel]["by"] = json!(kb.machine_id);
        m["files"][&rel]["counter"] = json!(2);
        refuse(&mut a, &m);
        m["files"].as_object_mut().expect("files").clear();
        let original_bytes = std::fs::read(sa.rel(&rel)).expect("record");
        std::fs::remove_file(sa.rel(&rel)).expect("omit");
        refuse(&mut a, &m);
        std::fs::write(sa.rel(&rel), original_bytes).expect("restore");

        // The attacker knows the old project id and can encrypt a well-formed
        // project deletion to A. Neither a forged by field nor mislabelling it
        // as an unrestricted project may get it applied.
        let pid = a
            .find_project("Example")
            .expect("project")
            .expect("exists")
            .0;
        let tomb = format!("tombstones/{tag}.age");
        let payload = json!({"format":FORMAT,"ref":format!("project:{pid}"),"by":"human","deletedAt":now_iso()});
        let bytes = Sync::encrypt(&[&ka.age.to_public()], canonical_json(&payload).as_bytes())
            .expect("encrypt");
        std::fs::write(sa.rel(&tomb), &bytes).expect("write tomb");
        let mut m = forged.clone();
        m["files"][&tomb] = json!({"by":kb.machine_id,"counter":2,"digest":sha256_hex(&bytes),
            "project":tag,"epoch":m["scopes"][&tag]["epoch"]});
        refuse(&mut a, &m);
        m["files"][&tomb]["by"] = json!(ka.machine_id);
        m["files"][&tomb]["counter"] = m["seen"][&ka.machine_id].clone();
        refuse(&mut a, &m);
        m["files"][&tomb]["by"] = json!(kb.machine_id);
        m["files"][&tomb]["counter"] = json!(2);
        m["files"][&tomb]["project"] = json!(opaque("bogus"));
        m["files"][&tomb]["epoch"] = json!(0);
        signed_by(&sb, &kb, &m);
        assert!(sa
            .pull(&mut a, true, true)
            .expect_err("binding")
            .message
            .contains("binding"));
        assert_eq!(a.sync_records().expect("intact").len(), 1);
    }

    #[test]
    fn interrupted_rotation_resumes_only_from_authenticated_ciphertexts() {
        let root = tempfile::tempdir().expect("root");
        let repo = root.path().join("repo");
        let (mut a, sa, ia) = device(root.path(), "a", &repo, "A");
        let (mut b, sb, ib) = device(root.path(), "b", &repo, "B");
        sa.trust(&mut a, &ib, str_of(&ib, "code"), Role::AgentServer)
            .expect("trust");
        sb.trust(&mut b, &ia, str_of(&ia, "code"), Role::Owner)
            .expect("trust");
        set(&mut a, "ONE", "synthetic");
        sa.push_local(&a).expect("push");
        let ka = sa.keys(&a).expect("device");
        let kb = sb.keys(&b).expect("peer");
        let mut idx = sa.read_index(&ka).expect("index");
        let rel = format!("records/{}", sa.sync_files("records")[0]);
        let own = sa.dir("manifests").join(format!("{}.json", ka.machine_id));
        let before = std::fs::read(sa.rel(&rel)).expect("before");
        let prior = std::fs::read(&own).expect("manifest");
        let marker = read_json(&sa.dir(MARKER), 1024).expect("marker");
        sa.scope_set(&mut a, "Example", &["A".into()])
            .expect("rotate");
        let after = std::fs::read(sa.rel(&rel)).expect("after");
        let staged = sa.data_dir.join("sync-rotation").join(sha256_hex(&after));
        let transition = json!({
            "signed":read_json(&own,MAX_MANIFEST).expect("manifest"),
            "previous":sha256_hex(&prior),
            "marker":read_json(&sa.dir(MARKER),1024).expect("marker"),
            "old":{&rel:sha256_hex(&before)},
        });
        idx.transition = Some(serde_json::from_value(transition).expect("transition"));
        sa.write_index(&ka, &mut idx).expect("pending");
        std::fs::write(&own, prior).expect("old manifest");
        write_json(&sa.dir(MARKER), &marker).expect("restore marker");
        std::fs::write(sa.rel(&rel), &before).expect("before");
        std::fs::write(&staged, &before).expect("wrong staged bytes");
        assert!(sa.push_local(&a).is_err());
        assert_eq!(std::fs::read(sa.rel(&rel)).expect("intact"), before);
        std::fs::write(&staged, &after).expect("restore stage");
        sa.commit_leftovers(&a).expect("resume");
        assert_eq!(std::fs::read(sa.rel(&rel)).expect("rotated"), after);
        assert!(age::decrypt(&kb.age, &after).is_err());
        assert!(sa.verify_manifests(&a, true).expect("verify").is_empty());
        assert!(!staged.exists());
    }

    #[test]
    fn a_new_peer_preserves_files_while_waiting_for_its_first_recipient_refresh() {
        let root = tempfile::tempdir().expect("root");
        let repo = root.path().join("repo");
        let (mut a, sa, ia) = device(root.path(), "a", &repo, "A");
        set(&mut a, "ONE", "synthetic");
        sa.push_local(&a).expect("push");
        let file = sa.dir("records").join(&sa.sync_files("records")[0]);
        let before = std::fs::read(&file).expect("file");
        let (mut b, sb, ib) = device(root.path(), "b", &repo, "B");
        sb.trust(&mut b, &ia, str_of(&ia, "code"), Role::Owner)
            .expect("trust");
        sa.trust(&mut a, &ib, str_of(&ib, "code"), Role::AgentServer)
            .expect("trust");
        assert!(!sb.pull(&mut b, true, false).expect("opaque pull").changes());
        sb.push_local(&b).expect("opaque push");
        assert_eq!(std::fs::read(&file).expect("same ciphertext"), before);
        sa.push_local(&a).expect("refresh");
        assert_eq!(sb.pull(&mut b, true, false).expect("pull").added.len(), 1);
    }
}
