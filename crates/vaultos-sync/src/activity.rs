//! Audit is an optional, independent stream. Never put audit files in a
//! record manifest, excuse a record error, or make vault delivery depend on
//! this stream. The same verified Authority supplies the writers and owners.
use super::*;
use vaultos_core::activity::{Batch, Problem, SignedBatch, MAX_BATCH_BYTES, MAX_BATCH_ROWS};
use vaultos_core::format::AuditHead;

mod archive;
mod progress;
mod publish;
use progress::Progress;
pub(super) use progress::Refresh;
mod recovery;
mod timeline;
pub use timeline::{read, Page, Row, Source};

const CONTEXT: &[u8] = b"vaultos/v4/sync-audit-head/1\0";
// Four days at the normal heartbeat rate, even when each carries activity.
pub(crate) const RETAIN: usize = 384;
pub(crate) const MAX_HEAD: u64 = 256 * 1024;
const LEGACY_WINDOW: usize = 32;
const PER_ROUND: usize = 8;
const MAX_CIPHER: u64 = 256 * 1024;
const MAX_SEQUENCE: u64 = 1 << 40;
const SKEW_MS: i128 = 15 * 60 * 1000;
pub const STATE_FILE: &str = "activity-state.enc";
pub const CACHE_DIR: &str = "activity-segments";
const DIR: &str = "audit";

pub(crate) fn is_own_path(rel: &str, id: &str) -> bool {
    if rel == SignedHead::path(id) {
        return true;
    }
    let prefix = format!("{DIR}/{id}-");
    rel.strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix(".age"))
        .is_some_and(|hex| is_hex(hex, 16))
}

/// A slot is never reused for a later range. Its path is derived, never
/// supplied by the sender. The public directory contains no event text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    first: u64,
    last: u64,
    digest: String,
    authority: String,
    // A restored writer can recognize the last shared prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    anchor: Option<String>,
}

impl Part {
    fn path(&self, id: &str) -> String {
        format!("{DIR}/{id}-{:016x}.age", self.first)
    }

    fn read(&self, file: &Path) -> std::result::Result<Vec<u8>, Problem> {
        let bytes = read_regular(file, MAX_CIPHER)
            .map_err(|_| Problem::new(self.first, "Missing or unreadable activity segment"))?;
        if sha256_hex(&bytes) != self.digest {
            return Err(Problem::new(self.first, "Altered activity segment"));
        }
        Ok(bytes)
    }
}

/// A signed mapping between the device-wide sequence and the local
/// v4 chain. The first event after start follows previous in the timeline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Restart {
    previous: AuditHead,
    start: AuditHead,
    at: String,
}

impl Restart {
    fn problem(&self) -> Problem {
        let mut problem = Problem::new(
            self.previous.seq + 1,
            "The device restarted its activity log. Earlier receipts are preserved",
        );
        problem.restart = true;
        problem.at = Some(self.at.clone());
        problem
    }

    fn project(&self, local: u64) -> Option<u64> {
        local
            .checked_sub(self.start.seq)?
            .checked_add(self.previous.seq)
    }

    fn local(&self, global: u64) -> Option<u64> {
        global
            .checked_sub(self.previous.seq)?
            .checked_add(self.start.seq)
    }
}

fn restart_at(restarts: &[Restart], first: u64) -> Option<&Restart> {
    restarts.iter().rev().find(|r| r.previous.seq < first)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expiry {
    through: u64,
    authority: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    pub from: u64,
    pub to: u64,
    pub message: String,
}

/// The device's pinned sync key certifies its audit key, vault, group,
/// sequence watermark and exact ordered window of encrypted projections.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Head {
    device: String,
    group: String,
    vault: String,
    audit_key: String,
    origin: AuditHead,
    revision: u64,
    at: String,
    sharing: bool,
    through: AuditHead,
    parts: Vec<Part>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    restarts: Vec<Restart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expired: Option<Expiry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest_counter: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unavailable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedHead {
    head: Head,
    signature: String,
}

impl SignedHead {
    fn path(id: &str) -> String {
        format!("{DIR}/{id}.json")
    }

    fn verify(&self, device: &Device, root: &str) -> bool {
        let h = &self.head;
        h.device == device.id
            && h.group == root
            && vaultos_core::format::check_id(&h.vault).is_ok()
            && unb64_array::<32>(&h.audit_key, "audit key").is_ok()
            && h.parts.len() <= RETAIN
            && h.restarts.len() <= RETAIN + 1
            && h.origin.seq <= h.through.seq
            && is_hex(&h.origin.hash, 64)
            && (h.origin.seq != 0 || h.origin.hash == "0".repeat(64))
            && h.through.seq <= MAX_SEQUENCE
            && is_hex(&h.through.hash, 64)
            && (1..=MAX_SEQUENCE).contains(&h.revision)
            && ms(&h.at).is_some()
            && verify_signed(
                &device.signing_public_key,
                CONTEXT,
                &json!(h),
                &self.signature,
            )
    }
}

impl Head {
    fn local_through(&self) -> AuditHead {
        let mut local = self.through.clone();
        if let Some(r) = self.restarts.last() {
            if r.previous == local {
                return r.start.clone();
            }
            local.seq = r.local(local.seq).unwrap_or_default();
        }
        local
    }

    fn stalled(&self, seen: Option<&Seen>) -> Option<Problem> {
        if !self.sharing {
            return None;
        }
        if self.unavailable {
            let mut p = Problem::new(
                self.through.seq + 1,
                "The device could not verify its local activity log",
            );
            p.at = Some(self.at.clone());
            return Some(p);
        }
        let seen = seen?;
        if seen.counter <= self.manifest_counter? {
            return None;
        }
        let mut p = Problem::new(
            self.through.seq + 1,
            "Secrets synced without a new activity checkpoint. Check this device",
        );
        p.at = ms(&seen.at).map(|_| seen.at.clone());
        Some(p)
    }

    fn check_order(&self, old: Option<&Self>) -> std::result::Result<(), Problem> {
        let mut next = self.origin.seq + 1;
        for p in &self.parts {
            if p.first < next
                || p.last < p.first
                || p.last - p.first >= MAX_BATCH_ROWS as u64
                || p.last > MAX_SEQUENCE
                || !is_hex(&p.digest, 64)
                || !is_hex(&p.authority, 64)
                || p.anchor.as_deref().is_some_and(|hash| !is_hex(hash, 64))
            {
                return Err(Problem::new(next, "Reordered or invalid activity range"));
            }
            next = p.last + 1;
        }
        if self.through.seq + 1 != next || (self.parts.is_empty() && self.through != self.origin) {
            return Err(Problem::new(next, "Truncated activity window"));
        }
        let start = self.parts.first().map_or(next, |p| p.first);
        if self.expired.as_ref().is_some_and(|e| {
            !self.full_window()
                || e.through >= start
                || e.through < self.origin.seq
                || !is_hex(&e.authority, 64)
        }) {
            return Err(Problem::new(start, "Invalid activity retention boundary"));
        }
        let mut last = None;
        for r in &self.restarts {
            let seq = r.previous.seq;
            if seq < self.origin.seq
                || seq > self.through.seq
                || last.is_some_and(|n| n >= seq)
                || r.start.seq > MAX_SEQUENCE
                || !is_hex(&r.previous.hash, 64)
                || !is_hex(&r.start.hash, 64)
                || (r.start.seq == 0 && r.start.hash != "0".repeat(64))
                || ms(&r.at).is_none()
                || (seq == self.through.seq && r.previous != self.through)
                || (seq >= start
                    && !self.parts.iter().any(|p| {
                        p.last == seq && p.anchor.as_ref().is_none_or(|a| a == &r.previous.hash)
                    }))
            {
                return Err(Problem::new(
                    seq.saturating_add(1),
                    "Invalid activity restart checkpoint",
                ));
            }
            last = Some(seq);
        }
        let Some(previous) = old else { return Ok(()) };
        let expected = previous.through.seq + 1;
        if previous.audit_key != self.audit_key
            || previous.vault != self.vault
            || previous.origin != self.origin
        {
            return Err(Problem::new(
                previous.origin.seq + 1,
                "The device changed its audit identity",
            ));
        }
        if self.revision < previous.revision || self.through.seq < previous.through.seq {
            return Err(Problem::new(
                self.through.seq + 1,
                "Activity rolled back to an older log",
            ));
        }
        if (self.revision == previous.revision && self != previous)
            || (self.through.seq == previous.through.seq && self.through != previous.through)
        {
            return Err(Problem::new(
                expected.saturating_sub(1).max(1),
                "An accepted activity checkpoint changed",
            ));
        }
        // Retention may evict only a prefix of a full window. An overlap
        // has to be byte-for-byte the same, even from a compromised writer.
        if self.manifest_counter < previous.manifest_counter {
            return Err(Problem::new(
                expected,
                "Activity manifest counter rolled back",
            ));
        }
        for r in &previous.restarts {
            if r.previous.seq + 1 >= start && !self.restarts.contains(r) {
                return Err(Problem::new(
                    r.previous.seq + 1,
                    "An accepted restart disappeared or changed",
                ));
            }
        }
        for r in &self.restarts {
            if (r.previous.seq < previous.through.seq && !previous.restarts.contains(r))
                || (r.previous.seq == previous.through.seq && r.previous != previous.through)
            {
                return Err(Problem::new(
                    r.previous.seq + 1,
                    "A restart overlaps received history",
                ));
            }
        }
        for part in &previous.parts {
            if !(part.last < start && self.full_window()) && !self.parts.contains(part) {
                return Err(Problem::new(
                    part.first,
                    "An accepted activity segment disappeared or changed",
                ));
            }
        }
        for part in &self.parts {
            if part.first < expected && !previous.parts.contains(part) {
                return Err(Problem::new(
                    part.first,
                    "An activity range overlaps received history",
                ));
            }
        }
        Ok(())
    }

    fn legacy_window(&self) -> bool {
        self.manifest_counter.is_none()
            && self.parts.len() == LEGACY_WINDOW
            && self.parts.iter().all(|p| p.anchor.is_none())
    }

    fn full_window(&self) -> bool {
        // A previously full 32-part directory grows in place on upgrade.
        // Its original parts have no per-part anchor. Never infer retention
        // from a new directory that lacks a signed expiry boundary.
        self.legacy_window()
            || (self.expired.is_some()
                && (self.parts.len() == RETAIN
                    || (self.parts.len() >= LEGACY_WINDOW
                        && self.parts.first().is_some_and(|p| p.anchor.is_none()))))
    }

    fn open(
        &self,
        keys: &Keys,
        part: &Part,
        bytes: &[u8],
        restarts: &[Restart],
    ) -> std::result::Result<Option<Batch>, Problem> {
        let invalid = || {
            Problem::new(
                part.first,
                "The activity signature, range or device does not match",
            )
        };
        let plain = match age::decrypt(&keys.age, bytes) {
            Ok(plain) => Zeroizing::new(plain),
            Err(age::DecryptError::NoMatchingKeys) => return Ok(None),
            Err(_) => return Err(invalid()),
        };
        if plain.len() > MAX_BATCH_BYTES {
            return Err(invalid());
        }
        let signed: SignedBatch = serde_json::from_slice(&plain).map_err(|_| invalid())?;
        let b = &signed.batch;
        let r = restart_at(restarts, part.first);
        let global = |seq| r.map_or(Some(seq), |r| r.project(seq));
        if b.device != self.device
            || b.vault != self.vault
            || b.group != self.group
            || global(b.previous.seq) != Some(part.first - 1)
            || global(b.last.seq) != Some(part.last)
            || (b.previous.seq == 0 && b.previous.hash != "0".repeat(64))
            || r.is_some_and(|r| r.previous.seq + 1 == part.first && r.start != b.previous)
            || part.anchor.as_ref().is_some_and(|a| *a != b.last.hash)
            || (part.last == self.through.seq && b.last.hash != self.through.hash)
            || !signed.verify(&self.audit_key)
        {
            return Err(invalid());
        }
        // Rebase sequence numbers only after verifying the original signed
        // contents. Never put these derived numbers back into a signature.
        let mut batch = signed.batch;
        batch.previous.seq = part.first - 1;
        batch.last.seq = part.last;
        for (index, event) in batch.events.iter_mut().enumerate() {
            event.seq = part.first + index as u64;
        }
        Ok(Some(batch))
    }
}

/// Unlike the mandatory sync directories this directory can be absent or
/// damaged. Refuse links *before* reading or writing any child.
fn real_dir(dir: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => Err(SyncError::plain("Unsafe activity directory")),
    }
}

/// A locked backup can copy the sealed receipt file and the immutable age
/// ciphertexts without opening a vault. Read the index first, publish it
/// last. Never traverse links or copy unrelated files from the cache.
pub fn backup(dir: &Path, target: &Path) -> Result<usize> {
    let mut skipped = 0;
    let file = dir.join(STATE_FILE);
    if regular_file(&file, true, MAX_VAULT_BYTES)?.is_none() {
        return Ok(0);
    }
    let state = read_regular(&file, MAX_VAULT_BYTES)?;
    let cache = dir.join(CACHE_DIR);
    let dest = target.join(CACHE_DIR);
    if real_dir(&cache)? {
        vaultos_core::fs_safe::private_dir(&dest)?;
        let failure = || SyncError::plain("Could not back up the encrypted activity archive");
        for item in std::fs::read_dir(&cache).map_err(|_| failure())? {
            let item = item.map_err(|_| failure())?;
            let name = item.file_name();
            let Some(hash) = name
                .to_str()
                .and_then(|s| s.strip_suffix(".age"))
                .filter(|s| is_hex(s, 64))
            else {
                continue;
            };
            let Ok(bytes) = read_regular(&item.path(), MAX_CIPHER) else {
                skipped += 1;
                continue;
            };
            if !bytes.starts_with(b"age-encryption.org/v1\n") || sha256_hex(&bytes) != hash {
                skipped += 1;
                continue;
            }
            atomic_write(&dest.join(name), &bytes)?;
        }
    }
    atomic_write(&target.join(STATE_FILE), &state)?;
    Ok(skipped)
}

impl Sync {
    fn activity_head(
        &self,
        auth: &Authority,
        device: &Device,
        old: Option<&Head>,
        observed_authority: Option<&str>,
    ) -> std::result::Result<Option<SignedHead>, Problem> {
        let from = old.map_or(1, |h| h.through.seq + 1);
        let invalid = || Problem::new(from, "Invalid signed activity checkpoint");
        let file = self.rel(&SignedHead::path(&device.id));
        if !real_dir(&self.dir(DIR)).map_err(|_| invalid())?
            || regular_file(&file, true, MAX_HEAD)
                .map_err(|_| invalid())?
                .is_none()
        {
            if let Some(h) = old {
                return Err(Problem::new(
                    h.through.seq.max(1),
                    "Missing activity checkpoint",
                ));
            }
            return Ok(None);
        }
        let bytes = read_regular(&file, MAX_HEAD).map_err(|_| invalid())?;
        let signed: SignedHead = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if !signed.verify(device, auth.root()) {
            return Err(invalid());
        }
        signed.head.check_order(old)?;
        // Ranges dated before the writer joined, or moved back to an older
        // audience, must not masquerade as legitimate pre-admission history.
        // Once this owner has accepted a window under a newer device
        // list, never allow an unseen range to select an older audience.
        // Expiring a previously received range is still legitimate.
        let mut position = observed_authority
            .or_else(|| {
                old.and_then(|h| h.parts.last())
                    .map(|p| p.authority.as_str())
            })
            .and_then(|epoch| auth.activity_position(&device.id, epoch))
            .unwrap_or_default();
        let mut advance = |first, authority: &str| {
            position = auth
                .activity_position(&device.id, authority)
                .filter(|epoch| *epoch >= position)
                .ok_or_else(|| {
                    Problem::new(first, "Invalid or stale activity membership history")
                })?;
            Ok::<_, Problem>(())
        };
        if let Some(expiry) = &signed.head.expired {
            if old.is_none_or(|h| expiry.through > h.through.seq) {
                advance(from, &expiry.authority)?;
            } else if old.is_some_and(|h| {
                h.expired
                    .as_ref()
                    .is_some_and(|e| expiry.through <= e.through && expiry != e)
                    || h.parts.iter().any(|part| {
                        part.last == expiry.through && part.authority != expiry.authority
                    })
            }) {
                return Err(Problem::new(
                    from,
                    "Changed activity expiry membership history",
                ));
            }
        }
        for part in &signed.head.parts {
            if old.is_none_or(|h| part.last > h.through.seq) {
                advance(part.first, &part.authority)?;
            }
        }
        Ok(Some(signed))
    }
}
