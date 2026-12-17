//! Audit is an optional, independent stream. Never put audit files in a
//! record manifest, excuse a record error, or make vault delivery depend on
//! this stream. The same verified Authority supplies the writers and owners.
use super::*;
use vaultos_core::activity::{Problem, SignedBatch, MAX_BATCH_BYTES, MAX_BATCH_ROWS};
use vaultos_core::format::AuditHead;

mod archive;
mod publish;
mod timeline;
pub use timeline::{read, Page, Row, Source};

const CONTEXT: &[u8] = b"vaultos/v4/sync-audit-head/1\0";
const RETAIN: usize = 32;
const PER_ROUND: usize = 8;
const MAX_CIPHER: u64 = 256 * 1024;
const MAX_SEQUENCE: u64 = 1 << 40;
const SKEW_MS: i128 = 15 * 60 * 1000;
pub const STATE_FILE: &str = "activity-state.enc";
pub const CACHE_DIR: &str = "activity-segments";
const DIR: &str = "audit";

/// A slot is never reused for a later range. Its path is derived, never
/// supplied by the sender. The public directory contains no event text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    first: u64,
    last: u64,
    digest: String,
    authority: String,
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
    fn check_order(&self, old: Option<&Self>) -> std::result::Result<(), Problem> {
        let mut next = self.origin.seq + 1;
        for p in &self.parts {
            if p.first < next
                || p.last < p.first
                || p.last - p.first >= MAX_BATCH_ROWS as u64
                || p.last > MAX_SEQUENCE
                || !is_hex(&p.digest, 64)
                || !is_hex(&p.authority, 64)
            {
                return Err(Problem::new(next, "Reordered or invalid activity range"));
            }
            next = p.last + 1;
        }
        if self.through.seq + 1 != next || (self.parts.is_empty() && self.through != self.origin) {
            return Err(Problem::new(next, "Truncated activity window"));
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
        let start = self.parts.first().map_or(next, |p| p.first);
        for part in &previous.parts {
            if !(part.last < start && self.parts.len() == RETAIN) && !self.parts.contains(part) {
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

    fn open(
        &self,
        keys: &Keys,
        part: &Part,
        bytes: &[u8],
    ) -> std::result::Result<Option<SignedBatch>, Problem> {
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
        if b.device != self.device
            || b.vault != self.vault
            || b.group != self.group
            || b.previous.seq != part.first - 1
            || b.last.seq != part.last
            || (b.last.seq == self.through.seq && b.last != self.through)
            || !signed.verify(&self.audit_key)
        {
            return Err(invalid());
        }
        Ok(Some(signed))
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
pub fn backup(dir: &Path, target: &Path) -> Result<()> {
    let file = dir.join(STATE_FILE);
    if regular_file(&file, true, MAX_VAULT_BYTES)?.is_none() {
        return Ok(());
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
            let bytes = read_regular(&item.path(), MAX_CIPHER)?;
            if !bytes.starts_with(b"age-encryption.org/v1\n") || sha256_hex(&bytes) != hash {
                return Err(failure());
            }
            atomic_write(&dest.join(name), &bytes)?;
        }
    }
    atomic_write(&target.join(STATE_FILE), &state)?;
    Ok(())
}

impl Sync {
    fn activity_head(
        &self,
        auth: &Authority,
        device: &Device,
        old: Option<&Head>,
    ) -> std::result::Result<Option<SignedHead>, Problem> {
        let from = old.map_or(1, |h| h.through.seq + 1);
        let invalid = || Problem::new(from, "Invalid signed activity checkpoint");
        let file = self.rel(&SignedHead::path(&device.id));
        if !real_dir(&self.dir(DIR)).map_err(|_| invalid())?
            || regular_file(&file, true, MAX_SMALL)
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
        let bytes = read_regular(&file, MAX_SMALL).map_err(|_| invalid())?;
        let signed: SignedHead = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if !signed.verify(device, auth.root()) {
            return Err(invalid());
        }
        signed.head.check_order(old)?;
        // Ranges dated before the writer joined, or moved back to an older
        // audience, must not masquerade as legitimate pre-admission history.
        let mut position = old
            .and_then(|h| h.parts.last())
            .and_then(|p| auth.activity_position(&device.id, &p.authority))
            .unwrap_or_default();
        for part in &signed.head.parts {
            if old.is_some_and(|h| part.last <= h.through.seq) {
                continue;
            }
            position = auth
                .activity_position(&device.id, &part.authority)
                .filter(|epoch| *epoch >= position)
                .ok_or_else(|| {
                    Problem::new(part.first, "Invalid or stale activity membership history")
                })?;
        }
        Ok(Some(signed))
    }
}
