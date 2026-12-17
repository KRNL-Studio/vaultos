//! A tamper-evident activity log. Each line is one JSON entry that names the hash of the line
//! before it and is signed with an Ed25519 key whose seed is sealed in the vault. The vault
//! records the newest entry it has seen (its "head") at every save, so cutting the log short
//! or rewriting it is detected; only entries written after the last save can be lost unnoticed.
//! Entries hold names, actions and actors, never values.

use crate::crypto::{
    b64, hex, random_array, sha256_hex, signing_key, unb64, unb64_array, verify_ed25519,
};
use crate::error::{Error, Result};
use crate::format::AuditHead;
use crate::fs_safe::{read_regular, regular_file};
use crate::model::{now_iso, HUMAN};
use crate::secret::Key32;
use ed25519_dalek::Signer;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const FILE: &str = "audit-v4.log";
pub(crate) const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const MAX_LOG_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub seq: u64,
    pub at: String,
    pub actor: String,
    pub action: String,
    pub detail: String,
    pub prev: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

fn signed_bytes(vault_id: &str, e: &Entry) -> Result<Vec<u8>> {
    let mut unsigned = e.clone();
    unsigned.sig = None;
    let mut out = format!("vaultos/v4/audit\0{vault_id}\0").into_bytes();
    out.extend(serde_json::to_vec(&unsigned).map_err(|e| Error::Audit(e.to_string()))?);
    Ok(out)
}

// The v4 writer strips control characters, so this separator cannot
// occur in a legacy detail. JSON escapes it on disk. Keep the old
// 1024-character limit independently for both metadata and evidence.
pub(crate) const LOCAL_EVIDENCE: char = '\u{1f}';

pub(crate) fn has_local_evidence(action: &str) -> bool {
    matches!(action, "inject" | "resolve" | "run" | "import" | "reveal")
}

fn clean_detail(action: &str, detail: &str) -> String {
    if has_local_evidence(action) {
        if let Some((fields, evidence)) = detail.split_once(LOCAL_EVIDENCE) {
            return format!("{}{LOCAL_EVIDENCE}{}", clean(fields), clean(evidence));
        }
    }
    clean(detail)
}

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(1024)
        .collect()
}

pub fn public_key(seed: &Key32) -> [u8; 32] {
    signing_key(seed).verifying_key().to_bytes()
}

/// The last entry on disk and its head, read through `f` (opened for reading). `None` for an
/// empty log. A last line without its newline is a torn write and is refused.
fn tail(f: &mut std::fs::File, vault_id: &str, public: &[u8; 32]) -> Result<Option<AuditHead>> {
    use std::io::{Read, Seek, SeekFrom};
    let len = f
        .metadata()
        .map_err(Error::io("cannot read the audit log"))?
        .len();
    if len == 0 {
        return Ok(None);
    }
    // Entries are a few KiB at most (each text field is capped at 1,024 characters).
    let take = len.min(64 * 1024);
    f.seek(SeekFrom::Start(len - take))
        .map_err(Error::io("cannot read the audit log"))?;
    let mut buf = Vec::with_capacity(take as usize);
    f.take(take)
        .read_to_end(&mut buf)
        .map_err(Error::io("cannot read the audit log"))?;
    if buf.last() != Some(&b'\n') {
        return Err(Error::Audit("the last entry is incomplete".into()));
    }
    buf.pop();
    let start = buf.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    if start == 0 && take < len {
        return Err(Error::Audit("the last entry is too long".into()));
    }
    let line = std::str::from_utf8(&buf[start..])
        .map_err(|_| Error::Audit("the last entry is not UTF-8".into()))?;
    let e: Entry = serde_json::from_str(line)
        .map_err(|_| Error::Audit("the last entry is malformed".into()))?;
    let sig = unb64(e.sig.as_deref().unwrap_or(""), "signature")
        .map_err(|_| Error::Audit("the last entry is unsigned".into()))?;
    if !verify_ed25519(public, &signed_bytes(vault_id, &e)?, &sig) {
        return Err(Error::Audit(
            "the last entry has an invalid signature".into(),
        ));
    }
    Ok(Some(AuditHead {
        seq: e.seq,
        hash: sha256_hex(line.as_bytes()),
    }))
}

/// The log's lock: an exclusive `flock` on a companion file that is never renamed or
/// removed, so appends, resets and set-asides are serialised across processes even while
/// `audit-v4.log` itself is being replaced. Released when dropped.
#[derive(Debug)]
pub struct LogLock(#[allow(dead_code)] std::fs::File);

pub fn lock(dir: &Path) -> Result<LogLock> {
    let path = dir.join(format!(".{FILE}.flock"));
    regular_file(&path, true, 0)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let f = opts
        .open(&path)
        .map_err(Error::io("cannot open the audit log's lock"))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: flock on a descriptor this function owns; blocks only while another
        // process appends or resets.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(Error::Io {
                context: "cannot lock the audit log",
                source: std::io::Error::last_os_error(),
            });
        }
    }
    Ok(LogLock(f))
}

/// Appends one entry and returns the new head. `head` is the newest entry this process knows
/// of; the entry actually follows the last one on disk, read under the log's lock, so two
/// processes appending to one log keep a single chain. A last entry not signed by this vault
/// is refused rather than followed.
pub fn append(
    dir: &Path,
    vault_id: &str,
    seed: &Key32,
    head: Option<&AuditHead>,
    actor: &str,
    action: &str,
    detail: &str,
) -> Result<AuditHead> {
    let _lock = lock(dir)?;
    append_locked(dir, vault_id, seed, head, actor, action, detail)
}

fn append_locked(
    dir: &Path,
    vault_id: &str,
    seed: &Key32,
    head: Option<&AuditHead>,
    actor: &str,
    action: &str,
    detail: &str,
) -> Result<AuditHead> {
    let path = dir.join(FILE);
    regular_file(&path, true, MAX_LOG_BYTES)?;
    let mut opts = OpenOptions::new();
    // Only an initial append or an explicit reset may create a new chain.
    // Never let an append hide the disappearance of a known log.
    opts.read(true).append(true).create(head.is_none());
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(&path)
        .map_err(Error::io("cannot open the audit log"))?;
    let on_disk = tail(&mut f, vault_id, &public_key(seed))?;
    let after = match (&on_disk, head) {
        (disk, Some(h)) if disk.as_ref().map_or(0, |d| d.seq) < h.seq => {
            return Err(Error::Audit(
                "the log is shorter than this vault last saw".into(),
            ))
        }
        (Some(d), Some(h)) if d.seq == h.seq && d.hash != h.hash => {
            return Err(Error::Audit("the last entry was replaced".into()))
        }
        _ => on_disk,
    };
    let mut e = Entry {
        seq: after.as_ref().map_or(1, |h| h.seq + 1),
        at: now_iso(),
        actor: clean(actor),
        action: clean(action),
        detail: clean_detail(action, detail),
        prev: after
            .as_ref()
            .map_or_else(|| GENESIS.to_owned(), |h| h.hash.clone()),
        sig: None,
    };
    let sig = signing_key(seed).sign(&signed_bytes(vault_id, &e)?);
    e.sig = Some(b64(&sig.to_bytes()));
    let line = serde_json::to_string(&e).map_err(|e| Error::Audit(e.to_string()))?;
    f.write_all(format!("{line}\n").as_bytes())
        .map_err(Error::io("cannot write the audit log"))?;
    #[cfg(all(feature = "test-io", debug_assertions))]
    crate::fs_safe::test_io::step("audit");
    Ok(AuditHead {
        seq: e.seq,
        hash: sha256_hex(line.as_bytes()),
    })
}

/// Moves the log (if any) to `audit-v4.{label}-{time}-{random}.log`. Call under the lock.
fn set_aside(dir: &Path, label: &str) -> Result<()> {
    let from = dir.join(FILE);
    // Rename the directory entry itself, even if it is too large to
    // verify, a directory, or a link. Never open or follow the target.
    match std::fs::symlink_metadata(&from) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::io("cannot inspect the audit log")(e)),
        Ok(_) => {}
    }
    let stamp: String = now_iso().chars().filter(char::is_ascii_digit).collect();
    let to = dir.join(format!(
        "audit-v4.{label}-{stamp}-{}.log",
        hex(&random_array::<4>())
    ));
    std::fs::rename(&from, &to).map_err(Error::io("cannot set the audit log aside"))?;
    crate::fs_safe::sync_dir(dir)
}

/// Starts a new chain: sets the current log aside under `label` and writes its first entry.
pub fn restart(
    dir: &Path,
    vault_id: &str,
    seed: &Key32,
    label: &str,
    action: &str,
    detail: &str,
) -> Result<AuditHead> {
    let _lock = lock(dir)?;
    set_aside(dir, label)?;
    append_locked(dir, vault_id, seed, None, HUMAN, action, detail)
}

pub const RESET: &str = "audit_log_reset";

/// What [`reset`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reset {
    /// The log now verifies against the vault's anchor after all: nothing was reset.
    Continued(Option<AuditHead>),
    /// Another process reset it after this one unlocked; its new chain is followed.
    Adopted(AuditHead),
    /// The log was set aside and a new chain started.
    Restarted(AuditHead),
}

/// Handles a log that failed verification at unlock. Under the log's lock it checks again:
/// a log that now verifies against `anchor` continues; a new chain another process started
/// since `since` (this process's unlock time) is adopted, so two processes never set each
/// other's chain aside; otherwise the log is set aside and a new chain starts with an entry
/// naming the problem.
pub fn reset(
    dir: &Path,
    vault_id: &str,
    seed: &Key32,
    anchor: Option<&AuditHead>,
    problem: &str,
    since: &str,
) -> Result<Reset> {
    let _lock = lock(dir)?;
    let public = b64(&public_key(seed));
    if let Ok((report, _)) = verify(dir, vault_id, &public, anchor) {
        return Ok(Reset::Continued(report.head));
    }
    if let Ok((report, entries)) = verify(dir, vault_id, &public, None) {
        if let (Some(first), Some(head)) = (entries.first(), report.head) {
            if first.action == RESET && first.at.as_str() >= since {
                return Ok(Reset::Adopted(head));
            }
        }
    }
    set_aside(dir, "set-aside")?;
    append_locked(dir, vault_id, seed, None, HUMAN, RESET, problem).map(Reset::Restarted)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub entries: u64,
    pub head: Option<AuditHead>,
    /// Whether the vault's recorded head was found in the chain (None when not checked).
    pub anchored: Option<bool>,
}

/// How many signatures `verify` checks. Links are always checked from the first entry: any
/// change at or before the anchor alters the anchored hash, so after an anchor has been
/// checked once, signatures are needed only for the entries written since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signatures {
    All,
    AfterAnchor,
}

/// Reads and checks the chain: sequence, links and signatures. With `anchor` (the head the
/// vault recorded), also requires that entry to be present and unchanged.
pub fn verify(
    dir: &Path,
    vault_id: &str,
    public: &str,
    anchor: Option<&AuditHead>,
) -> Result<(Report, Vec<Entry>)> {
    verify_with(dir, vault_id, public, anchor, Signatures::All)
}

pub fn verify_with(
    dir: &Path,
    vault_id: &str,
    public: &str,
    anchor: Option<&AuditHead>,
    signatures: Signatures,
) -> Result<(Report, Vec<Entry>)> {
    let mut entries = Vec::new();
    let report = scan(dir, vault_id, public, anchor, signatures, |entry, _| {
        entries.push(entry);
    })?;
    Ok((report, entries))
}

/// Visit only the authenticated prefix, even when the next line is damaged.
/// Callers hold the log lock. Never interpolate untrusted line contents into errors.
pub(crate) fn scan(
    dir: &Path,
    vault_id: &str,
    public: &str,
    anchor: Option<&AuditHead>,
    signatures: Signatures,
    mut visit: impl FnMut(Entry, &AuditHead),
) -> Result<Report> {
    let public: [u8; 32] =
        unb64_array(public, "audit key").map_err(|_| Error::Audit("bad public key".into()))?;
    let path = dir.join(FILE);
    let bytes = match regular_file(&path, true, MAX_LOG_BYTES)? {
        None => Vec::new(),
        Some(_) => read_regular(&path, MAX_LOG_BYTES)?,
    };
    let mut head = AuditHead {
        seq: 0,
        hash: GENESIS.into(),
    };
    let mut anchored = anchor.map(|_| false);
    for raw in bytes.split_inclusive(|b| *b == b'\n') {
        let n = head.seq + 1;
        let line = raw
            .strip_suffix(b"\n")
            .ok_or_else(|| Error::Audit(format!("entry {n} is incomplete")))?;
        let e: Entry = serde_json::from_slice(line)
            .map_err(|_| Error::Audit(format!("entry {n} is malformed")))?;
        if e.at.len() > 40 || crate::model::parse_iso(&e.at).is_none() {
            return Err(Error::Audit(format!("entry {n} has an invalid time")));
        }
        if e.seq != n {
            return Err(Error::Audit(format!("entry {n} is out of sequence")));
        }
        if e.prev != head.hash {
            return Err(Error::Audit(format!(
                "entry {n} does not follow entry {}",
                head.seq
            )));
        }
        let check = signatures == Signatures::All || anchor.is_none_or(|a| n > a.seq);
        if check {
            // A signature covers the serialized fields. Require the writer's
            // exact line encoding too, including on an unanchored final line.
            if serde_json::to_vec(&e).ok().as_deref() != Some(line) {
                return Err(Error::Audit(format!("entry {n} has an altered encoding")));
            }
            let sig = unb64(e.sig.as_deref().unwrap_or(""), "signature")
                .map_err(|_| Error::Audit(format!("entry {n} is unsigned")))?;
            if !verify_ed25519(&public, &signed_bytes(vault_id, &e)?, &sig) {
                return Err(Error::Audit(format!("entry {n} has an invalid signature")));
            }
        }
        head = AuditHead {
            seq: n,
            hash: sha256_hex(line),
        };
        if let Some(a) = anchor.filter(|a| a.seq == n) {
            if *a != head {
                return Err(Error::Audit(format!(
                    "entry {n} was rewritten after the vault recorded it"
                )));
            }
            anchored = Some(true);
        }
        visit(e, &head);
    }
    if anchored == Some(false) {
        return Err(Error::Audit(format!(
            "entry {} is missing. The log was cut short or replaced",
            head.seq + 1
        )));
    }
    Ok(Report {
        entries: head.seq,
        head: (head.seq > 0).then_some(head),
        anchored,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, Key32, String) {
        let d = tempfile::tempdir().unwrap();
        let seed = Key32::random();
        let public = b64(&public_key(&seed));
        (d, seed, public)
    }

    #[test]
    fn a_chain_verifies_and_detects_edits() {
        let (d, seed, public) = setup();
        let vid = "00".repeat(16);
        let h1 = append(d.path(), &vid, &seed, None, "human", "reveal", "App/KEY").unwrap();
        let h2 = append(
            d.path(),
            &vid,
            &seed,
            Some(&h1),
            "agent:x",
            "inject",
            "App/KEY",
        )
        .unwrap();
        let (r, entries) = verify(d.path(), &vid, &public, Some(&h2)).unwrap();
        assert_eq!(r.entries, 2);
        assert_eq!(entries[1].actor, "agent:x");

        let path = d.path().join(FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("agent:x", "agent:y")).unwrap();
        assert!(
            verify(d.path(), &vid, &public, None).is_err(),
            "an edited entry fails its signature"
        );

        std::fs::write(&path, text.lines().next().unwrap().to_owned() + "\n").unwrap();
        assert!(
            verify(d.path(), &vid, &public, None).is_ok(),
            "a shortened log is still a valid chain"
        );
        assert!(
            verify(d.path(), &vid, &public, Some(&h2)).is_err(),
            "but not one the vault anchored further"
        );
    }

    #[test]
    fn a_different_key_or_vault_fails() {
        let (d, seed, _) = setup();
        let vid = "00".repeat(16);
        append(d.path(), &vid, &seed, None, "human", "reveal", "App/KEY").unwrap();
        let other = b64(&public_key(&Key32::random()));
        assert!(verify(d.path(), &vid, &other, None).is_err());
        let (_, _, public) = (0, 0, b64(&public_key(&seed)));
        assert!(verify(d.path(), &"11".repeat(16), &public, None).is_err());
    }

    #[test]
    fn control_characters_cannot_forge_lines() {
        let (d, seed, public) = setup();
        let vid = "00".repeat(16);
        append(
            d.path(),
            &vid,
            &seed,
            None,
            "human",
            "reveal",
            "x\n{\"seq\":2}",
        )
        .unwrap();
        let (r, _) = verify(d.path(), &vid, &public, None).unwrap();
        assert_eq!(r.entries, 1);
    }
}
