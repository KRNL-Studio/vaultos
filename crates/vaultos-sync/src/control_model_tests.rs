//! Exhaustive small-model / table-driven tests for the persisted per-entry
//! control state machine under hostile Git hosts, restarts, and crashes after
//! every index write and Git step.

use super::*;
use std::process::Command;

const TEST_PW: &str = "synthetic-sync-password";
const MAX_RECOVERY_STEPS: usize = 12;

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} in {} failed: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn copy_dir_all(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("mkdir");
    for entry in std::fs::read_dir(src).expect("readdir") {
        let entry = entry.expect("entry");
        let ty = entry.file_type().expect("type");
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).expect("copy");
        }
    }
}

struct Node {
    store: Store,
    sync: Sync,
    id: String,
    code: String,
}

impl Node {
    fn create(root: &Path, name: &str) -> Self {
        let repo = root.join(format!("checkout-{name}"));
        let remote = root.join("remote.git");
        git::prepare(&repo, remote.to_str().expect("remote"), false).expect("prepare");
        let (store, sync, identity) = tests::device(root, name, &repo, name);
        Self {
            store,
            sync,
            id: str_of(&identity, "id").to_owned(),
            code: str_of(&identity, "code").to_owned(),
        }
    }

    fn open_clone(root: &Path, name: &str, id: &str, code: &str) -> Self {
        let dir = root.join(name);
        let repo = root.join(format!("checkout-{name}"));
        let remote = root.join("remote.git");
        run_git(
            &repo,
            &["remote", "set-url", "origin", remote.to_str().expect("url")],
        );
        let mut store = Store::new(&dir).expect("store");
        store
            .unlock(&vaultos_core::SecretString::new(TEST_PW), None)
            .expect("unlock");
        let sync = Sync::new(&dir, &repo);
        Self {
            store,
            sync,
            id: id.to_owned(),
            code: code.to_owned(),
        }
    }

    fn index(&self) -> Index {
        self.sync
            .read_index(&self.sync.keys(&self.store).expect("keys"))
            .expect("index")
    }

    fn restart(&mut self) {
        let repo = self.sync.repo().to_owned();
        self.sync = Sync::new(self.store.data_dir(), &repo);
    }

    fn push_ok(&mut self) -> Value {
        let out = self.sync.push_remote(&mut self.store, None).expect("push");
        assert_eq!(out["delivered"], true, "{out}");
        out
    }

    fn pull_ok(&mut self) {
        self.sync.pull_remote(&mut self.store, false).expect("pull");
    }

    fn set_receivepack(&self, cmd: Option<&str>) {
        match cmd {
            Some(c) => {
                run_git(
                    self.sync.repo(),
                    &["config", "remote.origin.receivepack", c],
                );
            }
            None => {
                let _ = Command::new("git")
                    .args(["config", "--unset", "remote.origin.receivepack"])
                    .current_dir(self.sync.repo())
                    .status();
            }
        }
    }

    fn reveal_example(&mut self, key: &str) -> Option<String> {
        self.store
            .reveal("Example", key, "human")
            .ok()
            .map(|r| r.value.expose().to_owned())
    }
}

/// Pre-paired `(Owner, Peer, Joining, remote.git)` snapshot copied into each
/// model run in a few milliseconds so hundreds of real-Git adversarial runs
/// complete well under a minute.
struct Template {
    dir: tempfile::TempDir,
    owner_id: String,
    owner_code: String,
    peer_id: String,
    peer_code: String,
    joining_id: String,
    joining_code: String,
    honest_main: String,
}

impl Template {
    fn build() -> Self {
        let dir = tempfile::tempdir().expect("template dir");
        let root = dir.path();
        assert!(Command::new("git")
            .args(["init", "--quiet", "--bare", "-b", "main"])
            .arg(root.join("remote.git"))
            .status()
            .expect("init bare")
            .success());
        let mut owner = Node::create(root, "Owner");
        tests::set(&mut owner.store, "BASE", "synthetic-base");
        owner.push_ok();
        let mut peer = Node::create(root, "Peer");
        peer.sync
            .approve(&mut peer.store, &owner.id, &owner.code)
            .expect("peer pin owner");
        assert_eq!(peer.push_ok()["pending"], true);
        owner.pull_ok();
        owner
            .sync
            .approve(&mut owner.store, &peer.id, &peer.code)
            .expect("owner approve peer");
        owner.push_ok();
        peer.pull_ok();
        peer.push_ok();
        owner.pull_ok();

        let mut joining = Node::create(root, "Joining");
        joining
            .sync
            .approve(&mut joining.store, &owner.id, &owner.code)
            .expect("joining pin owner");
        assert_eq!(joining.push_ok()["pending"], true);
        let joining_id = joining.id.clone();
        let joining_code = joining.code.clone();
        drop(joining);
        let _ = std::fs::remove_dir_all(root.join("Joining"));
        let _ = std::fs::remove_dir_all(root.join("checkout-Joining"));
        owner.pull_ok();
        peer.pull_ok();

        let honest_main = run_git(&root.join("remote.git"), &["rev-parse", "refs/heads/main"]);
        Self {
            dir,
            owner_id: owner.id,
            owner_code: owner.code,
            peer_id: peer.id,
            peer_code: peer.code,
            joining_id,
            joining_code,
            honest_main,
        }
    }

    fn spawn(&self, label: &str) -> World {
        let dir = tempfile::tempdir().expect("world dir");
        copy_dir_all(self.dir.path(), dir.path());
        let owner = Node::open_clone(dir.path(), "Owner", &self.owner_id, &self.owner_code);
        let peer = Node::open_clone(dir.path(), "Peer", &self.peer_id, &self.peer_code);
        World {
            label: label.to_owned(),
            dir,
            owner,
            peer,
            joining_id: self.joining_id.clone(),
            joining_code: self.joining_code.clone(),
            honest_main: self.honest_main.clone(),
            withheld: Vec::new(),
            forbidden_heads: BTreeSet::new(),
            peer_secrets: Vec::new(),
            peer_seq: 0,
            splice_seq: 0,
            step_log: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct CapturedEntry {
    head: String,
    exact_commit: String,
    devices_json: String,
    recipients_txt: String,
    target: String,
}

#[derive(Clone, Copy, Debug)]
enum HostBehavior {
    Accept,
    AcceptReportRejectKeep,
    AcceptReportRejectHide,
    Reject,
    ShowWithheldSplice,
    ShowWithheldExact,
    ShowWithheldDuringPush,
    Hide,
    ShowInvalid,
    PeerAdvance,
}

#[derive(Clone, Copy, Debug)]
enum ChangeKind {
    ApproveJoining,
    RolePeerOwner,
    RolePeerServer,
    ScopeOwnerOnly,
    RemovePeer,
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Change(ChangeKind),
    Cancel,
    DismissJoining,
    DismissPeer,
    Pull,
    Push,
    Restart,
}

struct World {
    label: String,
    dir: tempfile::TempDir,
    owner: Node,
    peer: Node,
    joining_id: String,
    joining_code: String,
    honest_main: String,
    withheld: Vec<CapturedEntry>,
    forbidden_heads: BTreeSet<String>,
    peer_secrets: Vec<(String, String)>,
    peer_seq: usize,
    splice_seq: usize,
    step_log: Vec<String>,
}

impl World {
    fn remote(&self) -> PathBuf {
        self.dir.path().join("remote.git")
    }

    fn main_head(&self) -> String {
        run_git(&self.remote(), &["rev-parse", "refs/heads/main"])
    }

    fn set_main(&self, sha: &str) {
        run_git(&self.remote(), &["update-ref", "refs/heads/main", sha]);
    }

    fn git_contains(&self, tip: &str, ancestor: &str) -> bool {
        Command::new("git")
            .args(["merge-base", "--is-ancestor", ancestor, tip])
            .current_dir(self.remote())
            .status()
            .expect("merge-base")
            .success()
    }

    fn stage_splice_on(&mut self, base: &str, files: &[(&str, &str)], msg: &str) -> String {
        self.splice_seq += 1;
        let remote = self.remote();
        let tmp_index = self
            .dir
            .path()
            .join(format!("splice-idx-{}", self.splice_seq));
        let run_idx = |args: &[&str]| -> String {
            let out = Command::new("git")
                .args(args)
                .current_dir(&remote)
                .env("GIT_INDEX_FILE", &tmp_index)
                .env("GIT_AUTHOR_NAME", "Host")
                .env("GIT_AUTHOR_EMAIL", "host@example.invalid")
                .env("GIT_COMMITTER_NAME", "Host")
                .env("GIT_COMMITTER_EMAIL", "host@example.invalid")
                .output()
                .expect("git plumbing");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        run_idx(&["read-tree", base]);
        for (rel, body) in files {
            let mut child = Command::new("git")
                .args(["hash-object", "-w", "--stdin"])
                .current_dir(&remote)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("hash-object");
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(body.as_bytes())
                .expect("write blob");
            let out = child.wait_with_output().expect("wait hash-object");
            assert!(out.status.success());
            let blob = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            run_idx(&[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("100644,{blob},{rel}"),
            ]);
        }
        let tree = run_idx(&["write-tree"]);
        let sha = run_idx(&["commit-tree", &tree, "-p", base, "-m", msg]);
        let _ = std::fs::remove_file(&tmp_index);
        sha
    }

    fn install_script(&mut self, body: &str) -> String {
        self.splice_seq += 1;
        let script = self
            .dir
            .path()
            .join(format!("host-hook-{}.sh", self.splice_seq));
        std::fs::write(&script, body).expect("write hook");
        let q = script.to_str().expect("script").replace('\'', "'\\''");
        format!("sh '{q}'")
    }

    fn capture_pending_entry(&mut self) {
        let idx = self.owner.index();
        let Some(t) = idx.transition.as_ref() else {
            return;
        };
        let Some(pending) = t.control.as_ref() else {
            return;
        };
        if pending.void.is_some() {
            return;
        }
        let Ok(hist) = t.control_history() else {
            return;
        };
        let Ok(change) = control::AccessChange::from_history(&hist) else {
            return;
        };
        let head = hist.head().to_owned();
        if self.withheld.iter().any(|w| w.head == head) {
            return;
        }
        let Some(prep) = pending.prepared.as_ref() else {
            return;
        };
        let exact_commit = prep.commit.clone();
        let devices_json = run_git(
            self.owner.sync.repo(),
            &["show", &format!("{exact_commit}:{AUTHORITY}")],
        );
        let recipients_txt = run_git(
            self.owner.sync.repo(),
            &["show", &format!("{exact_commit}:recipients.txt")],
        );
        // Pin the exact commit object in remote.git too so Host::ShowWithheldExact
        // can always expose it even when a previous push was rejected before upload.
        let _ = Command::new("git")
            .args([
                "push",
                "--quiet",
                self.remote().to_str().expect("remote"),
                &format!(
                    "{exact_commit}:refs/withheld/exact-{}",
                    self.withheld.len() + 1
                ),
            ])
            .current_dir(self.owner.sync.repo())
            .status();
        self.withheld.push(CapturedEntry {
            head,
            exact_commit,
            devices_json,
            recipients_txt,
            target: change.key().1.to_owned(),
        });
    }

    fn configure_host(&mut self, behavior: HostBehavior) {
        self.step_log.push(format!("host({behavior:?})"));
        let remote_q = self
            .remote()
            .to_str()
            .expect("remote")
            .replace('\'', "'\\''");
        match behavior {
            HostBehavior::Accept => {
                self.owner.set_receivepack(None);
                self.set_main(&self.honest_main);
            }
            HostBehavior::AcceptReportRejectKeep => {
                // Host actually receives and updates refs/heads/main, then returns
                // exit 1 so `git push` reports failure while the commit landed.
                let cmd = self.install_script("set -eu\ngit-receive-pack \"$@\"\nexit 1\n");
                self.owner.set_receivepack(Some(&cmd));
            }
            HostBehavior::AcceptReportRejectHide => {
                // Host receives the commit object, immediately rewinds main back to
                // the previous SHA, and returns exit 1 (accepted then withheld!).
                let cmd = self.install_script(&format!(
                    "set -eu\nold=$(git -C '{remote_q}' rev-parse refs/heads/main)\ngit-receive-pack \"$@\"\ngit -C '{remote_q}' update-ref refs/heads/main \"$old\"\nexit 1\n"
                ));
                self.owner.set_receivepack(Some(&cmd));
            }
            HostBehavior::Reject => {
                self.owner.set_receivepack(Some("false"));
            }
            HostBehavior::ShowWithheldSplice => {
                self.owner.set_receivepack(None);
                if let Some(w) = self.withheld.last().cloned() {
                    let base = self.honest_main.clone();
                    let sha = self.stage_splice_on(
                        &base,
                        &[
                            (AUTHORITY, &w.devices_json),
                            ("recipients.txt", &w.recipients_txt),
                        ],
                        "host shows spliced withheld entry",
                    );
                    self.set_main(&sha);
                }
            }
            HostBehavior::ShowWithheldExact => {
                self.owner.set_receivepack(None);
                if let Some(w) = self.withheld.last().cloned() {
                    if self.git_contains(&w.exact_commit, &self.honest_main) {
                        self.set_main(&w.exact_commit);
                    } else {
                        let base = self.honest_main.clone();
                        let sha = self.stage_splice_on(
                            &base,
                            &[
                                (AUTHORITY, &w.devices_json),
                                ("recipients.txt", &w.recipients_txt),
                            ],
                            "host shows spliced withheld fallback",
                        );
                        self.set_main(&sha);
                    }
                }
            }
            HostBehavior::ShowWithheldDuringPush => {
                if let Some(w) = self.withheld.last().cloned() {
                    let base = self.honest_main.clone();
                    let sha = self.stage_splice_on(
                        &base,
                        &[
                            (AUTHORITY, &w.devices_json),
                            ("recipients.txt", &w.recipients_txt),
                        ],
                        "host shows withheld during push",
                    );
                    let cmd = self.install_script(&format!(
                        "set -eu\ngit -C '{remote_q}' update-ref refs/heads/main '{sha}'\nexec git-receive-pack \"$@\"\n"
                    ));
                    self.owner.set_receivepack(Some(&cmd));
                } else {
                    self.owner.set_receivepack(Some("false"));
                }
            }
            HostBehavior::Hide => {
                self.owner.set_receivepack(None);
                self.set_main(&self.honest_main);
            }
            HostBehavior::ShowInvalid => {
                self.owner.set_receivepack(None);
                let base = self.honest_main.clone();
                let peer_manifest = format!("manifests/{}.json", self.peer.id);
                let sha = self.stage_splice_on(
                    &base,
                    &[(&peer_manifest, "{\"manifest\":{},\"signature\":\"bad\"}")],
                    "host serves forged manifest",
                );
                self.set_main(&sha);
            }
            HostBehavior::PeerAdvance => {
                // Legitimate peer pull + secret edit + push on top of honest_main.
                self.owner.set_receivepack(None);
                self.set_main(&self.honest_main);
                if self.peer.sync.git.head().as_deref() != Some(self.honest_main.as_str()) {
                    self.peer.pull_ok();
                }
                self.peer_seq += 1;
                let key = format!("PEER_SECRET_{}", self.peer_seq);
                let val = format!("synthetic-peer-value-{}", self.peer_seq);
                tests::set(&mut self.peer.store, &key, &val);
                self.peer.push_ok();
                self.peer_secrets.push((key, val));
                self.honest_main = self.main_head();
            }
        }
    }

    fn record_forbidden_if_done(&mut self, out: &Value, op: Op) {
        let canceled_done = out["canceled"] == true;
        let dismissed_target = out["dismissed"].as_str();
        if !canceled_done && dismissed_target.is_none() {
            return;
        }
        let idx = self.owner.index();
        for a in &idx.abandoned_heads {
            self.forbidden_heads.insert(a.head.clone());
        }
        if let Some(target) = dismissed_target {
            for w in &self.withheld {
                if w.target == target {
                    // Only forbid heads that are not already pinned in authority.
                    let pinned = self
                        .owner
                        .sync
                        .read_history()
                        .is_ok_and(|h| h.contains_head(&w.head));
                    if !pinned {
                        self.forbidden_heads.insert(w.head.clone());
                    }
                }
            }
        } else if matches!(op, Op::Cancel) {
            for w in &self.withheld {
                let pinned = self
                    .owner
                    .sync
                    .read_history()
                    .is_ok_and(|h| h.contains_head(&w.head));
                if !pinned {
                    self.forbidden_heads.insert(w.head.clone());
                }
            }
        }
    }

    fn run_op(&mut self, op: Op) -> Result<Value> {
        self.step_log.push(format!("op({op:?})"));
        let res = match op {
            Op::Change(kind) => match kind {
                ChangeKind::ApproveJoining => {
                    let st = self.owner.sync.approve(
                        &mut self.owner.store,
                        &self.joining_id,
                        &self.joining_code,
                    );
                    match st {
                        Ok(_) => self.owner.sync.push_remote(&mut self.owner.store, None),
                        Err(e) => Err(e),
                    }
                }
                ChangeKind::RolePeerOwner => {
                    self.owner
                        .sync
                        .set_role(&mut self.owner.store, &self.peer.id, Role::Owner)
                }
                ChangeKind::RolePeerServer => self.owner.sync.set_role(
                    &mut self.owner.store,
                    &self.peer.id,
                    Role::AgentServer,
                ),
                ChangeKind::ScopeOwnerOnly => self.owner.sync.scope_set(
                    &mut self.owner.store,
                    "Example",
                    &["Owner".to_owned()],
                ),
                ChangeKind::RemovePeer => self
                    .owner
                    .sync
                    .untrust_remote(&mut self.owner.store, &self.peer.id)
                    .map(|mut v| v["push"].take()),
            },
            Op::Cancel => self.owner.sync.cancel_control(&mut self.owner.store),
            Op::DismissJoining => self
                .owner
                .sync
                .dismiss_discard(&mut self.owner.store, &self.joining_id),
            Op::DismissPeer => self
                .owner
                .sync
                .dismiss_discard(&mut self.owner.store, &self.peer.id),
            Op::Pull => self.owner.sync.pull_remote(&mut self.owner.store, false),
            Op::Push => self.owner.sync.push_remote(&mut self.owner.store, None),
            Op::Restart => {
                self.owner.restart();
                Ok(json!({ "restarted": true }))
            }
        };
        self.capture_pending_entry();
        if let Ok(ref out) = res {
            self.record_forbidden_if_done(out, op);
        }
        // If an honest push or accept-report-reject-keep genuinely moved remote
        // main forward onto a commit descending from honest_main (and NOT one
        // of our host-injected invalid/splice refs), track honest_main.
        let cur_main = self.main_head();
        if self.owner.sync.git.head().as_deref() == Some(cur_main.as_str())
            && self.owner.index().unverified_pull.is_none()
            && self
                .owner
                .sync
                .read_history()
                .is_ok_and(|h| self.owner.index().authority.as_deref() == Some(h.head()))
        {
            self.honest_main = cur_main;
        }
        self.assert_invariants(&format!("after {op:?}: {res:?}"));
        res
    }

    fn assert_invariants(&mut self, context: &str) {
        // Invariant 1: No forbidden (already canceled/dismissed) head may EVER
        // appear in this device's pinned authority history.
        let idx = self.owner.index();
        if let Some(pinned) = idx.authority.as_deref() {
            if let Ok(auth) = self.owner.sync.read_history() {
                if auth.head() == pinned {
                    for bad in &self.forbidden_heads {
                        assert!(
                            !auth.contains_head(bad),
                            "[{}] INVARIANT 1 VIOLATION ({context}): pinned history accepted forbidden head {bad}\nsteps: {:?}",
                            self.label,
                            self.step_log
                        );
                    }
                }
            }
        }
        for bad in &self.forbidden_heads {
            assert_ne!(
                idx.authority.as_deref(),
                Some(bad.as_str()),
                "[{}] INVARIANT 1 VIOLATION ({context}): idx.authority == forbidden head {bad}\nsteps: {:?}",
                self.label,
                self.step_log
            );
        }

        // Atomicity invariant: a non-Void pending control transition must never
        // share its prepared head with a `canceling: true` discarded entry
        // (that split-brain state only occurs after a crash between two index
        // writes when replacing Pending(E) with PendingVoid(E)).
        if let Some(t) = &idx.transition {
            if t.control.as_ref().is_some_and(|p| p.void.is_none()) {
                if let Ok(staged_auth) = t.control_history() {
                    let h = staged_auth.head();
                    assert!(
                        !idx.discarded_changes
                            .iter()
                            .any(|d| d.canceling && d.heads.iter().any(|ah| ah.head == h)),
                        "[{}] ATOMICITY VIOLATION ({context}): head {h} is simultaneously Pending (non-Void) and Tracked (canceling: true)\nidx={idx:?}",
                        self.label
                    );
                }
            }
        }

        // Invariant 2: status_remote NEVER reports IN_SYNC while any entry is
        // still tracked (pending transition, discarded/delivered notice, or
        // unverified pull).
        let before_tracked = idx.transition.is_some()
            || !idx.discarded_changes.is_empty()
            || idx.unverified_pull.is_some();
        if let Ok(st) = self.owner.sync.status_remote(&mut self.owner.store) {
            let after_idx = self.owner.index();
            let after_tracked = after_idx.transition.is_some()
                || !after_idx.discarded_changes.is_empty()
                || after_idx.unverified_pull.is_some();
            if after_tracked {
                assert_ne!(
                    st["state"],
                    "IN_SYNC",
                    "[{}] INVARIANT 2 VIOLATION ({context}): status said IN_SYNC while tracked state remained: {st}\nidx={after_idx:?}\nsteps: {:?}",
                    self.label,
                    self.step_log
                );
            }
            if before_tracked && st["state"] == "IN_SYNC" {
                // Only legal if status() itself verified a valid commit or
                // reconciled an already-delivered transition, leaving zero
                // tracked state.
                assert!(
                    !after_tracked,
                    "[{}] INVARIANT 2 VIOLATION ({context}): IN_SYNC with leftover tracked state",
                    self.label
                );
            }
        }
    }

    /// Switch the host back to honest behavior and drive the owner to IN_SYNC
    /// using ONLY ordinary VaultOS commands (never manual Git!), then verify
    /// all 4 invariants including ReplayLater probes and Peer data retention.
    fn recover_and_verify_all_invariants(&mut self) {
        self.owner.set_receivepack(None);
        // Make the remote honest at the newest verified commit. If the owner
        // already verified & pinned a commit (e.g. via CONTROL_DELIVERED or
        // fast-forward crash) that the host later hid back to honest_main, the
        // remote starts honest at honest_main and owner's ordinary `push` sends
        // it back cleanly.
        self.set_main(&self.honest_main);
        self.owner.restart();

        let mut reached_in_sync = false;
        for step in 0..MAX_RECOVERY_STEPS {
            self.assert_invariants(&format!("recovery step {step}"));
            let st = self
                .owner
                .sync
                .status_remote(&mut self.owner.store)
                .expect("status during recovery");
            let state = str_of(&st, "state").to_owned();
            if state == "IN_SYNC" {
                reached_in_sync = true;
                break;
            }
            let idx = self.owner.index();
            match state.as_str() {
                "BEHIND_REMOTE"
                | "SIGNATURE_INVALID"
                | "GIT_HISTORY_DIVERGED"
                | "RECORDS_OUT_OF_SYNC" => {
                    let r = self.owner.sync.pull_remote(&mut self.owner.store, false);
                    self.step_log
                        .push(format!("recover.pull({state}) -> {r:?}"));
                    if r.is_ok() {
                        let cur = self.main_head();
                        if self.owner.sync.git.head().as_deref() == Some(cur.as_str()) {
                            self.honest_main = cur;
                        }
                    }
                    // If local records differ (outgoing edits), push next if pull had nothing incoming.
                    if state == "RECORDS_OUT_OF_SYNC" {
                        let _ = self.owner.sync.push_remote(&mut self.owner.store, None);
                        self.honest_main = self.main_head();
                    }
                }
                "UNPUSHED_COMMITS" | "LOCAL_SYNC_REPO_DIRTY" => {
                    if idx.has_unacknowledged_delivery() {
                        self.acknowledge_first_delivery(&idx);
                    } else {
                        let r = self.owner.sync.push_remote(&mut self.owner.store, None);
                        self.step_log
                            .push(format!("recover.push({state}) -> {r:?}"));
                        if r.as_ref().is_ok_and(|v| v["delivered"] == true) {
                            self.honest_main = self.main_head();
                        }
                    }
                }
                "CONTROL_PENDING" => {
                    let is_void_cancel = idx
                        .transition
                        .as_ref()
                        .and_then(|t| t.control.as_ref())
                        .and_then(|p| p.void.as_ref())
                        .is_some_and(|v| v.kind == control::VoidKind::Cancel);
                    let r = if is_void_cancel {
                        let out = self.owner.sync.cancel_control(&mut self.owner.store);
                        if let Ok(ref v) = out {
                            self.record_forbidden_if_done(v, Op::Cancel);
                        }
                        out
                    } else {
                        self.owner.sync.push_remote(&mut self.owner.store, None)
                    };
                    self.step_log
                        .push(format!("recover.pending({is_void_cancel}) -> {r:?}"));
                    if r.as_ref()
                        .is_ok_and(|v| v["delivered"] == true || v["canceled"] == true)
                    {
                        self.honest_main = self.main_head();
                    }
                }
                "CONTROL_DELIVERED" => {
                    self.acknowledge_first_delivery(&idx);
                }
                "CONTROL_DISCARDED" => {
                    if idx.discarded_changes.iter().any(|d| d.canceling) {
                        let out = self.owner.sync.cancel_control(&mut self.owner.store);
                        self.step_log.push(format!("recover.cancel -> {out:?}"));
                        if let Ok(ref v) = out {
                            self.record_forbidden_if_done(v, Op::Cancel);
                            if v["delivered"] == true || v["canceled"] == true {
                                self.honest_main = self.main_head();
                            }
                        }
                    } else if let Some(d) = idx.discarded_changes.first() {
                        let target = d.change.key().1.to_owned();
                        let out = self
                            .owner
                            .sync
                            .dismiss_discard(&mut self.owner.store, &target);
                        self.step_log
                            .push(format!("recover.dismiss({target}) -> {out:?}"));
                        if let Ok(ref v) = out {
                            self.record_forbidden_if_done(v, Op::DismissJoining);
                            if v["delivered"] == true || v["dismissed"].is_string() {
                                self.honest_main = self.main_head();
                            }
                        }
                    }
                }
                other => {
                    panic!(
                        "[{}] Unexpected recovery state {other}: {st}\nsteps: {:?}",
                        self.label, self.step_log
                    );
                }
            }
        }
        assert!(
            reached_in_sync,
            "[{}] INVARIANT 3 VIOLATION: failed to reach IN_SYNC within {MAX_RECOVERY_STEPS} ordinary VaultOS steps.\nstatus={:?}\nidx={:?}\nsteps={:?}",
            self.label,
            self.owner.sync.status_remote(&mut self.owner.store),
            self.owner.index(),
            self.step_log
        );

        let final_idx = self.owner.index();
        assert!(final_idx.transition.is_none());
        assert!(final_idx.discarded_changes.is_empty());
        assert!(final_idx.unverified_pull.is_none());

        // Every captured prepared entry must be in EXACTLY ONE terminal state:
        // pinned in authority OR recorded in abandoned_heads (never both, never neither).
        let final_auth = self.owner.sync.read_history().expect("final history");
        for w in &self.withheld {
            let in_auth = final_auth.contains_head(&w.head);
            let in_abandoned = final_idx.abandoned_heads.iter().any(|a| a.head == w.head);
            assert!(
                in_auth ^ in_abandoned,
                "[{}] Entry {} must be in exactly one terminal state (in_auth={in_auth}, in_abandoned={in_abandoned})\nsteps={:?}",
                self.label,
                w.head,
                self.step_log
            );
        }

        // Invariant 1 (ReplayLater probe): for every forbidden head, host
        // replays it both by splicing onto current main AND by rewinding main
        // to the exact commit; owner MUST refuse and then recover back to
        // IN_SYNC without manual Git once host stops replaying!
        let saved_main = self.main_head();
        let forbidden_entries: Vec<CapturedEntry> = self
            .withheld
            .iter()
            .filter(|w| self.forbidden_heads.contains(&w.head))
            .cloned()
            .collect();
        for w in forbidden_entries {
            // Probe A: splice onto current main.
            let spliced = self.stage_splice_on(
                &saved_main,
                &[
                    (AUTHORITY, &w.devices_json),
                    ("recipients.txt", &w.recipients_txt),
                ],
                "replay forbidden head probe",
            );
            self.set_main(&spliced);
            let err = self
                .owner
                .sync
                .pull_remote(&mut self.owner.store, false)
                .expect_err("forbidden head replay MUST be refused");
            assert_eq!(
                err.code, "SIGNATURE_INVALID",
                "[{}] expected SIGNATURE_INVALID on replay of {}, got {err}",
                self.label, w.head
            );
            self.assert_invariants("after splice replay probe");
            // Host stops replaying -> pull recovers cleanly to IN_SYNC!
            self.set_main(&saved_main);
            self.owner.pull_ok();
            assert_eq!(
                self.owner
                    .sync
                    .status_remote(&mut self.owner.store)
                    .expect("status")["state"],
                "IN_SYNC",
                "[{}] failed to recover to IN_SYNC after rejected replay probe",
                self.label
            );

            // Probe B: rewind remote to exact withheld commit.
            self.set_main(&w.exact_commit);
            let _ = self.owner.sync.pull_remote(&mut self.owner.store, false);
            self.assert_invariants("after rewind replay probe");
            self.set_main(&saved_main);
            self.owner.pull_ok();
            assert_eq!(
                self.owner
                    .sync
                    .status_remote(&mut self.owner.store)
                    .expect("status")["state"],
                "IN_SYNC"
            );
        }

        // Invariant 4: No other device's legitimate change is ever lost.
        for (key, expected) in &self.peer_secrets {
            let actual = self.owner.reveal_example(key);
            assert_eq!(
                actual.as_deref(),
                Some(expected.as_str()),
                "[{}] INVARIANT 4 VIOLATION: lost peer secret {key}\nsteps={:?}",
                self.label,
                self.step_log
            );
        }
    }

    fn acknowledge_first_delivery(&mut self, idx: &Index) {
        if let Some(d) = idx.discarded_changes.iter().find(|d| d.delivered_on_remote) {
            let out = if d.canceling {
                self.owner.sync.cancel_control(&mut self.owner.store)
            } else {
                self.owner
                    .sync
                    .dismiss_discard(&mut self.owner.store, d.change.key().1)
            };
            self.step_log
                .push(format!("recover.ack_delivered -> {out:?}"));
            let out = out.expect("ack delivered");
            if out["canceled"] == true || out["dismissed"].is_string() {
                self.record_forbidden_if_done(&out, Op::Cancel);
                self.honest_main = self.main_head();
            } else {
                assert_eq!(out["deliveredOnRemote"], true, "{out}");
                assert_eq!(out["pinned"], true, "{out}");
                assert!(
                    !str_of(&out, "undoCommand").is_empty(),
                    "must name undo command: {out}"
                );
            }
        }
    }
}

const MIDDLE_OPS: &[(&str, Op)] = &[
    ("cancel", Op::Cancel),
    ("dismiss", Op::DismissJoining),
    ("pull", Op::Pull),
    ("push", Op::Push),
    ("retry_same", Op::Change(ChangeKind::ApproveJoining)),
    ("retry_other", Op::Change(ChangeKind::RolePeerOwner)),
];

fn run_matrix_b_slice(start_tracked: bool, hosts: &[(&str, HostBehavior)]) {
    let tpl = Template::build();
    let start_name = if start_tracked { "tracked" } else { "pending" };
    for (mh_name, mh) in hosts {
        for (op_name, op) in MIDDLE_OPS {
            let mut w = tpl.spawn(&format!("B:{start_name}->{mh_name}+{op_name}->hide"));
            w.configure_host(HostBehavior::AcceptReportRejectHide);
            let _ = w.run_op(Op::Change(ChangeKind::ApproveJoining));
            if start_tracked {
                // Peer pushes a legitimate secret so owner's next pull transitions
                // Pending -> Tracked.
                w.configure_host(HostBehavior::PeerAdvance);
                let _ = w.run_op(Op::Pull);
            }
            w.configure_host(*mh);
            let _ = w.run_op(*op);
            let _ = w.run_op(Op::Restart);
            w.configure_host(HostBehavior::Hide);
            let _ = w.run_op(Op::Pull);
            w.configure_host(HostBehavior::PeerAdvance);
            let _ = w.run_op(Op::Pull);
            w.recover_and_verify_all_invariants();
        }
    }
}

/// Matrix A: Every initial host delivery mode × every follow-up operation + restart.
#[test]
fn control_model_matrix_initial_delivery_modes() {
    let tpl = Template::build();
    let initial_modes = [
        ("accept", HostBehavior::Accept),
        (
            "accept_report_reject_keep",
            HostBehavior::AcceptReportRejectKeep,
        ),
        (
            "accept_report_reject_hide",
            HostBehavior::AcceptReportRejectHide,
        ),
        ("reject", HostBehavior::Reject),
    ];
    for (im_name, im) in initial_modes {
        for (op_name, op) in MIDDLE_OPS {
            let mut w = tpl.spawn(&format!("A:{im_name}->{op_name}"));
            w.configure_host(im);
            let _ = w.run_op(Op::Change(ChangeKind::ApproveJoining));
            let _ = w.run_op(Op::Restart);
            let _ = w.run_op(*op);
            let _ = w.run_op(Op::Restart);
            w.recover_and_verify_all_invariants();
        }
    }
}

/// Matrix B1a: From withheld Pending, host exposes spliced/exact withheld entry × every op.
#[test]
fn control_model_matrix_pending_show_withheld() {
    run_matrix_b_slice(
        false,
        &[
            ("show_splice", HostBehavior::ShowWithheldSplice),
            ("show_exact", HostBehavior::ShowWithheldExact),
        ],
    );
}

/// Matrix B1b: From withheld Pending, host exposes on push or forges manifest × every op.
#[test]
fn control_model_matrix_pending_show_on_push_and_invalid() {
    run_matrix_b_slice(
        false,
        &[
            ("show_on_push", HostBehavior::ShowWithheldDuringPush),
            ("show_invalid", HostBehavior::ShowInvalid),
        ],
    );
}

/// Matrix B2a: From withheld Pending, host honest/rejects × every op.
#[test]
fn control_model_matrix_pending_honest_and_reject() {
    run_matrix_b_slice(
        false,
        &[
            ("honest", HostBehavior::Accept),
            ("reject", HostBehavior::Reject),
        ],
    );
}

/// Matrix B2b: From withheld Pending, host hides-after-accept / peer races × every op.
#[test]
fn control_model_matrix_pending_hide_and_peer_races() {
    run_matrix_b_slice(
        false,
        &[
            ("accept_err_hide", HostBehavior::AcceptReportRejectHide),
            ("peer_advance", HostBehavior::PeerAdvance),
        ],
    );
}

/// Matrix B3a: From Tracked (discarded), host exposes spliced/exact withheld entry × every op.
#[test]
fn control_model_matrix_tracked_show_withheld() {
    run_matrix_b_slice(
        true,
        &[
            ("show_splice", HostBehavior::ShowWithheldSplice),
            ("show_exact", HostBehavior::ShowWithheldExact),
        ],
    );
}

/// Matrix B3b: From Tracked (discarded), host exposes on push or forges manifest × every op.
#[test]
fn control_model_matrix_tracked_show_on_push_and_invalid() {
    run_matrix_b_slice(
        true,
        &[
            ("show_on_push", HostBehavior::ShowWithheldDuringPush),
            ("show_invalid", HostBehavior::ShowInvalid),
        ],
    );
}

/// Matrix B4a: From Tracked (discarded), host honest/rejects × every op.
#[test]
fn control_model_matrix_tracked_honest_and_reject() {
    run_matrix_b_slice(
        true,
        &[
            ("honest", HostBehavior::Accept),
            ("reject", HostBehavior::Reject),
        ],
    );
}

/// Matrix B4b: From Tracked (discarded), host hides-after-accept / peer races × every op.
#[test]
fn control_model_matrix_tracked_hide_and_peer_races() {
    run_matrix_b_slice(
        true,
        &[
            ("accept_err_hide", HostBehavior::AcceptReportRejectHide),
            ("peer_advance", HostBehavior::PeerAdvance),
        ],
    );
}

/// Matrix C: Multi-round adversarial sequences targeting subtle state-machine
/// loops (show-then-hide during cancel/dismiss, passive status poll during
/// transient withheld flash, repeated void races, invalid pull recovery).
#[test]
fn control_model_scripted_adversarial_sequences() {
    type Step = (Option<HostBehavior>, Option<Op>);
    let tpl = Template::build();
    let scripted: &[(&str, &[Step])] = &[
        (
            "status_poll_during_transient_show_exact_never_accepts_or_diverges",
            &[
                (
                    Some(HostBehavior::AcceptReportRejectHide),
                    Some(Op::Change(ChangeKind::ApproveJoining)),
                ),
                (Some(HostBehavior::ShowWithheldExact), Some(Op::Restart)),
                (Some(HostBehavior::Hide), Some(Op::Restart)),
                (Some(HostBehavior::PeerAdvance), Some(Op::Pull)),
                (Some(HostBehavior::Accept), Some(Op::Cancel)),
            ],
        ),
        (
            "show_on_push_cancel_then_hide_then_cancel",
            &[
                (
                    Some(HostBehavior::AcceptReportRejectHide),
                    Some(Op::Change(ChangeKind::ApproveJoining)),
                ),
                (Some(HostBehavior::ShowWithheldDuringPush), Some(Op::Cancel)),
                (Some(HostBehavior::Hide), Some(Op::Pull)),
                (Some(HostBehavior::Accept), Some(Op::Cancel)),
            ],
        ),
        (
            "show_on_push_dismiss_then_hide_then_dismiss",
            &[
                (
                    Some(HostBehavior::Reject),
                    Some(Op::Change(ChangeKind::ApproveJoining)),
                ),
                (Some(HostBehavior::PeerAdvance), Some(Op::Pull)),
                (
                    Some(HostBehavior::ShowWithheldDuringPush),
                    Some(Op::DismissJoining),
                ),
                (Some(HostBehavior::Hide), Some(Op::Pull)),
                (Some(HostBehavior::Accept), Some(Op::DismissJoining)),
            ],
        ),
        (
            "void_accept_report_reject_keep_recovers_on_cancel_and_pull",
            &[
                (
                    Some(HostBehavior::Reject),
                    Some(Op::Change(ChangeKind::ApproveJoining)),
                ),
                (Some(HostBehavior::AcceptReportRejectKeep), Some(Op::Cancel)),
                (None, Some(Op::Restart)),
                (Some(HostBehavior::Accept), Some(Op::Pull)),
            ],
        ),
        (
            "void_accept_report_reject_hide_then_peer_push_then_cancel",
            &[
                (
                    Some(HostBehavior::Reject),
                    Some(Op::Change(ChangeKind::ApproveJoining)),
                ),
                (Some(HostBehavior::AcceptReportRejectHide), Some(Op::Cancel)),
                (None, Some(Op::Restart)),
                (Some(HostBehavior::PeerAdvance), Some(Op::Cancel)),
                (Some(HostBehavior::Accept), Some(Op::Pull)),
                (Some(HostBehavior::Accept), Some(Op::Cancel)),
            ],
        ),
        (
            "withheld_pulled_control_delivered_then_hidden_then_ack_push",
            &[
                (
                    Some(HostBehavior::AcceptReportRejectHide),
                    Some(Op::Change(ChangeKind::ApproveJoining)),
                ),
                (Some(HostBehavior::Reject), Some(Op::Cancel)),
                (Some(HostBehavior::ShowWithheldSplice), Some(Op::Pull)),
                (None, Some(Op::Restart)),
                (Some(HostBehavior::Hide), Some(Op::Push)),
                (None, Some(Op::Cancel)),
                (Some(HostBehavior::Hide), Some(Op::Push)),
            ],
        ),
        (
            "invalid_pull_then_hide_then_cancel_and_push",
            &[
                (
                    Some(HostBehavior::Reject),
                    Some(Op::Change(ChangeKind::ApproveJoining)),
                ),
                (Some(HostBehavior::ShowInvalid), Some(Op::Pull)),
                (None, Some(Op::Restart)),
                (Some(HostBehavior::Hide), Some(Op::Cancel)),
            ],
        ),
        (
            "invalid_pull_then_peer_advance_then_push_then_pull",
            &[
                (
                    Some(HostBehavior::Reject),
                    Some(Op::Change(ChangeKind::ApproveJoining)),
                ),
                (Some(HostBehavior::ShowInvalid), Some(Op::Pull)),
                (Some(HostBehavior::PeerAdvance), Some(Op::Push)),
                (Some(HostBehavior::Accept), Some(Op::Pull)),
                (Some(HostBehavior::Accept), Some(Op::DismissJoining)),
            ],
        ),
        (
            "failed_cancel_then_explicit_retry_same_entry_delivers",
            &[
                (
                    Some(HostBehavior::Reject),
                    Some(Op::Change(ChangeKind::ApproveJoining)),
                ),
                (Some(HostBehavior::Reject), Some(Op::Cancel)),
                (Some(HostBehavior::PeerAdvance), Some(Op::Pull)),
                (
                    Some(HostBehavior::Accept),
                    Some(Op::Change(ChangeKind::ApproveJoining)),
                ),
            ],
        ),
        (
            "failed_role_owner_then_retry_role_server_abandons_first",
            &[
                (
                    Some(HostBehavior::Reject),
                    Some(Op::Change(ChangeKind::RolePeerOwner)),
                ),
                (Some(HostBehavior::PeerAdvance), Some(Op::Pull)),
                (
                    Some(HostBehavior::Accept),
                    Some(Op::Change(ChangeKind::RolePeerServer)),
                ),
            ],
        ),
    ];

    for (name, steps) in scripted {
        let mut w = tpl.spawn(&format!("C:{name}"));
        for (h, op) in *steps {
            if let Some(h) = h {
                w.configure_host(*h);
            }
            if let Some(op) = op {
                let _ = w.run_op(*op);
            }
        }
        w.recover_and_verify_all_invariants();
    }
}

/// Exhaustive crash matrix: simulate a process crash right after EVERY index
/// write and EVERY Git step across staging, build, push, fast-forward, discard,
/// reconcile, atomic Void staging, Void delivery, and UnverifiedPull, paired
/// with post-crash host states and verified against all 4 invariants.
#[test]
fn control_state_machine_crash_after_every_index_write_and_git_step() {
    let tpl = Template::build();

    // C01: Crash after stage_control writes Pending(prepared: None).
    for post in [HostBehavior::Accept, HostBehavior::PeerAdvance] {
        let mut w = tpl.spawn(&format!("C01:{post:?}"));
        w.owner
            .sync
            .approve(&mut w.owner.store, &w.joining_id, &w.joining_code)
            .expect("stage pending");
        assert!(w.owner.index().transition.is_some());
        w.owner.restart();
        w.configure_host(post);
        w.assert_invariants("C01 post-crash");
        w.recover_and_verify_all_invariants();
    }

    // C02: Crash after build_control creates detached worktree + commit C1,
    // before write_index records prepared: Some(C1).
    {
        let mut w = tpl.spawn("C02:after_build_before_prepared_index");
        w.owner
            .sync
            .approve(&mut w.owner.store, &w.joining_id, &w.joining_code)
            .expect("stage");
        let keys = w.owner.sync.keys(&w.owner.store).expect("keys");
        let idx = w.owner.index();
        let t = idx.transition.as_ref().expect("t");
        let dir = w.owner.sync.stage_dir(t).expect("dir");
        let checkout = dir.join("checkout");
        let stage = Sync::new(&dir, &checkout);
        let _prep = w
            .owner
            .sync
            .build_control(&w.owner.store, &keys, &stage, idx.clone(), None)
            .expect("build_control");
        // Crash before write_index records prepared = Some(prep).
        assert!(w
            .owner
            .index()
            .transition
            .as_ref()
            .and_then(|t| t.control.as_ref())
            .expect("pending")
            .prepared
            .is_none());
        w.owner.restart();
        w.assert_invariants("C02 post-crash");
        w.recover_and_verify_all_invariants();
    }

    // C03: Crash after prepare_control writes prepared: Some(C1) before git push.
    for post in [
        HostBehavior::Accept,
        HostBehavior::PeerAdvance,
        HostBehavior::ShowWithheldSplice,
    ] {
        let mut w = tpl.spawn(&format!("C03:{post:?}"));
        w.owner
            .sync
            .approve(&mut w.owner.store, &w.joining_id, &w.joining_code)
            .expect("stage");
        let _staged = w
            .owner
            .sync
            .prepare_control(&w.owner.store, None)
            .expect("prepare");
        w.capture_pending_entry();
        w.owner.restart();
        w.configure_host(post);
        w.assert_invariants("C03 post-crash");
        w.recover_and_verify_all_invariants();
    }

    // C04: Crash right after git push lands C1 on remote, before fast_forward &
    // write_json(accepted).
    for op in [Op::Pull, Op::Push, Op::Cancel] {
        let mut w = tpl.spawn(&format!("C04:after_git_push->{op:?}"));
        w.owner
            .sync
            .approve(&mut w.owner.store, &w.joining_id, &w.joining_code)
            .expect("stage");
        let staged = w
            .owner
            .sync
            .prepare_control(&w.owner.store, None)
            .expect("prepare")
            .expect("staged");
        w.capture_pending_entry();
        let c1 = staged
            .commit
            .as_ref()
            .and_then(|c| c.sha.clone())
            .expect("sha");
        assert!(w.owner.sync.git.push_control(&w.honest_main, &c1).ok);
        w.honest_main = w.main_head();
        // Crash BEFORE fast_forward and BEFORE write_json(accepted)!
        w.owner.restart();
        let res = w.run_op(op);
        if matches!(op, Op::Cancel) {
            let v = res.expect("cancel detects delivered");
            assert_eq!(v["canceled"], false, "{v}");
            assert_eq!(v["deliveredOnRemote"], true, "{v}");
            assert_eq!(v["pinned"], true, "{v}");
        }
        w.recover_and_verify_all_invariants();
    }

    // C05: Crash right after git.fast_forward(C1) moves HEAD=C1, BEFORE
    // write_json(accepted) — tested under BOTH honest remote AND host rewinding
    // remote back to Base!
    for hide_after_ff in [false, true] {
        for op in [Op::Pull, Op::Push, Op::Cancel] {
            let mut w = tpl.spawn(&format!("C05:after_ff(hide={hide_after_ff})->{op:?}"));
            w.owner
                .sync
                .approve(&mut w.owner.store, &w.joining_id, &w.joining_code)
                .expect("stage");
            let staged = w
                .owner
                .sync
                .prepare_control(&w.owner.store, None)
                .expect("prepare")
                .expect("staged");
            w.capture_pending_entry();
            let c1 = staged
                .commit
                .as_ref()
                .and_then(|c| c.sha.clone())
                .expect("sha");
            assert!(w.owner.sync.git.push_control(&w.honest_main, &c1).ok);
            w.owner.sync.git.fast_forward(&c1).expect("ff");
            if hide_after_ff {
                // Host rewinds remote back to honest_main right after crash!
                w.set_main(&w.honest_main);
            } else {
                w.honest_main = w.main_head();
            }
            // Crash BEFORE write_json(accepted)!
            w.owner.restart();
            let res = w.run_op(op);
            if matches!(op, Op::Cancel) {
                let v = res.expect("cancel finishes fast-forwarded delivery");
                assert_eq!(v["deliveredOnRemote"], true, "{v}");
                assert_eq!(v["pinned"], true, "{v}");
            }
            w.recover_and_verify_all_invariants();
        }
    }

    // C06: Crash right after write_json(accepted) before remove_stage & audit flush.
    {
        let mut w = tpl.spawn("C06:after_accepted_write_before_cleanup");
        w.owner
            .sync
            .approve(&mut w.owner.store, &w.joining_id, &w.joining_code)
            .expect("stage");
        let staged = w
            .owner
            .sync
            .prepare_control(&w.owner.store, None)
            .expect("prepare")
            .expect("staged");
        w.capture_pending_entry();
        let out = w.owner.sync.deliver(&staged);
        assert_eq!(out["delivered"], true, "{out}");
        w.honest_main = w.main_head();
        // Crash BEFORE flush_control_audit!
        assert!(!w.owner.index().control_audit.is_empty());
        w.owner.restart();
        w.owner
            .sync
            .flush_control_audit(&mut w.owner.store)
            .expect("flush audit after restart");
        assert!(w.owner.index().control_audit.is_empty());
        w.recover_and_verify_all_invariants();
    }

    // C07: Crash right after write_json(discarded) on lost race before audit flush.
    {
        let mut w = tpl.spawn("C07:after_discarded_write_before_audit");
        w.owner
            .sync
            .approve(&mut w.owner.store, &w.joining_id, &w.joining_code)
            .expect("stage");
        let staged = w
            .owner
            .sync
            .prepare_control(&w.owner.store, None)
            .expect("prepare")
            .expect("staged");
        w.capture_pending_entry();
        w.configure_host(HostBehavior::PeerAdvance);
        let out = w.owner.sync.deliver(&staged);
        assert_eq!(out["discarded"], true, "{out}");
        // Crash before flush_control_audit!
        w.owner.restart();
        w.assert_invariants("C07 post-crash");
        w.recover_and_verify_all_invariants();
    }

    // C08: Crash right after reconcile_control(Observe) marks superseded: true
    // + Tracked(E) before check verifies pulled commit.
    for post in [
        HostBehavior::PeerAdvance,
        HostBehavior::ShowWithheldSplice,
        HostBehavior::ShowInvalid,
    ] {
        let mut w = tpl.spawn(&format!("C08:after_reconcile_observe({post:?})"));
        w.configure_host(HostBehavior::AcceptReportRejectHide);
        let _ = w.run_op(Op::Change(ChangeKind::ApproveJoining));
        w.configure_host(post);
        w.owner.sync.fetch_refs().expect("fetch_refs");
        let head_before = w.owner.sync.git.head();
        let prep = w.owner.sync.prepare_ff(&w.owner.store);
        if matches!(post, HostBehavior::ShowInvalid) {
            let err = prep.expect_err("verify-before-move must refuse invalid commit");
            assert_eq!(err.code, "SIGNATURE_INVALID", "{err}");
            assert_eq!(
                w.owner.sync.git.head(),
                head_before,
                "failed verification must leave HEAD untouched"
            );
        } else {
            prep.expect("prepare_ff");
            w.owner.sync.merge_fetched().expect("merge_fetched");
        }
        // Crash BEFORE reload_and_pull / check!
        w.owner.restart();
        w.assert_invariants("C08 post-crash");
        if matches!(post, HostBehavior::ShowInvalid) {
            w.configure_host(HostBehavior::Hide);
        }
        w.recover_and_verify_all_invariants();
    }

    // C09-C14: Crash points throughout the Void lifecycle (stage_control_with_void,
    // build_control, prepare_control, git push, git fast_forward, accepted write).
    for crash_stage in [
        "stage",
        "build",
        "prepare",
        "push",
        "fast_forward_keep",
        "fast_forward_hide",
    ] {
        let mut w = tpl.spawn(&format!("C09-C14:void_{crash_stage}"));
        w.configure_host(HostBehavior::AcceptReportRejectHide);
        let _ = w.run_op(Op::Change(ChangeKind::ApproveJoining));
        let keys = w.owner.sync.keys(&w.owner.store).expect("keys");
        let pending_hist = w
            .owner
            .index()
            .transition
            .expect("pending")
            .control_history()
            .expect("hist");
        let change = control::AccessChange::from_history(&pending_hist).expect("change");
        let head = control::AbandonedHead {
            head: pending_hist.head().to_owned(),
            previous: pending_hist.previous_head().to_owned(),
        };
        let d = control::Discarded {
            change: change.clone(),
            heads: vec![head.clone()],
            canceling: true,
            delivered_on_remote: false,
        };
        let mut checked = w
            .owner
            .sync
            .check(&w.owner.store, true, &BTreeSet::new())
            .expect("check")
            .require_clean()
            .expect("clean");
        checked
            .authority
            .as_mut()
            .expect("auth")
            .append(
                &keys,
                Change::Void {
                    abandoned: head.head.clone(),
                },
            )
            .expect("append void");
        w.owner.set_receivepack(None);
        w.owner
            .sync
            .stage_control_with_void(
                &keys,
                &checked,
                BTreeMap::new(),
                Some(control::VoidPlan {
                    kind: control::VoidKind::Cancel,
                    target: w.joining_id.clone(),
                    replacing: vec![d],
                    rewind_delivered: false,
                }),
                Some((change, vec![head])),
            )
            .expect("atomic void stage");

        match crash_stage {
            "stage" => {}
            "build" => {
                let idx = w.owner.index();
                let t = idx.transition.as_ref().expect("t");
                let dir = w.owner.sync.stage_dir(t).expect("dir");
                let stage = Sync::new(&dir, &dir.join("checkout"));
                let _ = w
                    .owner
                    .sync
                    .build_control(&w.owner.store, &keys, &stage, idx.clone(), None)
                    .expect("build void");
            }
            "prepare" => {
                let _ = w
                    .owner
                    .sync
                    .prepare_control(&w.owner.store, None)
                    .expect("prepare void");
            }
            "push" => {
                let staged = w
                    .owner
                    .sync
                    .prepare_control(&w.owner.store, None)
                    .expect("prepare void")
                    .expect("staged");
                let cv = staged
                    .commit
                    .as_ref()
                    .and_then(|c| c.sha.clone())
                    .expect("sha");
                assert!(w.owner.sync.git.push_control(&w.honest_main, &cv).ok);
                w.honest_main = w.main_head();
            }
            "fast_forward_keep" | "fast_forward_hide" => {
                let staged = w
                    .owner
                    .sync
                    .prepare_control(&w.owner.store, None)
                    .expect("prepare void")
                    .expect("staged");
                let cv = staged
                    .commit
                    .as_ref()
                    .and_then(|c| c.sha.clone())
                    .expect("sha");
                assert!(w.owner.sync.git.push_control(&w.honest_main, &cv).ok);
                w.owner.sync.git.fast_forward(&cv).expect("ff void");
                if crash_stage == "fast_forward_hide" {
                    w.set_main(&w.honest_main);
                } else {
                    w.honest_main = w.main_head();
                }
            }
            _ => unreachable!(),
        }
        w.owner.restart();
        w.assert_invariants(&format!("void crash at {crash_stage}"));
        w.recover_and_verify_all_invariants();
    }

    // C15-C17: UnverifiedPull crash points (on a verified commit that crashes
    // before verification clears unverified_pull, plus proof that ShowInvalid
    // is rejected before moving HEAD):
    //   C15: crash after prepare_ff writes UnverifiedPull before merge_fetched
    //   C16: crash after merge_fetched before reload_and_pull, then host hides it
    //   C17: crash after reset_hard(base) before write_index clears UnverifiedPull
    {
        let mut w = tpl.spawn("C15:show_invalid_refused_before_move");
        let head_before = w.owner.sync.git.head();
        w.configure_host(HostBehavior::ShowInvalid);
        w.owner.sync.fetch_refs().expect("fetch");
        let err = w
            .owner
            .sync
            .prepare_ff(&w.owner.store)
            .expect_err("invalid commit must fail verify-before-move");
        assert_eq!(err.code, "SIGNATURE_INVALID", "{err}");
        assert_eq!(w.owner.sync.git.head(), head_before);
        assert!(w.owner.index().unverified_pull.is_none());
        w.configure_host(HostBehavior::Hide);
        w.recover_and_verify_all_invariants();
    }
    for case in [
        "before_ff",
        "after_ff_then_hide",
        "after_reset_before_index_clear",
    ] {
        let mut w = tpl.spawn(&format!("C15-C17:unverified_pull_{case}"));
        let base = w.honest_main.clone();
        w.configure_host(HostBehavior::PeerAdvance);
        w.owner.sync.fetch_refs().expect("fetch");
        w.owner.sync.prepare_ff(&w.owner.store).expect("prepare_ff");
        assert!(w.owner.index().unverified_pull.is_some());
        if case == "before_ff" {
            // Simulate crash right after write_index(unverified_pull) before
            // fast_forward moved HEAD.
            w.owner.sync.git.reset_hard(&base).expect("simulate pre-ff");
        }
        if case == "after_reset_before_index_clear" {
            w.owner.sync.git.reset_hard(&base).expect("reset");
            // Simulate crash right after reset_hard before write_index cleared unverified_pull!
            assert!(w.owner.index().unverified_pull.is_some());
        }
        w.owner.restart();
        if case == "after_ff_then_hide" {
            // Host withdraws the verified commit before reload_and_pull pins it.
            w.set_main(&base);
            w.honest_main = base;
            w.configure_host(HostBehavior::PeerAdvance);
        }
        w.assert_invariants(&format!("unverified_pull {case}"));
        w.recover_and_verify_all_invariants();
    }

    // C18-C20: Crash after data push_local (before commit_push) and after
    // commit_push (unpushed data commit D1) while a tracked entry exists!
    for after_commit in [false, true] {
        let mut w = tpl.spawn(&format!("C19-C20:data_crash(committed={after_commit})"));
        w.configure_host(HostBehavior::Reject);
        let _ = w.run_op(Op::Change(ChangeKind::ApproveJoining));
        w.configure_host(HostBehavior::PeerAdvance);
        // Push loses the race against PeerAdvance, discarding transition while
        // keeping the prepared entry tracked in discarded_changes.
        let _ = w.run_op(Op::Push);
        let _ = w.run_op(Op::Pull);
        assert!(w.owner.index().transition.is_none());
        assert!(!w.owner.index().discarded_changes.is_empty());
        // Owner makes a local edit and crashes mid-push.
        tests::set(&mut w.owner.store, "OWNER_CRASH_KEY", "synthetic-owner");
        let wrote = w.owner.sync.push_local(&w.owner.store).expect("push_local");
        if after_commit {
            let _ = w
                .owner
                .sync
                .commit_push(&w.owner.store, None, wrote)
                .expect("commit");
        }
        w.owner.restart();
        w.assert_invariants("data crash with tracked entry");
        w.recover_and_verify_all_invariants();
        // Verify owner's edit survived and reached peer too.
        w.peer.pull_ok();
        assert_eq!(
            w.peer.reveal_example("OWNER_CRASH_KEY").as_deref(),
            Some("synthetic-owner")
        );
    }
}

/// Multi-entry per-head isolation, all 4 access-change kinds (Trust, Role,
/// Scope, Remove), and a peer without the Void legitimately accepting a
/// withheld entry before the owner pulls, sees CONTROL_DELIVERED, and undoes it.
#[test]
fn control_state_machine_multi_entry_all_change_kinds_and_peer_withheld_acceptance() {
    let tpl = Template::build();

    // Scenario 1: Finding-2 regression guard — H1 (Role Owner) is delivered &
    // pinned (delivered_on_remote: true); owner runs undo H2 (Role AgentServer)
    // which loses a race (Tracked(H2)); dismissing must NOT swallow H2!
    {
        let mut w = tpl.spawn("Multi1:delivered_then_new_discard_same_target");
        w.configure_host(HostBehavior::AcceptReportRejectHide);
        let _ = w.run_op(Op::Change(ChangeKind::RolePeerOwner));
        let h1 = w.withheld[0].clone();
        w.configure_host(HostBehavior::PeerAdvance);
        let _ = w.run_op(Op::Pull);
        // Host delivers H1; owner pulls and pins H1 as CONTROL_DELIVERED.
        w.configure_host(HostBehavior::ShowWithheldSplice);
        let err = w
            .run_op(Op::Pull)
            .expect_err("pull pins H1 with CONTROL_DELIVERED");
        assert_eq!(err.code, "CONTROL_DELIVERED", "{err}");
        w.honest_main = w.main_head();
        // Owner tries undo RolePeerServer (H2), which gets rejected + raced!
        w.configure_host(HostBehavior::AcceptReportRejectHide);
        let _ = w.run_op(Op::Change(ChangeKind::RolePeerServer));
        let h2 = w.withheld[1].clone();
        assert_ne!(h1.head, h2.head);
        w.configure_host(HostBehavior::PeerAdvance);
        let _ = w.run_op(Op::Pull);
        // Index MUST keep TWO separate entries: H1 (delivered_on_remote) AND H2 (live head)!
        let idx = w.owner.index();
        assert_eq!(idx.discarded_changes.len(), 2, "{idx:?}");
        assert!(idx.discarded_changes.iter().any(|d| d.delivered_on_remote));
        assert!(idx
            .discarded_changes
            .iter()
            .any(|d| !d.delivered_on_remote && d.heads.iter().any(|h| h.head == h2.head)));
        // First dismiss acknowledges ONLY H1, leaving H2 tracked!
        let ack = w.run_op(Op::DismissPeer).expect("ack H1");
        assert_eq!(ack["deliveredOnRemote"], true, "{ack}");
        assert_eq!(
            w.owner
                .sync
                .status_remote(&mut w.owner.store)
                .expect("status")["state"],
            "CONTROL_DISCARDED"
        );
        // Second dismiss publishes Void for H2 and moves H2 to abandoned_heads!
        let done = w.run_op(Op::DismissPeer).expect("void H2");
        assert_eq!(done["dismissed"], w.peer.id, "{done}");
        assert!(w
            .owner
            .index()
            .abandoned_heads
            .iter()
            .any(|a| a.head == h2.head));
        w.recover_and_verify_all_invariants();
    }

    // Scenario 2: Two distinct live prepared heads for the SAME target on P0
    // (H1 = Role Owner, H2 = Remove Peer) -> if H1 lands, undo_command
    // MUST match H1 (agent-server), and H2 must be promoted to abandoned_heads!
    {
        let mut w = tpl.spawn("Multi2:two_live_heads_same_target_exact_undo");
        // Prepare H1 (Role Owner) on P0 and discard via competing peer push.
        w.configure_host(HostBehavior::AcceptReportRejectHide);
        let _ = w.run_op(Op::Change(ChangeKind::RolePeerOwner));
        let h1 = w.withheld[0].clone();
        w.configure_host(HostBehavior::PeerAdvance);
        let _ = w.run_op(Op::Push);
        let _ = w.run_op(Op::Pull);
        // Prepare H2 (Remove Peer) ALSO on P0 (PeerAdvance didn't change authority!).
        w.configure_host(HostBehavior::AcceptReportRejectHide);
        let _ = w.run_op(Op::Change(ChangeKind::RemovePeer));
        let h2 = w.withheld[1].clone();
        w.configure_host(HostBehavior::PeerAdvance);
        let _ = w.run_op(Op::Push);
        let _ = w.run_op(Op::Pull);
        assert_eq!(w.owner.index().discarded_changes.len(), 2);

        // Host exposes H1 (Role Owner) — NOT H2!
        let base = w.honest_main.clone();
        let sha = w.stage_splice_on(
            &base,
            &[
                (AUTHORITY, &h1.devices_json),
                ("recipients.txt", &h1.recipients_txt),
            ],
            "deliver H1 specifically",
        );
        w.set_main(&sha);
        let err = w.run_op(Op::Pull).expect_err("H1 pinned");
        assert_eq!(err.code, "CONTROL_DELIVERED", "{err}");
        assert!(
            err.message.contains("agent-server"),
            "undo command must reflect H1 (Role::Owner -> agent-server), got: {}",
            err.message
        );
        // H2 MUST already be promoted to abandoned_heads!
        assert!(w
            .owner
            .index()
            .abandoned_heads
            .iter()
            .any(|a| a.head == h2.head));
        w.forbidden_heads.insert(h2.head.clone());
        w.honest_main = w.main_head();
        w.recover_and_verify_all_invariants();
    }

    // Scenario 3: All 4 AccessChange kinds (Trust, Role, Scope, Remove) under
    // show-then-hide during cancel -> publish Void -> block later replay!
    for kind in [
        ChangeKind::ApproveJoining,
        ChangeKind::RolePeerOwner,
        ChangeKind::ScopeOwnerOnly,
        ChangeKind::RemovePeer,
    ] {
        let mut w = tpl.spawn(&format!("AllKinds:{kind:?}"));
        w.configure_host(HostBehavior::AcceptReportRejectHide);
        let _ = w.run_op(Op::Change(kind));
        w.configure_host(HostBehavior::ShowWithheldDuringPush);
        let seen = w.run_op(Op::Cancel).expect("seen on remote");
        assert_eq!(seen["seenOnRemote"], true, "{seen}");
        assert_eq!(seen["canceled"], false, "{seen}");
        w.configure_host(HostBehavior::Hide);
        let _ = w.run_op(Op::Pull);
        w.configure_host(HostBehavior::Accept);
        let canceled = w.run_op(Op::Cancel).expect("void delivered");
        assert_eq!(canceled["canceled"], true, "{canceled}");
        w.recover_and_verify_all_invariants();
    }

    // Scenario 4: A peer that has NOT received the Void legitimately accepts
    // the withheld owner-signed approval and pushes a secret on top of it.
    // Owner pulls, receives CONTROL_DELIVERED naming `vaultos sync untrust`,
    // preserves Peer's secret, runs the undo command, and both reach IN_SYNC!
    {
        let mut w = tpl.spawn("PeerAcceptsWithheldBeforeVoid");
        w.configure_host(HostBehavior::AcceptReportRejectHide);
        let _ = w.run_op(Op::Change(ChangeKind::ApproveJoining));
        let withheld_approve = w.withheld[0].clone();
        // Owner attempts cancel while host rejects Void push.
        w.configure_host(HostBehavior::Reject);
        let pend = w.run_op(Op::Cancel).expect("void pending");
        assert_eq!(pend["cancelPending"], true, "{pend}");

        // Before any Void reaches the remote, host serves the withheld
        // owner-signed approval to Peer. Peer has not received a Void, so Peer
        // legitimately verifies & accepts the entry and pushes a secret on top!
        w.set_main(&withheld_approve.exact_commit);
        w.peer.pull_ok();
        assert!(w
            .peer
            .sync
            .read_history()
            .expect("peer history")
            .devices
            .contains_key(&w.joining_id));
        tests::set(
            &mut w.peer.store,
            "PEER_ON_WITHHELD",
            "synthetic-peer-after-withheld",
        );
        w.peer.push_ok();
        w.peer_secrets.push((
            "PEER_ON_WITHHELD".to_owned(),
            "synthetic-peer-after-withheld".to_owned(),
        ));
        w.honest_main = w.main_head();
        w.owner.set_receivepack(None);

        // Owner's cancel sees the withheld entry on remote (never lies "canceled").
        let seen = w.run_op(Op::Cancel).expect("cancel sees entry on remote");
        assert_eq!(seen["canceled"], false, "{seen}");
        assert_eq!(seen["seenOnRemote"], true, "{seen}");

        // Owner pulls: pins the remote history and halts with CONTROL_DELIVERED
        // naming `vaultos sync untrust <joining_id>`.
        let err = w.run_op(Op::Pull).expect_err("CONTROL_DELIVERED");
        assert_eq!(err.code, "CONTROL_DELIVERED", "{err}");
        assert!(
            err.message
                .contains(&format!("vaultos sync untrust {}", w.joining_id)),
            "{err}"
        );
        // Second pull merges Peer's secret without losing it; status stays
        // CONTROL_DELIVERED until undone or acknowledged.
        w.owner.pull_ok();
        assert_eq!(
            w.owner.reveal_example("PEER_ON_WITHHELD").as_deref(),
            Some("synthetic-peer-after-withheld")
        );
        assert_eq!(
            w.owner
                .sync
                .status_remote(&mut w.owner.store)
                .expect("status")["state"],
            "CONTROL_DELIVERED"
        );
        // Owner runs the normal undo command (`untrust_remote`), which clears
        // the delivered notice and removes Joining!
        let undone = w
            .owner
            .sync
            .untrust_remote(&mut w.owner.store, &w.joining_id)
            .expect("undo untrust");
        assert_eq!(undone["removed"], true, "{undone}");
        assert_eq!(undone["delivered"], true, "{undone}");
        w.honest_main = w.main_head();

        // Peer had accepted Joining from the withheld entry, so Peer confirms
        // Owner's signed removal on pull, both reach IN_SYNC, Joining is
        // removed, and Peer's secret is intact on both!
        let peer_confirm = w
            .peer
            .sync
            .pull_remote(&mut w.peer.store, false)
            .expect_err("peer confirms owner removal");
        assert!(
            peer_confirm.message.contains("vaultos sync untrust"),
            "{peer_confirm}"
        );
        w.peer
            .sync
            .untrust_remote(&mut w.peer.store, &w.joining_id)
            .expect("peer confirms removal");
        w.peer.pull_ok();
        assert!(!w
            .peer
            .sync
            .read_history()
            .expect("peer hist")
            .devices
            .contains_key(&w.joining_id));
        assert_eq!(
            w.peer.reveal_example("PEER_ON_WITHHELD").as_deref(),
            Some("synthetic-peer-after-withheld")
        );
        w.recover_and_verify_all_invariants();
    }
}

fn orphan_stage_dirs(data_dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(data_dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_owned();
            let id = name.strip_prefix("sync-control-")?;
            is_hex(id, 32).then_some(name)
        })
        .collect()
}

#[cfg(debug_assertions)]
mod crash_probe {
    use std::cell::RefCell;

    #[derive(Clone, Debug)]
    pub struct CrashPoint {
        pub kind: &'static str,
        pub detail: &'static str,
    }

    #[derive(Clone, Debug)]
    pub struct CrashInjected;

    #[derive(Default)]
    struct State {
        armed: bool,
        fire_after: Option<usize>,
        seen: Vec<CrashPoint>,
        fired: bool,
    }

    thread_local! {
        static STATE: RefCell<State> = const { RefCell::new(State {
            armed: false,
            fire_after: None,
            seen: Vec::new(),
            fired: false,
        }) };
    }

    fn classify(step: &'static str) -> Option<(&'static str, &'static str)> {
        if step == "index_write" {
            Some(("index_write", "write_index"))
        } else if let Some(detail) = step.strip_prefix("index_write:") {
            Some(("index_write", detail))
        } else if step == "journal_write" {
            Some(("journal_write", "write_journal"))
        } else if let Some(detail) = step.strip_prefix("git:") {
            Some(("git", detail))
        } else {
            None
        }
    }

    fn probe(step: &'static str) {
        if std::thread::panicking() {
            return;
        }
        let Some((kind, detail)) = classify(step) else {
            return;
        };
        let fire = STATE.with(|s| {
            let mut st = s.borrow_mut();
            if !st.armed || st.fired {
                return false;
            }
            let idx = st.seen.len();
            st.seen.push(CrashPoint { kind, detail });
            if st.fire_after == Some(idx) {
                st.fired = true;
                true
            } else {
                false
            }
        });
        if fire {
            std::panic::panic_any(CrashInjected);
        }
    }

    pub struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            vaultos_core::fs_safe::test_io::observe(None);
            STATE.with(|s| *s.borrow_mut() = State::default());
        }
    }

    pub fn arm_record() -> Guard {
        STATE.with(|s| {
            *s.borrow_mut() = State {
                armed: true,
                fire_after: None,
                seen: Vec::new(),
                fired: false,
            };
        });
        vaultos_core::fs_safe::test_io::observe(Some(probe));
        Guard
    }

    pub fn arm_fire(index: usize) -> Guard {
        STATE.with(|s| {
            *s.borrow_mut() = State {
                armed: true,
                fire_after: Some(index),
                seen: Vec::new(),
                fired: false,
            };
        });
        vaultos_core::fs_safe::test_io::observe(Some(probe));
        Guard
    }

    pub fn recorded() -> Vec<CrashPoint> {
        STATE.with(|s| s.borrow().seen.clone())
    }
}

#[cfg(debug_assertions)]
fn run_auto_crash_sweep<S, O, P>(tpl: &Template, name: &str, setup: S, op: O, post_crash: P)
where
    S: Fn(&mut World),
    O: Fn(&mut World),
    P: Fn(&mut World),
{
    let mut rec_world = tpl.spawn(&format!("auto_crash_record:{name}"));
    setup(&mut rec_world);
    let points = {
        let _guard = crash_probe::arm_record();
        op(&mut rec_world);
        crash_probe::recorded()
    };
    assert!(
        !points.is_empty(),
        "[{name}] expected automatic crash points to be recorded"
    );
    assert!(
        points.iter().any(|p| p.kind == "index_write"),
        "[{name}] expected at least one index_write crash point, got {points:?}"
    );
    assert!(
        points.iter().any(|p| p.kind == "git"),
        "[{name}] expected at least one git crash point, got {points:?}"
    );

    for (idx, point) in points.iter().enumerate() {
        let label = format!("auto_crash:{name}[{idx}:{}:{}]", point.kind, point.detail);
        let mut w = tpl.spawn(&label);
        setup(&mut w);
        let res = {
            let _guard = crash_probe::arm_fire(idx);
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| op(&mut w)))
        };
        match res {
            Ok(()) => {}
            Err(payload) => {
                if payload
                    .downcast_ref::<crash_probe::CrashInjected>()
                    .is_none()
                {
                    std::panic::resume_unwind(payload);
                }
            }
        }
        w.owner.restart();
        post_crash(&mut w);
        w.assert_invariants(&format!("post-crash {label}"));
        w.recover_and_verify_all_invariants();
        let leftover = orphan_stage_dirs(w.owner.store.data_dir());
        assert!(
            leftover.is_empty(),
            "[{label}] leftover sync-control-* staging dirs after recovery: {leftover:?}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn automatic_crash_hook_control_and_void_matrix() {
    let tpl = Template::build();

    // 1. Approve + push_remote (honest delivery).
    run_auto_crash_sweep(
        &tpl,
        "approve_push",
        |_| {},
        |w| {
            w.owner
                .sync
                .approve(&mut w.owner.store, &w.joining_id, &w.joining_code)
                .expect("approve");
            let _ = w.owner.sync.push_remote(&mut w.owner.store, None);
        },
        |w| {
            w.honest_main = w.main_head();
        },
    );

    // 2. Cancel a prepared pending approval -> atomic Void staging + push.
    //    Injects a crash automatically after EVERY write_index and Git step
    //    inside cancel_control / stage_control_with_void / deliver.
    run_auto_crash_sweep(
        &tpl,
        "cancel_pending_void",
        |w| {
            w.configure_host(HostBehavior::AcceptReportRejectHide);
            let _ = w.run_op(Op::Change(ChangeKind::ApproveJoining));
            w.owner.set_receivepack(None);
        },
        |w| {
            let out = w.owner.sync.cancel_control(&mut w.owner.store);
            if let Ok(ref v) = out {
                w.record_forbidden_if_done(v, Op::Cancel);
            }
        },
        |w| {
            w.honest_main = w.main_head();
            // Every crash point during cancel_pending_void against an honest
            // remote must observe one of the 3 exact atomic states:
            // (a) pre-stage: non-Void Pending(E) with empty discarded_changes,
            // (b) post-stage: PendingVoid(E) with Tracked(E, canceling=true),
            // (c) post-delivery: no transition/discarded_changes and E in abandoned_heads.
            let idx = w.owner.index();
            let e_head = w
                .withheld
                .last()
                .expect("withheld entry captured")
                .head
                .clone();
            let has_non_void = idx
                .transition
                .as_ref()
                .and_then(|t| t.control.as_ref())
                .is_some_and(|p| p.void.is_none());
            let has_void = idx
                .transition
                .as_ref()
                .and_then(|t| t.control.as_ref())
                .is_some_and(|p| p.void.is_some());
            let tracked_cancel = idx
                .discarded_changes
                .iter()
                .any(|d| d.canceling && d.heads.iter().any(|h| h.head == e_head));
            let abandoned = idx.abandoned_heads.iter().any(|a| a.head == e_head);
            let atomic_state = (has_non_void && idx.discarded_changes.is_empty() && !abandoned)
                || (has_void && tracked_cancel && !abandoned)
                || (idx.transition.is_none() && idx.discarded_changes.is_empty() && abandoned);
            assert!(
                atomic_state,
                "[{}] non-atomic intermediate state during cancel_pending_void: has_non_void={has_non_void} has_void={has_void} tracked_cancel={tracked_cancel} abandoned={abandoned} idx={idx:?}",
                w.label
            );
        },
    );
}

#[cfg(debug_assertions)]
#[test]
fn automatic_crash_hook_dismiss_void_matrix() {
    let tpl = Template::build();

    // 3. Dismiss a discarded approval -> atomic Void staging + push.
    run_auto_crash_sweep(
        &tpl,
        "dismiss_discarded_void",
        |w| {
            w.configure_host(HostBehavior::Reject);
            let _ = w.run_op(Op::Change(ChangeKind::ApproveJoining));
            w.configure_host(HostBehavior::PeerAdvance);
            let _ = w.run_op(Op::Push);
            let _ = w.run_op(Op::Pull);
            assert!(!w.owner.index().discarded_changes.is_empty());
        },
        |w| {
            let target = w.joining_id.clone();
            let out = w.owner.sync.dismiss_discard(&mut w.owner.store, &target);
            if let Ok(ref v) = out {
                w.record_forbidden_if_done(v, Op::DismissJoining);
            }
        },
        |w| {
            w.honest_main = w.main_head();
        },
    );
}

#[cfg(debug_assertions)]
#[test]
fn automatic_crash_hook_rewind_void_matrix() {
    let tpl = Template::build();

    // 4. Cancel a pinned CONTROL_DELIVERED entry after the host hides it back
    //    to the pre-change commit (rewind_delivered Void path).
    run_auto_crash_sweep(
        &tpl,
        "cancel_hidden_pinned_delivery",
        |w| {
            let honest_before = w.honest_main.clone();
            w.configure_host(HostBehavior::AcceptReportRejectHide);
            let _ = w.run_op(Op::Change(ChangeKind::ApproveJoining));
            w.configure_host(HostBehavior::ShowWithheldSplice);
            let _ = w.run_op(Op::Cancel);
            w.configure_host(HostBehavior::ShowWithheldExact);
            let err = w.run_op(Op::Pull).expect_err("CONTROL_DELIVERED");
            assert_eq!(err.code, "CONTROL_DELIVERED", "{err}");
            // Host hides the pinned entry back to honest_before.
            w.set_main(&honest_before);
            w.honest_main = honest_before;
            w.owner.set_receivepack(None);
        },
        |w| {
            let out = w.owner.sync.cancel_control(&mut w.owner.store);
            if let Ok(ref v) = out {
                w.record_forbidden_if_done(v, Op::Cancel);
            }
        },
        |w| {
            w.honest_main = w.main_head();
        },
    );

    // 5. Explicit orphan sync-control-<32hex> cleanup preserves unrelated dirs.
    {
        let mut w = tpl.spawn("orphan_stage_sweep");
        let orphan = w
            .owner
            .store
            .data_dir()
            .join("sync-control-0123456789abcdef0123456789abcdef");
        let keep = w.owner.store.data_dir().join("sync-control-keep");
        std::fs::create_dir_all(&orphan).expect("orphan dir");
        std::fs::create_dir_all(&keep).expect("keep dir");
        w.owner.pull_ok();
        assert!(
            !orphan.exists(),
            "orphan sync-control-<32hex> must be swept"
        );
        assert!(keep.exists(), "non-stage folder must not be touched");
    }
}

#[cfg(debug_assertions)]
#[test]
fn automatic_crash_hook_pull_and_unpushed_race_matrix() {
    let tpl = Template::build();

    // 1. Pull with peer advance, then crash at every index write / git step.
    run_auto_crash_sweep(
        &tpl,
        "pull_peer_advance",
        |w| {
            w.configure_host(HostBehavior::PeerAdvance);
        },
        |w| {
            let _ = w.owner.sync.pull_remote(&mut w.owner.store, false);
        },
        |_| {},
    );

    // 2. Unpushed local data commit racing peer's push, crashing at every
    //    verify-before-move / index-write / reset step. Local secret must survive!
    run_auto_crash_sweep(
        &tpl,
        "pull_unpushed_data_race",
        |w| {
            tests::set(&mut w.owner.store, "LOCAL_CRASH_SECRET", "synthetic-local");
            let staged = w
                .owner
                .sync
                .stage_push(&w.owner.store, Some("unpushed local data"))
                .expect("stage local data");
            assert!(staged.commit.as_ref().is_some_and(|c| c.committed));
            w.configure_host(HostBehavior::PeerAdvance);
        },
        |w| {
            let _ = w.owner.sync.pull_remote(&mut w.owner.store, false);
        },
        |w| {
            assert_eq!(
                w.owner.reveal_example("LOCAL_CRASH_SECRET").as_deref(),
                Some("synthetic-local"),
                "unpushed local vault edit must never be lost on crash"
            );
        },
    );
}

#[test]
fn status_never_hides_unverified_pull() {
    let tpl = Template::build();
    let mut w = tpl.spawn("status_unverified_pull");

    // Peer pushes a heartbeat-only commit so there is zero record drift:
    // incoming == 0, outgoing == 0, conflicts == 0, ahead == 0, behind == 0
    // after prepare_ff. Only idx.unverified_pull distinguishes this from IN_SYNC!
    let hb_rel = format!("peers/{}.json", w.peer.id);
    let hb_path = w.peer.sync.rel(&hb_rel);
    let mut signed = read_json(&hb_path, MAX_SMALL).expect("peer heartbeat");
    signed["beat"]["at"] = json!("2026-12-17T12:00:00.000Z");
    let peer_keys = w.peer.sync.keys(&w.peer.store).expect("peer keys");
    signed["signature"] = json!(peer_keys.sign(HEARTBEAT_CONTEXT, &signed["beat"]));
    write_json(&hb_path, &signed).expect("write heartbeat");
    assert!(
        w.peer
            .sync
            .git
            .commit_paths(&[hb_rel], "peer heartbeat only", &[])
            .ok
    );
    assert!(w.peer.sync.git.push().ok);
    w.honest_main = w.main_head();

    // Owner fetches and runs prepare_ff (records unverified_pull and moves HEAD
    // to remote_head), then crashes BEFORE reload_and_pull clears unverified_pull.
    w.owner.sync.fetch_refs().expect("fetch_refs");
    w.owner.sync.prepare_ff(&w.owner.store).expect("prepare_ff");
    w.owner.restart();
    assert!(w.owner.index().unverified_pull.is_some());

    let local_st = w.owner.sync.status(&mut w.owner.store).expect("status");
    assert_eq!(local_st["unverifiedPull"], true, "{local_st}");
    let st = w
        .owner
        .sync
        .status_remote(&mut w.owner.store)
        .expect("status_remote");
    assert_eq!(st["ahead"], 0, "{st}");
    assert_eq!(st["behind"], 0, "{st}");
    assert_eq!(st["outgoing"], 0, "{st}");
    assert_eq!(st["incoming"]["added"], 0, "{st}");
    assert_eq!(st["incoming"]["updated"], 0, "{st}");
    assert_eq!(st["incoming"]["deleted"], 0, "{st}");
    assert!(st["error"].is_null(), "{st}");
    assert_eq!(st["unverifiedPull"], true, "{st}");
    assert_ne!(
        st["state"], "IN_SYNC",
        "status_remote must NEVER report IN_SYNC while unverified_pull is set: {st}"
    );
    assert_eq!(st["state"], "RECORDS_OUT_OF_SYNC", "{st}");

    // Ordinary pull finishes verification and reaches IN_SYNC.
    w.owner.pull_ok();
    assert!(w.owner.index().unverified_pull.is_none());
    let done = w
        .owner
        .sync
        .status_remote(&mut w.owner.store)
        .expect("status after pull");
    assert_eq!(done["unverifiedPull"], false, "{done}");
    assert_eq!(done["state"], "IN_SYNC", "{done}");
}

#[test]
fn model_fetch_unpushed_commit_lock_during_fetch_and_honest_two_device_races() {
    let tpl = Template::build();

    // ── Part A: Sync::fetch() / sync pending never moves HEAD ───────────────
    {
        let mut w = tpl.spawn("A1:sync_fetch_bad_then_hide");
        let head_before = w.owner.sync.git.head();
        w.configure_host(HostBehavior::ShowInvalid);
        w.owner.sync.fetch().expect("sync.fetch");
        let _ = w.owner.sync.pending(&w.owner.store).expect("sync.pending");
        assert_eq!(
            w.owner.sync.git.head(),
            head_before,
            "Sync::fetch + pending must not move HEAD"
        );
        w.configure_host(HostBehavior::Hide);
        let st = w
            .owner
            .sync
            .status_remote(&mut w.owner.store)
            .expect("status");
        assert_eq!(st["state"], "IN_SYNC", "{st}");
    }
    {
        let mut w = tpl.spawn("A2:sync_fetch_with_withheld_approval_then_cancel");
        w.configure_host(HostBehavior::AcceptReportRejectHide);
        let _ = w.run_op(Op::Change(ChangeKind::ApproveJoining));
        let head_before = w.owner.sync.git.head();
        w.configure_host(HostBehavior::ShowInvalid);
        w.owner.sync.fetch().expect("sync.fetch");
        let _ = w.owner.sync.pending(&w.owner.store).expect("sync.pending");
        assert_eq!(w.owner.sync.git.head(), head_before);
        w.configure_host(HostBehavior::Hide);
        w.owner.set_receivepack(None);
        let canceled = w
            .owner
            .sync
            .cancel_control(&mut w.owner.store)
            .expect("cancel publishes Void instead of pushing withheld approval");
        assert_eq!(canceled["canceled"], true, "{canceled}");
        let keys = w.owner.sync.keys(&w.owner.store).expect("keys");
        assert!(
            !w.owner
                .sync
                .authority(&keys)
                .expect("auth")
                .trusted()
                .contains_key(&w.joining_id),
            "canceled approval must never be admitted"
        );
        w.honest_main = w.main_head();
        w.recover_and_verify_all_invariants();
    }

    // ── Part B: One unpushed local commit + pull under bad commit & hide ────
    {
        let mut w = tpl.spawn("B:unpushed_local_commit_bad_then_hide");
        tests::set(&mut w.owner.store, "LOCAL_UNPUSHED", "synthetic-unpushed");
        let staged = w
            .owner
            .sync
            .stage_push(&w.owner.store, Some("local data"))
            .expect("stage local data");
        assert!(staged.commit.as_ref().is_some_and(|c| c.committed));
        let head_local = w.owner.sync.git.head();
        w.configure_host(HostBehavior::ShowInvalid);
        let err = w
            .owner
            .sync
            .pull_remote(&mut w.owner.store, false)
            .expect_err("invalid remote refused with unpushed local commit");
        assert_eq!(err.code, "SIGNATURE_INVALID", "{err}");
        assert_eq!(
            w.owner.sync.git.head(),
            head_local,
            "failed pull must leave unpushed HEAD untouched"
        );
        w.configure_host(HostBehavior::Hide);
        w.owner.pull_ok();
        w.owner.push_ok();
        w.honest_main = w.main_head();
        w.peer.pull_ok();
        assert_eq!(
            w.peer.reveal_example("LOCAL_UNPUSHED").as_deref(),
            Some("synthetic-unpushed")
        );
        w.recover_and_verify_all_invariants();
    }

    // ── Part C: Vault locks during fetch (both invalid & valid remote) ──────
    for behavior in [HostBehavior::ShowInvalid, HostBehavior::PeerAdvance] {
        let mut w = tpl.spawn(&format!("C:lock_during_fetch({behavior:?})"));
        let head_before = w.owner.sync.git.head();
        w.configure_host(behavior);
        w.owner.sync.fetch_refs().expect("fetch_refs");
        w.owner.store.lock();
        let locked = w
            .owner
            .sync
            .prepare_ff(&w.owner.store)
            .expect_err("locked vault must refuse prepare_ff");
        assert_eq!(locked.code, "PAUSED_LOCKED", "{locked}");
        assert_eq!(
            w.owner.sync.git.head(),
            head_before,
            "locked vault during fetch must leave HEAD untouched"
        );
        w.owner
            .store
            .unlock(&vaultos_core::SecretString::new(TEST_PW), None)
            .expect("unlock");
        assert!(w.owner.index().unverified_pull.is_none());
        if matches!(behavior, HostBehavior::ShowInvalid) {
            w.configure_host(HostBehavior::Hide);
        }
        w.recover_and_verify_all_invariants();
    }

    // ── Part D: Two honest devices racing EVERY access-change kind vs data ──
    for kind in ["approve", "role", "scope", "remove", "void"] {
        let dir = tempfile::tempdir().expect("race dir");
        let root = dir.path();
        assert!(Command::new("git")
            .args(["init", "--quiet", "--bare", "-b", "main"])
            .arg(root.join("remote.git"))
            .status()
            .expect("init bare")
            .success());
        let mut owner = Node::create(root, "Owner");
        tests::set(&mut owner.store, "INIT", "synthetic-init");
        owner.push_ok();

        let mut peer = Node::create(root, "Peer");
        peer.sync
            .approve(&mut peer.store, &owner.id, &owner.code)
            .expect("pin owner");
        assert_eq!(peer.push_ok()["pending"], true);
        owner.pull_ok();
        owner
            .sync
            .approve(&mut owner.store, &peer.id, &peer.code)
            .expect("approve peer");
        owner.push_ok();
        peer.pull_ok();
        peer.push_ok();
        owner.pull_ok();

        // Add a third device for role/scope/remove races, or a waiting fourth
        // device for approve/void races.
        let mut third = Node::create(root, "Third");
        third
            .sync
            .approve(&mut third.store, &owner.id, &owner.code)
            .expect("pin owner");
        assert_eq!(third.push_ok()["pending"], true);
        owner.pull_ok();
        if matches!(kind, "role" | "scope" | "remove") {
            owner
                .sync
                .approve(&mut owner.store, &third.id, &third.code)
                .expect("approve third");
            owner.push_ok();
            peer.pull_ok();
            third.pull_ok();
            third.push_ok();
            owner.pull_ok();
            peer.pull_ok();
        } else {
            peer.pull_ok();
        }

        // Peer writes a local secret and commits its data push locally (for the
        // OLD recipient set) BEFORE Owner's access change lands.
        let secret_key = format!("RACE_DATA_{}", kind.to_uppercase());
        let secret_val = format!("synthetic-race-{kind}");
        tests::set(&mut peer.store, &secret_key, &secret_val);
        let staged = peer
            .sync
            .stage_push(&peer.store, Some("peer racing data push"))
            .expect("stage peer data");
        let old_data_commit = staged
            .commit
            .as_ref()
            .and_then(|c| c.sha.clone())
            .expect("old data sha");

        // Owner concurrently pushes the access change first.
        match kind {
            "approve" => {
                owner
                    .sync
                    .approve(&mut owner.store, &third.id, &third.code)
                    .expect("approve");
                owner.push_ok();
            }
            "role" => {
                owner
                    .sync
                    .set_role(&mut owner.store, &third.id, Role::Owner)
                    .expect("role");
            }
            "scope" => {
                let (pid, _) = owner
                    .store
                    .find_project("Example")
                    .expect("project")
                    .expect("Example");
                let tag = project_tag(&pid);
                let out = owner
                    .sync
                    .scope_set(
                        &mut owner.store,
                        &format!("tag:{tag}"),
                        &[owner.id.clone(), peer.id.clone()],
                    )
                    .expect("scope set");
                assert_eq!(out["delivered"], true, "{out}");
            }
            "remove" => {
                let out = owner
                    .sync
                    .untrust_remote(&mut owner.store, &third.id)
                    .expect("remove third");
                assert_eq!(out["delivered"], true, "{out}");
            }
            "void" => {
                owner.set_receivepack(Some("false"));
                let _ = owner.sync.approve(&mut owner.store, &third.id, &third.code);
                let _ = owner.sync.push_remote(&mut owner.store, None);
                owner.set_receivepack(None);
                let canceled = owner
                    .sync
                    .cancel_control(&mut owner.store)
                    .expect("void cancel");
                assert_eq!(canceled["canceled"], true, "{canceled}");
            }
            _ => unreachable!(),
        }

        // Peer's racing data push loses with REMOTE_CHANGED (never blindly rebased!).
        let lost = peer.sync.deliver(&staged);
        assert_eq!(lost["delivered"], false, "[{kind}] {lost}");
        assert_eq!(lost["code"], "REMOTE_CHANGED", "[{kind}] {lost}");

        // Peer recovers with ordinary commands (confirming removal first if `remove`),
        // drops old_data_commit, re-encrypts for NEW recipients, and reaches IN_SYNC.
        if kind == "remove" {
            let err = peer
                .sync
                .pull_remote(&mut peer.store, false)
                .expect_err("peer confirms removal");
            assert!(err.message.contains("vaultos sync untrust"), "{err}");
            peer.sync
                .untrust_remote(&mut peer.store, &third.id)
                .expect("confirm removal");
        }
        peer.pull_ok();
        peer.push_ok();
        assert_eq!(
            peer.sync
                .status_remote(&mut peer.store)
                .expect("peer status")["state"],
            "IN_SYNC",
            "[{kind}] peer must reach IN_SYNC"
        );

        // Owner pulls and gets Peer's racing secret without losing anything.
        owner.pull_ok();
        assert_eq!(
            owner
                .sync
                .status_remote(&mut owner.store)
                .expect("owner status")["state"],
            "IN_SYNC",
            "[{kind}] owner must reach IN_SYNC"
        );
        assert_eq!(
            owner.reveal_example(&secret_key).as_deref(),
            Some(secret_val.as_str()),
            "[{kind}] owner must receive peer's racing secret"
        );

        // Old-recipient data commit must NEVER appear in remote history, and
        // excluded/removed Third must NOT be able to decrypt Peer's racing secret!
        let remote_main = run_git(&root.join("remote.git"), &["rev-parse", "refs/heads/main"]);
        let ancestors = run_git(&root.join("remote.git"), &["rev-list", &remote_main]);
        assert!(
            !ancestors.lines().any(|line| line == old_data_commit),
            "[{kind}] old-recipient commit {old_data_commit} must not be published in remote history"
        );
        if matches!(kind, "scope" | "remove") {
            let _ = third.sync.pull_remote(&mut third.store, false);
            assert!(
                third.reveal_example(&secret_key).is_none(),
                "[{kind}] excluded/removed device must never decrypt racing secret"
            );
        }
    }

    // ── Part E: Negative safety — never drop unpushed control or peer record ─
    {
        let mut w = tpl.spawn("E1:never_drop_unpushed_control_commit");
        // Manually commit a control-file change locally on Owner while Peer advances remote.
        let auth_path = w.owner.sync.dir(AUTHORITY);
        let mut bytes = std::fs::read(&auth_path).expect("auth bytes");
        bytes.push(b'\n');
        std::fs::write(&auth_path, &bytes).expect("touch auth");
        assert!(
            w.owner
                .sync
                .git
                .commit_paths(&[AUTHORITY.to_owned()], "unpushed control touch", &[])
                .ok
        );
        let head_before = w.owner.sync.git.head();
        w.configure_host(HostBehavior::PeerAdvance);
        let err = w
            .owner
            .sync
            .pull_remote(&mut w.owner.store, false)
            .expect_err("must refuse dropping unpushed control commit");
        assert_eq!(err.code, "GIT_HISTORY_DIVERGED", "{err}");
        assert_eq!(w.owner.sync.git.head(), head_before);
    }
    {
        let mut w = tpl.spawn("E2:never_drop_another_devices_record");
        // Peer has a record on disk; Owner adds a fake unpushed commit modifying
        // a record file that Owner's manifest does NOT attribute to Owner.
        let before_recs: BTreeSet<String> =
            w.owner.sync.sync_files("records").into_iter().collect();
        tests::set(&mut w.peer.store, "PEER_OWNED_REC", "synthetic-peer-rec");
        w.peer.push_ok();
        w.owner.pull_ok();
        let peer_rec = w
            .owner
            .sync
            .sync_files("records")
            .into_iter()
            .find(|rel| !before_recs.contains(rel))
            .expect("peer-owned record file");
        let peer_rec_rel = format!("records/{peer_rec}");
        let rec_path = w.owner.sync.dir("records").join(&peer_rec);
        let mut raw = std::fs::read(&rec_path).expect("read peer rec");
        raw.push(0);
        std::fs::write(&rec_path, &raw).expect("modify peer rec");
        assert!(
            w.owner
                .sync
                .git
                .commit_paths(&[peer_rec_rel], "local edit of peer file", &[])
                .ok
        );
        let head_before = w.owner.sync.git.head();
        tests::set(&mut w.peer.store, "PEER_NEXT_REC", "synthetic-peer-next");
        w.peer.push_ok();
        let err = w
            .owner
            .sync
            .pull_remote(&mut w.owner.store, false)
            .expect_err("must refuse dropping commit touching another device's record");
        assert_eq!(err.code, "GIT_HISTORY_DIVERGED", "{err}");
        assert_eq!(w.owner.sync.git.head(), head_before);
    }
}
