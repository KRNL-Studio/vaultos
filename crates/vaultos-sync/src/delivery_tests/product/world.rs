//! Randomized multi-device whole-product simulation under faults.
//! Every device has its own encrypted vault and Git checkout against one shared
//! bare remote; only the transport and local file faults are under test control.
use super::super::approvals::{inbox, send};
use super::{check, converge, seed, sim_fail, write, Peer, Rng};
use crate::approvals::{Choice as ApprovalChoice, Command as ApprovalCommand, Description, Field};
use crate::conflicts::{Choice as ConflictChoiceKind, ConflictChoice, Resolution};
use crate::Role;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use vaultos_core::environments::Lookup;
use vaultos_core::model::HUMAN;
use vaultos_core::{SecretString, Store};

const SHARED: &str = "Shared";
const SECONDARY: &str = "Secondary";
const PRIVATE: &str = "Private";

fn git_in(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?} in {} failed: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn remote_tip(home: &Path) -> String {
    git_in(&home.join("remote.git"), &["rev-parse", "refs/heads/main"])
}

fn set_remote_tip(home: &Path, sha: &str) {
    git_in(
        &home.join("remote.git"),
        &["update-ref", "refs/heads/main", sha],
    );
}

fn reveal_opt(peer: &mut Peer, project: &str, key: &str, slot: Option<&str>) -> Option<String> {
    let mut lookup = slot.map(Lookup::named).unwrap_or_default();
    lookup.strict = slot.is_some();
    peer.store
        .reveal_in(project, key, &lookup, HUMAN)
        .ok()
        .map(|r| r.value.expose().to_owned())
}

fn write_receive_pack_fail_after_accept(home: &Path) -> PathBuf {
    let path = home.join("drop-reply.sh");
    std::fs::write(&path, "#!/bin/sh\ngit-receive-pack \"$@\"\nexit 1\n")
        .expect("write drop-reply script");
    path
}

fn snapshot_records(repo: &Path) -> BTreeSet<String> {
    let dir = repo.join("records");
    let Ok(rd) = std::fs::read_dir(dir) else {
        return BTreeSet::new();
    };
    rd.flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_owned();
            name.ends_with(".age").then_some(name)
        })
        .collect()
}

fn decryptable_count(peer: &Peer, repo: &Path, names: &BTreeSet<String>) -> usize {
    let keys = peer.sync.keys(&peer.store).expect("peer keys");
    let mut count = 0;
    for name in names {
        if let Ok(bytes) = std::fs::read(repo.join("records").join(name)) {
            if ::age::decrypt(&keys.age, &bytes).is_ok() {
                count += 1;
            }
        }
    }
    count
}

struct World {
    seed: u64,
    rng: Rng,
    home: PathBuf,
    // 0: Owner1, 1: Owner2, 2: Server1, 3: Server2 (excluded from Private)
    peers: Vec<Peer>,
    retiring: Option<Peer>,
    removed: Option<Peer>,
    canceled: Peer,
    offline: Option<usize>,
    owner2_in_private: bool,
    // (project, key, slot) -> acknowledged value
    secrets: BTreeMap<(String, String, Option<String>), String>,
    // permanently deleted (project, key) that must never resurrect
    deleted: BTreeSet<(String, String)>,
    // (consumer_project, link_key) -> (source_project, source_key)
    links: BTreeMap<(String, String), (String, String)>,
    // keys created/updated in Private after Owner2 was excluded
    private_after_owner2_excluded: Vec<(String, String)>,
    // keys created/updated after Retiring was removed
    post_removal: Vec<(String, String, String)>,
    // historical remote tips for stale/withheld host fault
    tip_history: Vec<String>,
    counter: u64,
}

impl World {
    fn new(seed: u64, home: &Path) -> Self {
        let rng = Rng::new(seed);
        let (mut owner1, server1) = super::super::pair(home);

        let mut owner2 = Peer::new(home, "Owner2");
        owner2.request(&owner1);
        owner1.pull();
        owner1
            .sync
            .approve_role(&mut owner1.store, &owner2.id, &owner2.code, Role::Owner)
            .expect("admit owner2");
        owner1.push();
        owner2.pull();
        owner2.push();

        let mut server2 = Peer::new(home, "Server2");
        server2.request(&owner1);
        owner1.pull();
        owner1
            .sync
            .approve(&mut owner1.store, &server2.id, &server2.code)
            .expect("admit server2");
        owner1.push();
        server2.pull();
        server2.push();

        let mut retiring = Peer::new(home, "Retiring");
        retiring.request(&owner1);
        owner1.pull();
        owner1
            .sync
            .approve(&mut owner1.store, &retiring.id, &retiring.code)
            .expect("admit retiring");
        owner1.push();
        retiring.pull();
        retiring.push();

        // Candidate whose pairing will later be cancelled.
        let mut canceled = Peer::new(home, "Canceled");
        canceled.request(&owner1);
        owner1.pull();

        // Create projects and environments; restrict Private BEFORE writing any
        // Private secret so Server2 never sees a Private secret.
        for project in [SHARED, SECONDARY, PRIVATE] {
            owner1
                .store
                .create_project(project, HUMAN)
                .expect("create project");
        }
        owner1
            .store
            .configure_environment(SHARED, "dev", Some(false), HUMAN)
            .expect("dev env");
        owner1
            .store
            .configure_environment(SHARED, "prod", Some(true), HUMAN)
            .expect("prod env");
        owner1.push();

        let restricted = vec![owner1.id.clone(), owner2.id.clone(), server1.id.clone()];
        let scope = owner1
            .sync
            .scope_set(&mut owner1.store, PRIVATE, &restricted)
            .expect("restrict Private");
        assert_eq!(scope["delivered"], true, "VAULTOS_SIM_SEED={seed}: {scope}");

        let mut secrets = BTreeMap::new();
        let mut links = BTreeMap::new();
        let init_items = [
            (SHARED, "BASE_SHARED", None, "shared-v0"),
            (SHARED, "BASE_SHARED", Some("dev"), "shared-dev-v0"),
            (SHARED, "BASE_SHARED", Some("prod"), "shared-prod-v0"),
            (SHARED, "LINK_TARGET", None, "target-v0"),
            (SHARED, "RENAME_ME", None, "rename-v0"),
            (SHARED, "MOVE_ME", None, "move-v0"),
            (SHARED, "DELETE_ME", None, "delete-v0"),
            (SHARED, "CONFLICT_KEY", None, "conflict-v0"),
            (SHARED, "CONFLICT_ENV", None, "cenv-v0"),
            (SHARED, "CONFLICT_ENV", Some("prod"), "cenv-prod-v0"),
            (SECONDARY, "BASE_SEC", None, "sec-v0"),
            (PRIVATE, "PRIV_SECRET", None, "priv-v0"),
        ];
        for (project, key, slot, val) in init_items {
            write(&mut owner1, project, key, slot, val);
            secrets.insert(
                (project.to_owned(), key.to_owned(), slot.map(str::to_owned)),
                val.to_owned(),
            );
        }
        owner1
            .store
            .link_item(
                SECONDARY,
                "LINK_SHARED",
                SHARED,
                "LINK_TARGET",
                false,
                HUMAN,
            )
            .expect("link shared");
        links.insert(
            (SECONDARY.to_owned(), "LINK_SHARED".to_owned()),
            (SHARED.to_owned(), "LINK_TARGET".to_owned()),
        );
        owner1
            .store
            .link_item(SECONDARY, "LINK_PRIV", PRIVATE, "PRIV_SECRET", false, HUMAN)
            .expect("link private");
        links.insert(
            (SECONDARY.to_owned(), "LINK_PRIV".to_owned()),
            (PRIVATE.to_owned(), "PRIV_SECRET".to_owned()),
        );

        let mut world = Self {
            seed,
            rng,
            home: home.to_owned(),
            peers: vec![owner1, owner2, server1, server2],
            retiring: Some(retiring),
            removed: None,
            canceled,
            offline: None,
            owner2_in_private: true,
            secrets,
            deleted: BTreeSet::new(),
            links,
            private_after_owner2_excluded: Vec::new(),
            post_removal: Vec::new(),
            tip_history: Vec::new(),
            counter: 1,
        };
        world.converge_online();
        world.record_tip();
        world
    }

    fn next_val(&mut self, tag: &str) -> String {
        self.counter += 1;
        format!("sim-{}-{tag}-{}", self.seed % 10_000, self.counter)
    }

    fn record_tip(&mut self) {
        let tip = remote_tip(&self.home);
        if self.tip_history.last() != Some(&tip) {
            self.tip_history.push(tip);
        }
    }

    fn online_indices(&self, project: Option<&str>) -> Vec<usize> {
        (0..self.peers.len())
            .filter(|&i| self.offline != Some(i))
            .filter(|&i| match project {
                Some(PRIVATE) => i == 0 || i == 2 || (i == 1 && self.owner2_in_private),
                _ => true,
            })
            .collect()
    }

    fn pick_online(&mut self, project: Option<&str>) -> usize {
        let choices = self.online_indices(project);
        choices[self.rng.usize(choices.len())]
    }

    fn converge_online(&mut self) {
        let offline = self.offline;
        let mut active: Vec<&mut Peer> = self
            .peers
            .iter_mut()
            .enumerate()
            .filter(|(i, _)| offline != Some(*i))
            .map(|(_, p)| p)
            .collect();
        if let Some(retiring) = self.retiring.as_mut() {
            active.push(retiring);
        }
        converge(&mut active);
        self.record_tip();
    }

    fn sync_peer(&mut self, idx: usize) {
        let peer = &mut self.peers[idx];
        peer.pull();
        peer.push();
        self.record_tip();
    }

    fn op_add(&mut self) {
        let projects = [SHARED, SECONDARY, PRIVATE];
        let project = projects[self.rng.usize(projects.len())];
        let idx = self.pick_online(Some(project));
        self.peers[idx].pull();
        let key = format!("ADD_{}", self.counter);
        let val = self.next_val("add");
        write(&mut self.peers[idx], project, &key, None, &val);
        self.secrets
            .insert((project.to_owned(), key.clone(), None), val.clone());
        if project == PRIVATE && !self.owner2_in_private {
            self.private_after_owner2_excluded
                .push((key.clone(), val.clone()));
        }
        if self.removed.is_some() {
            self.post_removal.push((project.to_owned(), key, val));
        }
        self.sync_peer(idx);
    }

    fn op_edit_or_rotate(&mut self, rotate: bool) {
        let project = if self.rng.usize(3) == 0 {
            PRIVATE
        } else {
            SHARED
        };
        let key = if project == PRIVATE {
            "PRIV_SECRET"
        } else if rotate {
            "LINK_TARGET"
        } else {
            "BASE_SHARED"
        };
        let slot = if project == SHARED && !rotate && self.rng.usize(2) == 0 {
            Some(if self.rng.usize(2) == 0 {
                "dev"
            } else {
                "prod"
            })
        } else {
            None
        };
        let idx = self.pick_online(Some(project));
        self.peers[idx].pull();
        let val = self.next_val(if rotate { "rot" } else { "edit" });
        write(&mut self.peers[idx], project, key, slot, &val);
        self.secrets.insert(
            (project.to_owned(), key.to_owned(), slot.map(str::to_owned)),
            val.clone(),
        );
        if project == PRIVATE && !self.owner2_in_private {
            self.private_after_owner2_excluded
                .push((key.to_owned(), val.clone()));
        }
        if self.removed.is_some() && slot.is_none() {
            self.post_removal
                .push((project.to_owned(), key.to_owned(), val));
        }
        self.sync_peer(idx);
    }

    fn op_rename(&mut self) {
        let idx = self.pick_online(Some(SHARED));
        let old_key = "RENAME_ME";
        let new_key = "RENAMED_KEY";
        let Some(old_val) = self
            .secrets
            .remove(&(SHARED.to_owned(), old_key.to_owned(), None))
        else {
            return;
        };
        self.peers[idx].pull();
        self.peers[idx]
            .store
            .rename_item(SHARED, old_key, new_key, HUMAN)
            .expect("rename item");
        self.secrets
            .insert((SHARED.to_owned(), new_key.to_owned(), None), old_val);
        self.sync_peer(idx);
    }

    fn op_move(&mut self) {
        let idx = self.pick_online(Some(SHARED));
        let key = "MOVE_ME";
        let Some(val) = self
            .secrets
            .remove(&(SHARED.to_owned(), key.to_owned(), None))
        else {
            return;
        };
        self.peers[idx].pull();
        self.peers[idx]
            .store
            .move_item(SHARED, key, SECONDARY, HUMAN)
            .expect("move item");
        self.secrets
            .insert((SECONDARY.to_owned(), key.to_owned(), None), val);
        self.deleted.insert((SHARED.to_owned(), key.to_owned()));
        self.sync_peer(idx);
    }

    fn op_delete(&mut self) {
        let idx = self.pick_online(Some(SHARED));
        let key = "DELETE_ME";
        if self
            .secrets
            .remove(&(SHARED.to_owned(), key.to_owned(), None))
            .is_none()
        {
            return;
        }
        self.peers[idx].pull();
        self.peers[idx]
            .store
            .delete_item(SHARED, key, HUMAN)
            .expect("trash item");
        self.peers[idx]
            .store
            .purge_item(SHARED, key, HUMAN)
            .expect("purge item");
        self.deleted.insert((SHARED.to_owned(), key.to_owned()));
        self.sync_peer(idx);
    }

    fn op_env_configure_and_remove(&mut self) {
        let idx = self.pick_online(Some(SHARED));
        self.peers[idx].pull();
        self.peers[idx]
            .store
            .configure_environment(SHARED, "staging", Some(false), HUMAN)
            .expect("create staging");
        let val = self.next_val("staging");
        write(
            &mut self.peers[idx],
            SHARED,
            "BASE_SHARED",
            Some("staging"),
            &val,
        );
        self.secrets.insert(
            (
                SHARED.to_owned(),
                "BASE_SHARED".to_owned(),
                Some("staging".to_owned()),
            ),
            val,
        );
        self.peers[idx]
            .store
            .configure_environment(SHARED, "temp_env", Some(false), HUMAN)
            .expect("create temp_env");
        let tmp_val = self.next_val("temp");
        write(
            &mut self.peers[idx],
            SHARED,
            "BASE_SHARED",
            Some("temp_env"),
            &tmp_val,
        );
        self.sync_peer(idx);

        // Remove the temporary environment via its reviewed digest on another peer.
        let idx2 = self.pick_online(Some(SHARED));
        self.peers[idx2].pull();
        let preview = self.peers[idx2]
            .store
            .remove_environment(SHARED, "temp_env", None, HUMAN)
            .expect("preview env remove");
        let digest = preview["digest"].as_str().expect("digest").to_owned();
        self.peers[idx2]
            .store
            .remove_environment(SHARED, "temp_env", Some(&digest), HUMAN)
            .expect("commit env remove");
        self.sync_peer(idx2);
        let check_idx = self.pick_online(Some(SHARED));
        self.peers[check_idx].pull();
        if reveal_opt(
            &mut self.peers[check_idx],
            SHARED,
            "BASE_SHARED",
            Some("temp_env"),
        )
        .is_some()
        {
            sim_fail(
                self.seed,
                format!(
                    "removed temp_env still readable on {}",
                    self.peers[check_idx].id
                ),
            );
        }
    }

    fn op_link_change(&mut self) {
        let idx = self.pick_online(Some(SHARED));
        self.peers[idx].pull();
        let new_val = self.next_val("linked-src");
        write(&mut self.peers[idx], SHARED, "LINK_TARGET", None, &new_val);
        self.secrets.insert(
            (SHARED.to_owned(), "LINK_TARGET".to_owned(), None),
            new_val.clone(),
        );
        self.peers[idx]
            .store
            .link_item(SECONDARY, "LINK_EXTRA", SHARED, "BASE_SHARED", false, HUMAN)
            .expect("create extra link");
        self.links.insert(
            (SECONDARY.to_owned(), "LINK_EXTRA".to_owned()),
            (SHARED.to_owned(), "BASE_SHARED".to_owned()),
        );
        self.sync_peer(idx);
    }

    fn op_restrict_private_and_rotate(&mut self) {
        if !self.owner2_in_private {
            return;
        }
        // Bring all online devices in sync before a scope rotation.
        self.converge_online();
        let before_files = snapshot_records(self.peers[0].sync.repo());
        let allowed = vec![self.peers[0].id.clone(), self.peers[2].id.clone()];
        let out = {
            let owner = &mut self.peers[0];
            owner
                .sync
                .scope_set(&mut owner.store, PRIVATE, &allowed)
                .expect("narrow Private scope")
        };
        assert_eq!(
            out["delivered"], true,
            "VAULTOS_SIM_SEED={}: {out}",
            self.seed
        );
        self.owner2_in_private = false;

        let key = format!("PRIV_AFTER_ROT_{}", self.counter);
        let val = self.next_val("priv-rot");
        write(&mut self.peers[0], PRIVATE, &key, None, &val);
        self.secrets
            .insert((PRIVATE.to_owned(), key.clone(), None), val.clone());
        self.private_after_owner2_excluded.push((key, val));
        self.converge_online();

        // Newly added Private ciphertext must not be decryptable by Server2 or Owner2.
        let after_files = snapshot_records(self.peers[0].sync.repo());
        let new_files: BTreeSet<String> = after_files.difference(&before_files).cloned().collect();
        assert!(!new_files.is_empty(), "expected new Private ciphertext");
        let repo = self.peers[0].sync.repo().to_owned();
        for excluded in [1usize, 3usize] {
            let readable = decryptable_count(&self.peers[excluded], &repo, &new_files);
            if readable != 0 {
                sim_fail(
                    self.seed,
                    format!(
                        "excluded peer {} decrypted {readable} newly rotated Private file(s)",
                        self.peers[excluded].id
                    ),
                );
            }
        }
    }

    fn op_cancel_pairing(&mut self) {
        self.converge_online();
        let cand_id = self.canceled.id.clone();
        let cand_code = self.canceled.code.clone();
        let owner = &mut self.peers[0];
        owner.git(&["config", "remote.origin.receivepack", "false"]);
        owner
            .sync
            .approve(&mut owner.store, &cand_id, &cand_code)
            .expect("stage candidate approval");
        let pending = owner
            .sync
            .push_remote(&mut owner.store, None)
            .expect("rejected control push");
        owner.git(&["config", "--unset", "remote.origin.receivepack"]);
        assert_eq!(pending["delivered"], false);
        let canceled = owner
            .sync
            .cancel_control(&mut owner.store)
            .expect("cancel pairing");
        assert_eq!(canceled["canceled"], true);
        self.converge_online();
        self.assert_canceled_blocked();
    }

    fn assert_canceled_blocked(&mut self) {
        let _ = self
            .canceled
            .sync
            .pull_remote(&mut self.canceled.store, false);
        if self
            .canceled
            .store
            .reveal(SHARED, "BASE_SHARED", HUMAN)
            .is_ok()
        {
            sim_fail(self.seed, "canceled device read a secret");
        }
        if self
            .canceled
            .sync
            .approval_channel(&self.canceled.store)
            .is_ok()
        {
            sim_fail(self.seed, "canceled device opened an approval channel");
        }
    }

    fn op_remove_retiring(&mut self) {
        let Some(mut retiring) = self.retiring.take() else {
            return;
        };
        self.converge_online();
        let out = {
            let owner = &mut self.peers[0];
            owner
                .sync
                .untrust_remote(&mut owner.store, &retiring.id)
                .expect("remove retiring device")
        };
        assert_eq!(
            out["push"]["delivered"], true,
            "VAULTOS_SIM_SEED={}: {out}",
            self.seed
        );

        // Online peers confirm the removal using ordinary untrust before syncing.
        for i in self.online_indices(None) {
            if i == 0 {
                continue;
            }
            let peer = &mut self.peers[i];
            let err = peer
                .sync
                .pull_remote(&mut peer.store, false)
                .expect_err("peer must confirm removal");
            assert!(
                err.message.contains("removed from sync"),
                "VAULTOS_SIM_SEED={}: unexpected err: {}",
                self.seed,
                err.message
            );
            peer.sync
                .untrust(&mut peer.store, &retiring.id)
                .expect("confirm removal");
        }
        self.converge_online();

        let key = format!("AFTER_REMOVE_{}", self.counter);
        let val = self.next_val("post-rem");
        write(&mut self.peers[0], SHARED, &key, None, &val);
        self.secrets
            .insert((SHARED.to_owned(), key.clone(), None), val.clone());
        self.post_removal
            .push((SHARED.to_owned(), key.clone(), val));
        self.converge_online();

        assert!(
            retiring
                .sync
                .pull_remote(&mut retiring.store, false)
                .is_err(),
            "VAULTOS_SIM_SEED={}: removed device pulled after removal",
            self.seed
        );
        assert!(
            retiring.store.reveal(SHARED, &key, HUMAN).is_err(),
            "VAULTOS_SIM_SEED={}: removed device read post-removal key",
            self.seed
        );
        self.removed = Some(retiring);
    }

    fn op_remote_approval(&mut self, approve: bool) {
        // Ensure Server1 (index 2) and Owner1 (index 0) are online.
        if self.offline == Some(2) {
            self.bring_online();
        }
        self.converge_online();
        let project = if approve { SHARED } else { PRIVATE };
        let (pid, _) = self.peers[0]
            .store
            .find_project(project)
            .expect("find project")
            .expect("project exists");
        let sent = self.peers[2]
            .sync
            .approval_channel(&self.peers[2].store)
            .expect("server1 channel")
            .request(
                Description {
                    command: ApprovalCommand::Add,
                    details: vec![
                        (Field::Projects, vec![project.into()]),
                        (Field::NewKeys, vec!["APPROVAL_KEY".into()]),
                    ],
                },
                if approve {
                    "a".repeat(64)
                } else {
                    "b".repeat(64)
                },
                &[pid].into(),
            )
            .expect("request");
        send(&self.peers[2], std::slice::from_ref(sent.packet()));

        // If Private and Owner2 is excluded, verify Owner2 gets NO review.
        if project == PRIVATE && !self.owner2_in_private && self.offline != Some(1) {
            let empty = inbox(&mut self.peers[1]).expect("owner2 inbox");
            if !empty.reviews.is_empty() {
                sim_fail(
                    self.seed,
                    "excluded Owner2 received a Private approval review",
                );
            }
        }
        // Excluded Server2 never receives owner reviews.
        if self.offline != Some(3) {
            let empty = inbox(&mut self.peers[3]).expect("server2 inbox");
            if !empty.reviews.is_empty() {
                sim_fail(self.seed, "agent server Server2 received an owner review");
            }
        }

        let review = inbox(&mut self.peers[0])
            .expect("owner1 inbox")
            .reviews
            .pop()
            .expect("review for owner1");
        let choice = if approve {
            ApprovalChoice::Once
        } else {
            ApprovalChoice::Deny
        };
        let decision = self.peers[0]
            .sync
            .approval_channel(&self.peers[0].store)
            .expect("owner1 channel")
            .decide(&review, choice)
            .expect("owner1 decide");
        send(&self.peers[0], std::slice::from_ref(decision.packet()));

        let delivered = inbox(&mut self.peers[2]).expect("server1 answer inbox");
        let [answer] = delivered.answers.as_slice() else {
            sim_fail(
                self.seed,
                format!(
                    "expected 1 approval answer, got {}",
                    delivered.answers.len()
                ),
            );
        };
        if !sent.accepts(answer) {
            sim_fail(self.seed, "server1 rejected genuine owner decision");
        }
        if answer.choice() != choice {
            sim_fail(
                self.seed,
                format!("expected decision {choice:?}, got {:?}", answer.choice()),
            );
        }
        // Clear approval batches so ordinary sync stays clean.
        send(&self.peers[2], &[]);
        let _ = inbox(&mut self.peers[0]);
        send(&self.peers[0], &[]);
        self.converge_online();
    }

    fn op_conflict(&mut self, override_slot: bool) {
        // Need two online peers; pick Owner1 (0) and another online peer.
        let other = self
            .online_indices(Some(SHARED))
            .into_iter()
            .find(|&i| i != 0)
            .unwrap_or(2);
        self.converge_online();

        let key = if override_slot {
            "CONFLICT_ENV"
        } else {
            "CONFLICT_KEY"
        };
        let slot = if override_slot { Some("prod") } else { None };
        let val_a = self.next_val("conf-a");
        let val_b = self.next_val("conf-b");
        write(&mut self.peers[0], SHARED, key, slot, &val_a);
        write(&mut self.peers[other], SHARED, key, slot, &val_b);
        self.peers[0].push();

        // Ordinary pull MUST refuse to settle the conflict silently.
        let pull_err = {
            let peer = &mut self.peers[other];
            peer.sync
                .pull_remote(&mut peer.store, false)
                .expect_err("conflict must not be settled silently")
        };
        if pull_err.conflicts == 0 {
            sim_fail(
                self.seed,
                format!("expected conflicts > 0 on pull, got: {pull_err:?}"),
            );
        }
        // Push must also refuse while the conflict is unresolved.
        {
            let peer = &mut self.peers[other];
            assert!(
                peer.sync.push_remote(&mut peer.store, None).is_err(),
                "VAULTOS_SIM_SEED={}: push succeeded past unresolved conflict",
                self.seed
            );
        }

        let review = {
            let peer = &mut self.peers[other];
            peer.sync
                .conflicts(&mut peer.store)
                .expect("conflict review")
        };
        assert_eq!(review.conflicts.len(), 1, "expected 1 conflict in review");
        let conflict = &review.conflicts[0];
        let kind = if override_slot {
            // For override conflicts, pick Local or Remote deterministically from seed.
            if self.rng.usize(2) == 0 {
                ConflictChoiceKind::Local
            } else {
                ConflictChoiceKind::Remote
            }
        } else {
            match self.rng.usize(3) {
                0 => ConflictChoiceKind::Local,
                1 => ConflictChoiceKind::Remote,
                _ => ConflictChoiceKind::Both,
            }
        };
        let both_name = conflict.both_name.clone();
        let res = {
            let peer = &mut self.peers[other];
            peer.sync
                .resolve_conflicts(
                    &mut peer.store,
                    &review.digest,
                    &[ConflictChoice {
                        id: conflict.id.clone(),
                        choice: kind,
                    }],
                )
                .expect("resolve conflict")
        };
        let Resolution::Saved { resolved: 1, .. } = res else {
            sim_fail(self.seed, format!("unexpected resolution: {res:?}"));
        };

        match kind {
            ConflictChoiceKind::Local => {
                self.secrets.insert(
                    (SHARED.to_owned(), key.to_owned(), slot.map(str::to_owned)),
                    val_b,
                );
            }
            ConflictChoiceKind::Remote => {
                self.secrets.insert(
                    (SHARED.to_owned(), key.to_owned(), slot.map(str::to_owned)),
                    val_a,
                );
            }
            ConflictChoiceKind::Both => {
                // Both values must be preserved across `key` and `both_name`.
                let kept_orig = reveal_opt(&mut self.peers[other], SHARED, key, None)
                    .expect("original key after Both");
                let kept_copy = reveal_opt(&mut self.peers[other], SHARED, &both_name, None)
                    .expect("copy key after Both");
                let pair = BTreeSet::from([kept_orig.clone(), kept_copy.clone()]);
                if pair != BTreeSet::from([val_a.clone(), val_b.clone()]) {
                    sim_fail(
                        self.seed,
                        format!("KeepBoth lost a side: got {pair:?}, expected {val_a} & {val_b}"),
                    );
                }
                self.secrets
                    .insert((SHARED.to_owned(), key.to_owned(), None), kept_orig);
                self.secrets
                    .insert((SHARED.to_owned(), both_name, None), kept_copy);
            }
        }
        self.converge_online();
    }

    fn race_data_and_activity_vs_control(&mut self) {
        self.converge_online();
        let writer_idx = if self.offline != Some(2) { 2 } else { 1 };
        if self.offline == Some(0) || self.offline == Some(writer_idx) {
            return;
        }
        let key = format!("RACE_DATA_{}", self.counter);
        let val = self.next_val("raced");
        write(&mut self.peers[writer_idx], SHARED, &key, None, &val);
        let _ = self.peers[writer_idx]
            .store
            .reveal(SHARED, &key, HUMAN)
            .expect("race audit");
        self.secrets
            .insert((SHARED.to_owned(), key.clone(), None), val.clone());
        let staged = self.peers[writer_idx]
            .sync
            .stage_push(&self.peers[writer_idx].store, None)
            .expect("stage raced data+activity");

        // Owner1 wins the race with a real control change (promote then demote Server1).
        let target_id = self.peers[2].id.clone();
        let new_role = if self.rng.usize(2) == 0 {
            Role::Owner
        } else {
            Role::AgentServer
        };
        let owner = &mut self.peers[0];
        let _ = owner.sync.set_role(&mut owner.store, &target_id, new_role);
        // Ensure remote definitely moved even if Server1 already had new_role.
        let flip = if new_role == Role::Owner {
            Role::AgentServer
        } else {
            Role::Owner
        };
        assert_eq!(
            owner
                .sync
                .set_role(&mut owner.store, &target_id, flip)
                .expect("control race winner")["delivered"],
            true
        );
        // Restore Server1 to AgentServer if flipped so role invariants remain steady.
        if flip == Role::Owner {
            assert_eq!(
                owner
                    .sync
                    .set_role(&mut owner.store, &target_id, Role::AgentServer)
                    .expect("restore server role")["delivered"],
                true
            );
        }
        assert_eq!(
            self.peers[writer_idx].sync.deliver(&staged)["delivered"],
            false
        );
        self.peers[writer_idx].restart();
        self.converge_online();
        check(&mut self.peers[0], SHARED, &key, None, &val);
    }

    fn race_conflict_choice_vs_control(&mut self) {
        self.converge_online();
        if self.offline == Some(0) || self.offline == Some(1) {
            return;
        }
        let key = format!("RACE_CONF_{}", self.counter);
        let base = self.next_val("rcbase");
        write(&mut self.peers[0], SHARED, &key, None, &base);
        self.peers[0].push();
        self.peers[1].pull();

        let v0 = self.next_val("rc0");
        let v1 = self.next_val("rc1");
        write(&mut self.peers[0], SHARED, &key, None, &v0);
        self.peers[0].push();
        write(&mut self.peers[1], SHARED, &key, None, &v1);

        let choice = if self.rng.usize(2) == 0 {
            ConflictChoiceKind::Local
        } else {
            ConflictChoiceKind::Remote
        };
        let winner = if choice == ConflictChoiceKind::Local {
            v1.clone()
        } else {
            v0.clone()
        };
        {
            let owner2 = &mut self.peers[1];
            let err = owner2
                .sync
                .pull_remote(&mut owner2.store, false)
                .expect_err("expected conflict before race");
            assert!(err.conflicts > 0);
            let review = owner2
                .sync
                .conflicts(&mut owner2.store)
                .expect("conflict review");
            let row = review
                .conflicts
                .iter()
                .find(|r| r.local.key == key)
                .expect("conflict row");
            owner2.git(&["config", "remote.origin.receivepack", "false"]);
            let resolved = owner2
                .sync
                .resolve_conflicts(
                    &mut owner2.store,
                    &review.digest,
                    &[ConflictChoice {
                        id: row.id.clone(),
                        choice,
                    }],
                )
                .expect("resolve conflict");
            owner2.git(&["config", "--unset", "remote.origin.receivepack"]);
            assert!(matches!(
                resolved,
                Resolution::Saved {
                    delivered: false,
                    ..
                }
            ));
        }

        // Owner1 delivers a control change while Owner2's conflict choice commit is unpushed.
        let target_id = self.peers[2].id.clone();
        {
            let owner1 = &mut self.peers[0];
            assert_eq!(
                owner1
                    .sync
                    .set_role(&mut owner1.store, &target_id, Role::Owner)
                    .expect("promote")["delivered"],
                true
            );
            assert_eq!(
                owner1
                    .sync
                    .set_role(&mut owner1.store, &target_id, Role::AgentServer)
                    .expect("demote")["delivered"],
                true
            );
        }

        self.peers[1].restart();
        self.secrets
            .insert((SHARED.to_owned(), key.clone(), None), winner.clone());
        self.converge_online();
        check(&mut self.peers[0], SHARED, &key, None, &winner);
    }

    fn race_env_change_vs_control(&mut self) {
        self.converge_online();
        if self.offline == Some(0) || self.offline == Some(1) {
            return;
        }
        let key = format!("RACE_ENV_{}", self.counter);
        let base = self.next_val("rebase");
        let dev0 = self.next_val("redev0");
        let prod0 = self.next_val("reprod0");
        write(&mut self.peers[0], SHARED, &key, None, &base);
        write(&mut self.peers[0], SHARED, &key, Some("dev"), &dev0);
        write(&mut self.peers[0], SHARED, &key, Some("prod"), &prod0);
        self.peers[0].push();
        self.peers[1].pull();

        let dev1 = self.next_val("redev1");
        let prod1 = self.next_val("reprod1");
        write(&mut self.peers[1], SHARED, &key, Some("dev"), &dev1);
        let staged = self.peers[1]
            .sync
            .stage_push(&self.peers[1].store, None)
            .expect("stage env edit");

        // Owner1 edits the independent prod slot AND pushes a control change.
        write(&mut self.peers[0], SHARED, &key, Some("prod"), &prod1);
        self.peers[0].push();
        let target_id = self.peers[2].id.clone();
        {
            let owner1 = &mut self.peers[0];
            assert_eq!(
                owner1
                    .sync
                    .set_role(&mut owner1.store, &target_id, Role::Owner)
                    .expect("promote")["delivered"],
                true
            );
            assert_eq!(
                owner1
                    .sync
                    .set_role(&mut owner1.store, &target_id, Role::AgentServer)
                    .expect("demote")["delivered"],
                true
            );
        }
        assert_eq!(self.peers[1].sync.deliver(&staged)["delivered"], false);

        self.peers[1].restart();
        self.secrets
            .insert((SHARED.to_owned(), key.clone(), None), base.clone());
        self.secrets.insert(
            (SHARED.to_owned(), key.clone(), Some("dev".into())),
            dev1.clone(),
        );
        self.secrets.insert(
            (SHARED.to_owned(), key.clone(), Some("prod".into())),
            prod1.clone(),
        );
        self.converge_online();
        check(&mut self.peers[0], SHARED, &key, Some("dev"), &dev1);
        check(&mut self.peers[0], SHARED, &key, Some("prod"), &prod1);
    }

    fn fault_push_rejected(&mut self) {
        let idx = self.pick_online(Some(SHARED));
        self.peers[idx].pull();
        let key = format!("REJ_{}", self.counter);
        let val = self.next_val("rej");
        write(&mut self.peers[idx], SHARED, &key, None, &val);
        self.secrets
            .insert((SHARED.to_owned(), key.clone(), None), val.clone());

        let out = {
            let peer = &mut self.peers[idx];
            peer.git(&["config", "remote.origin.receivepack", "false"]);
            let out = peer.sync.push_remote(&mut peer.store, None);
            peer.git(&["config", "--unset", "remote.origin.receivepack"]);
            out
        };
        let rejected = match out {
            Ok(v) => v["delivered"] == false,
            Err(_) => true,
        };
        assert!(
            rejected,
            "VAULTOS_SIM_SEED={}: rejected push reported delivered",
            self.seed
        );
        // Acknowledged local value must still be intact and converge cleanly.
        check(&mut self.peers[idx], SHARED, &key, None, &val);
        self.sync_peer(idx);
    }

    fn fault_push_accepted_but_reported_failed(&mut self) {
        let idx = self.pick_online(Some(SHARED));
        self.peers[idx].pull();
        let key = format!("AMBIG_{}", self.counter);
        let val = self.next_val("ambig");
        write(&mut self.peers[idx], SHARED, &key, None, &val);
        self.secrets
            .insert((SHARED.to_owned(), key.clone(), None), val.clone());

        let before_tip = remote_tip(&self.home);
        let script = write_receive_pack_fail_after_accept(&self.home);
        let cmd = format!("sh {}", script.display());
        let out = {
            let peer = &mut self.peers[idx];
            peer.git(&["config", "remote.origin.receivepack", &cmd]);
            let out = peer
                .sync
                .push_remote(&mut peer.store, None)
                .expect("push receipt");
            peer.git(&["config", "--unset", "remote.origin.receivepack"]);
            out
        };
        assert_eq!(
            out["delivered"], false,
            "VAULTOS_SIM_SEED={}: expected failed delivery report, got {out}",
            self.seed
        );
        assert_ne!(
            remote_tip(&self.home),
            before_tip,
            "VAULTOS_SIM_SEED={}: remote did not actually accept the commit",
            self.seed
        );
        // Restart peer and recover through ordinary sync.
        self.peers[idx].restart();
        self.sync_peer(idx);
        check(&mut self.peers[idx], SHARED, &key, None, &val);
    }

    fn fault_stale_and_withheld_host(&mut self) {
        self.converge_online();
        if self.tip_history.len() < 2 {
            return;
        }
        let real_tip = remote_tip(&self.home);
        let older_tip = self.tip_history[0].clone();
        if older_tip == real_tip {
            return;
        }
        set_remote_tip(&self.home, &older_tip);
        for i in self.online_indices(None) {
            let peer = &mut self.peers[i];
            let pins_before = peer.pins();
            let _ = peer.sync.pull_remote(&mut peer.store, false);
            // A stale/withheld host must never roll back a peer's verified pins
            // or erase an acknowledged value.
            assert_eq!(
                peer.pins(),
                pins_before,
                "VAULTOS_SIM_SEED={}: stale host rolled back pins on {}",
                self.seed,
                peer.id
            );
            let expected =
                self.secrets[&(SHARED.to_owned(), "BASE_SHARED".to_owned(), None)].clone();
            check(peer, SHARED, "BASE_SHARED", None, &expected);
        }
        // Restore genuine host tip and converge cleanly.
        set_remote_tip(&self.home, &real_tip);
        self.converge_online();
    }

    fn go_offline(&mut self) {
        if self.offline.is_some() {
            return;
        }
        self.converge_online();
        // Take Owner2 (1), Server1 (2), or Server2 (3) offline.
        let choice = 1 + self.rng.usize(3);
        self.offline = Some(choice);
        // Let the offline peer also make a disjoint local edit while disconnected.
        let key = format!("OFFLINE_EDIT_{}", self.counter);
        let val = self.next_val("offline");
        write(&mut self.peers[choice], SHARED, &key, None, &val);
        self.secrets.insert((SHARED.to_owned(), key, None), val);
    }

    fn bring_online(&mut self) {
        let Some(idx) = self.offline.take() else {
            return;
        };
        // If Retiring was removed while this peer was offline, confirm removal first.
        if let Some(removed) = &self.removed {
            let peer = &mut self.peers[idx];
            if let Err(err) = peer.sync.pull_remote(&mut peer.store, false) {
                if err.message.contains("removed from sync") {
                    peer.sync
                        .untrust(&mut peer.store, &removed.id)
                        .expect("confirm removal after offline");
                }
            }
        }
        self.converge_online();
    }

    fn fault_damaged_activity(&mut self) {
        self.converge_online();
        // Pick an online peer (prefer Server2 or Server1) and damage BOTH
        // checkout `audit/` files AND its local `audit.log`.
        let idx = self
            .online_indices(Some(SHARED))
            .into_iter()
            .next_back()
            .unwrap_or(0);
        let audit_dir = self.peers[idx].sync.repo().join("audit");
        std::fs::create_dir_all(&audit_dir).expect("audit dir");
        if let Ok(rd) = std::fs::read_dir(&audit_dir) {
            for entry in rd.flatten() {
                if entry.path().is_file() {
                    let _ = std::fs::write(entry.path(), b"damaged-activity-bytes");
                }
            }
        }
        std::fs::write(audit_dir.join("stray-corrupt.age"), b"not-valid-age")
            .expect("write stray audit");

        // Also corrupt the local audit.log and reopen Store so audit_problem() is set.
        let log_path = self.peers[idx]
            .store
            .data_dir()
            .join(vaultos_core::audit::FILE);
        self.peers[idx].store.lock();
        std::fs::write(&log_path, b"{\"corrupt\":true}\n").expect("corrupt local audit.log");
        let dir = self.peers[idx].store.data_dir().to_owned();
        let mut reopened = Store::new(&dir).expect("reopen store");
        reopened
            .unlock(&SecretString::new("synthetic-sync-password"), None)
            .expect("unlock with damaged audit");
        assert!(
            reopened.audit_problem().is_some(),
            "VAULTOS_SIM_SEED={}: expected audit problem",
            self.seed
        );
        self.peers[idx].store = reopened;

        // Now exchange real secret updates in BOTH directions: activity damage
        // must never stop secret sync or IN_SYNC convergence.
        let from_other = self
            .online_indices(Some(SHARED))
            .into_iter()
            .find(|&i| i != idx)
            .unwrap_or(0);
        let k1 = format!("ACT_IN_{}", self.counter);
        let v1 = self.next_val("act-in");
        write(&mut self.peers[from_other], SHARED, &k1, None, &v1);
        self.secrets
            .insert((SHARED.to_owned(), k1.clone(), None), v1.clone());

        let k2 = format!("ACT_OUT_{}", self.counter);
        let v2 = self.next_val("act-out");
        write(&mut self.peers[idx], SHARED, &k2, None, &v2);
        self.secrets
            .insert((SHARED.to_owned(), k2.clone(), None), v2.clone());

        self.converge_online();
        check(&mut self.peers[idx], SHARED, &k1, None, &v1);
        check(&mut self.peers[from_other], SHARED, &k2, None, &v2);
    }

    fn verify_all_invariants(&mut self) {
        self.bring_online();
        self.converge_online();

        // 1. Every active device is IN_SYNC.
        for peer in &mut self.peers {
            let status = peer.sync.status_remote(&mut peer.store).expect("status");
            if status["state"] != "IN_SYNC" {
                sim_fail(
                    self.seed,
                    format!("peer {} did not reach IN_SYNC: {status}", peer.id),
                );
            }
        }

        // 2. No acknowledged value lost on any eligible active device;
        //    no excluded device reads forbidden Private secrets.
        let secrets = self.secrets.clone();
        for ((project, key, slot), expected) in &secrets {
            for i in 0..self.peers.len() {
                let allowed = match project.as_str() {
                    PRIVATE => i == 0 || i == 2 || (i == 1 && self.owner2_in_private),
                    _ => true,
                };
                if allowed {
                    check(&mut self.peers[i], project, key, slot.as_deref(), expected);
                } else if i == 3 {
                    // Server2 was excluded from Private from the very beginning.
                    if reveal_opt(&mut self.peers[i], project, key, slot.as_deref()).is_some() {
                        sim_fail(
                            self.seed,
                            format!("excluded Server2 read forbidden {project}/{key}"),
                        );
                    }
                }
            }
        }

        // 3. Owner2 cannot read any Private secret added/updated after its exclusion.
        for (key, forbidden_val) in &self.private_after_owner2_excluded {
            if let Some(got) = reveal_opt(&mut self.peers[1], PRIVATE, key, None) {
                if &got == forbidden_val {
                    sim_fail(
                        self.seed,
                        format!("excluded Owner2 read post-exclusion Private/{key}"),
                    );
                }
            }
        }

        // 4. Permanently deleted keys did not resurrect on any active device.
        for (project, key) in &self.deleted {
            for i in 0..self.peers.len() {
                if reveal_opt(&mut self.peers[i], project, key, None).is_some() {
                    sim_fail(
                        self.seed,
                        format!(
                            "deleted {project}/{key} resurrected on {}",
                            self.peers[i].id
                        ),
                    );
                }
            }
        }

        // 5. Links resolve to the current source value on devices with both projects,
        //    and fail on excluded Server2 when the source is in Private.
        for ((cproj, ckey), (sproj, skey)) in &self.links {
            let expected = &secrets[&(sproj.clone(), skey.clone(), None)];
            for i in 0..self.peers.len() {
                let has_source =
                    sproj != PRIVATE || i == 0 || i == 2 || (i == 1 && self.owner2_in_private);
                if has_source {
                    check(&mut self.peers[i], cproj, ckey, None, expected);
                } else if i == 3 && reveal_opt(&mut self.peers[i], cproj, ckey, None).is_some() {
                    sim_fail(
                        self.seed,
                        format!("excluded Server2 read Private secret via link {cproj}/{ckey}"),
                    );
                }
            }
        }

        // 6. Removed device cannot pull or read any post-removal secret.
        if let Some(mut retiring) = self.removed.take() {
            assert!(
                retiring
                    .sync
                    .pull_remote(&mut retiring.store, false)
                    .is_err(),
                "VAULTOS_SIM_SEED={}: removed device pulled at end",
                self.seed
            );
            for (project, key, forbidden) in &self.post_removal {
                if reveal_opt(&mut retiring, project, key, None).as_deref()
                    == Some(forbidden.as_str())
                {
                    sim_fail(
                        self.seed,
                        format!("removed device read post-removal {project}/{key}"),
                    );
                }
            }
            self.removed = Some(retiring);
        }

        // 7. Canceled candidate never gained access.
        self.assert_canceled_blocked();
    }
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Add,
    Edit,
    Rotate,
    Rename,
    Move,
    Delete,
    EnvConfigAndRemove,
    LinkChange,
    RestrictPrivate,
    CancelPairing,
    RemoveRetiring,
    RemoteApprove,
    RemoteDeny,
    ConflictNormal,
    ConflictOverride,
    FaultRejected,
    FaultAcceptedFailed,
    FaultStaleHost,
    FaultOffline,
    FaultDamagedActivity,
    RaceDataAndActivity,
    RaceConflictChoice,
    RaceEnvChange,
}

#[test]
fn multi_device_simulation() {
    let seed = seed();
    let root = tempfile::tempdir().expect("simulation home");
    let mut world = World::new(seed, root.path());

    // Every seed on Linux (or when VAULTOS_SIM_SEED / VAULTOS_SIM_FULL is set)
    // exercises all product features, races and faults in a shuffled order.
    // Default macOS `cargo test` uses a compact fixed subset so macOS CI stays
    // well inside its timeout while deterministic race/crash/SIGKILL tests all run.
    let full = !cfg!(target_os = "macos")
        || std::env::var_os("VAULTOS_SIM_SEED").is_some()
        || std::env::var_os("VAULTOS_SIM_FULL").is_some();
    let mut plan = if full {
        vec![
            Step::Add,
            Step::Edit,
            Step::Rotate,
            Step::Rename,
            Step::Move,
            Step::Delete,
            Step::EnvConfigAndRemove,
            Step::LinkChange,
            Step::RestrictPrivate,
            Step::CancelPairing,
            Step::RemoveRetiring,
            Step::RemoteApprove,
            Step::RemoteDeny,
            Step::ConflictNormal,
            Step::ConflictOverride,
            Step::FaultRejected,
            Step::FaultAcceptedFailed,
            Step::FaultStaleHost,
            Step::FaultOffline,
            Step::FaultDamagedActivity,
            Step::RaceDataAndActivity,
            Step::RaceConflictChoice,
            Step::RaceEnvChange,
        ]
    } else {
        vec![
            Step::Add,
            Step::Rotate,
            Step::EnvConfigAndRemove,
            Step::LinkChange,
            Step::RestrictPrivate,
            Step::CancelPairing,
            Step::RemoveRetiring,
            Step::RemoteApprove,
            Step::ConflictNormal,
            Step::FaultDamagedActivity,
            Step::RaceDataAndActivity,
            Step::RaceEnvChange,
        ]
    };
    let default_extra = if full { 2 } else { 0 };
    let extra = std::env::var("VAULTOS_SIM_EXTRA_STEPS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(default_extra);
    let fillers = [Step::Add, Step::Edit, Step::Rotate, Step::FaultRejected];
    for _ in 0..extra {
        let pick = fillers[world.rng.usize(fillers.len())];
        plan.push(pick);
    }
    world.rng.shuffle(&mut plan);

    let mut offline_countdown: usize = 0;
    for (idx, step) in plan.into_iter().enumerate() {
        eprintln!("VAULTOS_SIM_SEED={seed} step {}: {step:?}", idx + 1);
        match step {
            Step::Add => world.op_add(),
            Step::Edit => world.op_edit_or_rotate(false),
            Step::Rotate => world.op_edit_or_rotate(true),
            Step::Rename => world.op_rename(),
            Step::Move => world.op_move(),
            Step::Delete => world.op_delete(),
            Step::EnvConfigAndRemove => world.op_env_configure_and_remove(),
            Step::LinkChange => world.op_link_change(),
            Step::RestrictPrivate => world.op_restrict_private_and_rotate(),
            Step::CancelPairing => world.op_cancel_pairing(),
            Step::RemoveRetiring => world.op_remove_retiring(),
            Step::RemoteApprove => world.op_remote_approval(true),
            Step::RemoteDeny => world.op_remote_approval(false),
            Step::ConflictNormal => world.op_conflict(false),
            Step::ConflictOverride => world.op_conflict(true),
            Step::FaultRejected => world.fault_push_rejected(),
            Step::FaultAcceptedFailed => world.fault_push_accepted_but_reported_failed(),
            Step::FaultStaleHost => world.fault_stale_and_withheld_host(),
            Step::FaultOffline => {
                world.go_offline();
                offline_countdown = 3;
            }
            Step::FaultDamagedActivity => world.fault_damaged_activity(),
            Step::RaceDataAndActivity => world.race_data_and_activity_vs_control(),
            Step::RaceConflictChoice => world.race_conflict_choice_vs_control(),
            Step::RaceEnvChange => world.race_env_change_vs_control(),
        }
        if world.offline.is_some() {
            if offline_countdown == 0 {
                world.bring_online();
            } else {
                offline_countdown -= 1;
            }
        }
    }
    world.verify_all_invariants();
}
