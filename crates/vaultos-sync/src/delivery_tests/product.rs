//! A black-box check above the control model. Every peer has its own encrypted
//! vault and checkout. Only the transport and crash boundary are under test control.
#[cfg(debug_assertions)]
#[path = "product/crashes.rs"]
mod crashes;
#[path = "product/world.rs"]
mod world;

use super::approvals::trio;
use super::{Action, Peer};
use crate::Role;
use vaultos_core::environments::Lookup;
use vaultos_core::model::HUMAN;
use vaultos_core::{Fields, SecretString};

const DEFAULT_SEED: u64 = 0x5417_4f53_2026_1217;

pub(super) struct Rng(u64);

impl Rng {
    pub(super) fn new(seed: u64) -> Self {
        Self(seed ^ 0x9e37_79b9_7f4a_7c15)
    }

    pub(super) fn next_u64(&mut self) -> u64 {
        let mut z = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        self.0 = z;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub(super) fn usize(&mut self, bound: usize) -> usize {
        assert!(bound > 0);
        (self.next_u64() % bound as u64) as usize
    }

    pub(super) fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.usize(i + 1);
            items.swap(i, j);
        }
    }
}

pub(super) fn seed() -> u64 {
    let seed = std::env::var("VAULTOS_SIM_SEED")
        .map(|s| s.parse().expect("decimal VAULTOS_SIM_SEED"))
        .unwrap_or(DEFAULT_SEED);
    eprintln!("VAULTOS_SIM_SEED={seed}");
    seed
}

pub(super) fn sim_fail(seed: u64, message: impl std::fmt::Display) -> ! {
    panic!("VAULTOS_SIM_SEED={seed}: {message}");
}

fn write(peer: &mut Peer, project: &str, key: &str, slot: Option<&str>, value: &str) {
    peer.store
        .set_item_in(
            project,
            &Fields {
                key: key.into(),
                value: Some(SecretString::new(value)),
                ..Default::default()
            },
            slot,
            HUMAN,
        )
        .expect("write value");
}

fn check(peer: &mut Peer, project: &str, key: &str, slot: Option<&str>, value: &str) {
    let mut lookup = slot.map(Lookup::named).unwrap_or_default();
    lookup.strict = slot.is_some();
    assert!(
        peer.store
            .reveal_in(project, key, &lookup, HUMAN)
            .is_ok_and(|r| r.value.expose() == value),
        "missing or changed value in {project}/{key} {slot:?} on {}",
        peer.id
    );
}

// Like the ordinary user, retry a pull and push after a reported delivery
// failure. No reset, manual Git cleanup, conflict acceptance or pin rollback.
fn converge(peers: &mut [&mut Peer]) {
    let mut states = Vec::new();
    for _ in 0..5 {
        states.clear();
        for peer in &mut *peers {
            if let Err(e) = peer.sync.pull_remote(&mut peer.store, false) {
                assert_eq!(e.conflicts, 0, "unexpected dispute");
                states.push(format!("pull {}", e.code));
            }
            match peer.sync.push_remote(&mut peer.store, None) {
                Err(e) => {
                    assert_eq!(e.conflicts, 0, "unexpected dispute");
                    states.push(format!("push {}", e.code));
                }
                Ok(receipt) if receipt["delivered"] != true => {
                    states.push(format!("push {}", receipt["code"]))
                }
                _ => {}
            }
        }
        for peer in &mut *peers {
            let status = peer.sync.status_remote(&mut peer.store).expect("status");
            if status["state"] != "IN_SYNC" {
                states.push(format!("{} {}", peer.id, status["state"]));
            }
        }
        if states.is_empty() {
            return;
        }
    }
    panic!("ordinary sync did not converge: {states:?}");
}

#[derive(Clone, Copy, Debug)]
enum Change {
    Control(Action),
    Demote,
    Cancel,
}

fn race(change: Change) {
    let seed = seed();
    eprintln!("Racing an ordinary data push with {change:?}");
    let home = tempfile::tempdir().expect("local group");
    let (mut owner, mut server, mut writer) = trio(home.path());
    for project in ["Example", "Unrelated"] {
        owner.store.create_project(project, HUMAN).expect("create");
    }
    write(&mut owner, "Example", "ROTATE", None, "initial");
    write(&mut owner, "Unrelated", "BASE", None, "base");
    owner.push();
    let mut joining = None;
    match change {
        Change::Control(Action::Pair | Action::Approve) | Change::Cancel => {
            let mut candidate = Peer::new(home.path(), "Joining");
            candidate.request(&owner);
            owner.pull();
            joining = Some(candidate);
        }
        Change::Demote => {
            assert_eq!(
                Action::Role.run(&mut owner, &server).expect("promote")["delivered"],
                true
            );
        }
        _ => {}
    }
    writer.pull();
    let target = joining.as_ref().unwrap_or(&server);
    let value = format!("synthetic-{seed}");
    write(&mut writer, "Unrelated", "DURABLE", None, &value);
    // The fetch succeeded, the local data commit was made, and a different
    // owner's genuine control commit wins before receive-pack starts.
    let staged = writer
        .sync
        .stage_push(&writer.store, None)
        .expect("stage data");
    match change {
        Change::Control(action) => {
            assert_eq!(
                action.run(&mut owner, target).expect("access change")["delivered"],
                true
            );
        }
        Change::Demote => {
            assert_eq!(
                owner
                    .sync
                    .set_role(&mut owner.store, &target.id, Role::AgentServer)
                    .expect("demote")["delivered"],
                true
            );
        }
        Change::Cancel => {
            owner.git(&["config", "remote.origin.receivepack", "false"]);
            let pending = Action::Approve
                .run(&mut owner, target)
                .expect("rejected push");
            owner.git(&["config", "--unset", "remote.origin.receivepack"]);
            assert_eq!(pending["delivered"], false);
            assert_eq!(
                owner.sync.cancel_control(&mut owner.store).expect("cancel")["canceled"],
                true
            );
        }
    }
    assert_eq!(writer.sync.deliver(&staged)["delivered"], false);
    writer.restart();
    if matches!(change, Change::Control(Action::Remove)) {
        // Removing a peer requires each remaining device to confirm untrust
        // before accepting the updated device list.
        let halted = writer
            .sync
            .pull_remote(&mut writer.store, false)
            .expect_err("must confirm peer removal");
        assert!(
            halted.message.contains("removed from sync"),
            "unexpected removal error: {halted}"
        );
        writer
            .sync
            .untrust(&mut writer.store, &server.id)
            .expect("confirm removal");
    }
    let mut active = vec![&mut writer, &mut owner];
    if !matches!(change, Change::Control(Action::Remove)) {
        active.push(&mut server);
    }
    if !matches!(change, Change::Cancel) {
        active.extend(joining.as_mut());
    }
    converge(&mut active);
    for device in active {
        check(device, "Unrelated", "DURABLE", None, &value);
    }
    if matches!(change, Change::Cancel) {
        let candidate = joining.as_mut().expect("canceled device");
        let _ = candidate.sync.pull_remote(&mut candidate.store, false);
        assert!(candidate
            .store
            .reveal("Unrelated", "DURABLE", HUMAN)
            .is_err());
        assert!(candidate.sync.approval_channel(&candidate.store).is_err());
    }
    if matches!(change, Change::Control(Action::Remove)) {
        assert!(server.sync.pull_remote(&mut server.store, false).is_err());
        assert!(server.store.reveal("Unrelated", "DURABLE", HUMAN).is_err());
    }
}

macro_rules! race_test {
    ($name:ident, $action:expr) => {
        #[test]
        fn $name() {
            race($action);
        }
    };
}
race_test!(data_vs_pair, Change::Control(Action::Pair));
race_test!(data_vs_approval, Change::Control(Action::Approve));
race_test!(data_vs_restriction, Change::Control(Action::Scope));
race_test!(data_vs_promotion, Change::Control(Action::Role));
race_test!(data_vs_demotion, Change::Demote);
race_test!(data_vs_removal, Change::Control(Action::Remove));
race_test!(data_vs_cancellation, Change::Cancel);

#[test]
fn conflict_choice_vs_control_race() {
    use crate::conflicts::{Choice as ConflictChoiceKind, ConflictChoice, Resolution};

    let seed = seed();
    let home = tempfile::tempdir().expect("conflict race home");
    let (mut owner1, mut server, mut owner2) = trio(home.path());
    owner1.store.create_project("Demo", HUMAN).expect("project");
    write(&mut owner1, "Demo", "SHARED", None, "v0");
    write(&mut owner1, "Demo", "BOTH_KEY", None, "b0");
    write(&mut owner1, "Demo", "REMOTE_KEY", None, "r0");
    owner1.push();
    converge(&mut [&mut owner1, &mut owner2, &mut server]);

    // Both owners concurrently edit all three keys to create real disputes.
    write(&mut owner1, "Demo", "SHARED", None, "owner1-v1");
    write(&mut owner1, "Demo", "BOTH_KEY", None, "owner1-b1");
    write(&mut owner1, "Demo", "REMOTE_KEY", None, "owner1-r1");
    owner1.push();

    write(&mut owner2, "Demo", "SHARED", None, "owner2-v1");
    write(&mut owner2, "Demo", "BOTH_KEY", None, "owner2-b1");
    write(&mut owner2, "Demo", "REMOTE_KEY", None, "owner2-r1");

    // owner2 pulls, sees all three disputes, and resolves them with Local, Both, Remote.
    let err = owner2
        .sync
        .pull_remote(&mut owner2.store, false)
        .expect_err("dispute expected");
    assert_eq!(err.conflicts, 3, "expected 3 disputes: {err}");
    let review = owner2.sync.conflicts(&mut owner2.store).expect("review");
    assert_eq!(review.conflicts.len(), 3);
    let mut choices = Vec::new();
    let mut both_copy_name = String::new();
    for row in &review.conflicts {
        let choice = match row.local.key.as_str() {
            "SHARED" => ConflictChoiceKind::Local,
            "BOTH_KEY" => {
                both_copy_name = row.both_name.clone();
                ConflictChoiceKind::Both
            }
            "REMOTE_KEY" => ConflictChoiceKind::Remote,
            other => panic!("unexpected conflict key {other}"),
        };
        choices.push(ConflictChoice {
            id: row.id.clone(),
            choice,
        });
    }

    // Force owner2's push during resolve_conflicts to fail delivery after committing
    // locally, while owner1 simultaneously delivers a control change (scope restriction).
    owner2.git(&["config", "remote.origin.receivepack", "false"]);
    let resolved = owner2
        .sync
        .resolve_conflicts(&mut owner2.store, &review.digest, &choices)
        .expect("resolve conflicts");
    owner2.git(&["config", "--unset", "remote.origin.receivepack"]);
    match resolved {
        Resolution::Saved {
            resolved: count,
            delivered,
            ..
        } => {
            assert_eq!(count, 3);
            assert!(!delivered, "delivery should fail to leave commit unpushed");
        }
        other => panic!("expected Saved resolution, got {other:?}"),
    }

    // owner1 wins the race with a real control change (promote server to Owner).
    assert_eq!(
        owner1
            .sync
            .set_role(&mut owner1.store, &server.id, Role::Owner)
            .expect("promote")["delivered"],
        true
    );

    owner2.restart();
    converge(&mut [&mut owner2, &mut owner1, &mut server]);
    for peer in [&mut owner1, &mut owner2, &mut server] {
        check(peer, "Demo", "SHARED", None, "owner2-v1");
        check(peer, "Demo", "BOTH_KEY", None, "owner2-b1");
        check(peer, "Demo", &both_copy_name, None, "owner1-b1");
        check(peer, "Demo", "REMOTE_KEY", None, "owner1-r1");
    }
    let _ = seed;
}

#[test]
fn activity_batch_vs_control_race() {
    let seed = seed();
    let home = tempfile::tempdir().expect("activity race home");
    let (mut owner1, mut server, mut owner2) = trio(home.path());
    owner1.store.create_project("Demo", HUMAN).expect("project");
    write(&mut owner1, "Demo", "TRACKED", None, "initial");
    owner1.push();
    converge(&mut [&mut owner1, &mut owner2, &mut server]);

    // Establish an initial activity checkpoint from server.
    let _ = server
        .store
        .reveal("Demo", "TRACKED", HUMAN)
        .expect("baseline reveal");
    server.push();
    converge(&mut [&mut owner1, &mut owner2, &mut server]);

    // Server creates a new activity batch and stages it locally (unpushed commit
    // touching audit/<server>.json + segment + activity-state.enc published_commit).
    let marker_key = format!("AUDIT_RACE_{seed}");
    write(&mut server, "Demo", &marker_key, None, "synthetic-audit");
    let _ = server
        .store
        .reveal("Demo", &marker_key, HUMAN)
        .expect("race reveal");
    let staged = server
        .sync
        .stage_push(&server.store, None)
        .expect("stage server activity+data");

    // Owner1 wins the race with an owner audience change (demote owner2),
    // which changes auth.head() and the activity encryption recipients.
    assert_eq!(
        owner1
            .sync
            .set_role(&mut owner1.store, &owner2.id, Role::AgentServer)
            .expect("demote owner2")["delivered"],
        true
    );
    assert_eq!(server.sync.deliver(&staged)["delivered"], false);

    server.restart();
    converge(&mut [&mut server, &mut owner1, &mut owner2]);
    check(&mut owner1, "Demo", &marker_key, None, "synthetic-audit");

    // Verify server's activity was re-encrypted for the current owner audience
    // and delivered with zero gaps, zero restarts, and zero problems.
    let page = owner1
        .sync
        .activity(
            &owner1.store,
            &vaultos_core::activity::Query {
                limit: Some(200),
                ..Default::default()
            },
        )
        .expect("read activity");
    let server_src = page
        .devices
        .iter()
        .find(|d| d.id == server.id)
        .expect("server device in activity");
    assert!(
        server_src.problems.is_empty() && server_src.gaps.is_empty() && server_src.problem.is_none(),
        "VAULTOS_SIM_SEED={seed}: unexpected server activity problems/gaps after race: {server_src:?}"
    );
    assert!(
        page.entries.iter().any(|row| row.device_id == server.id
            && row.action == "reveal"
            && row.keys.iter().any(|k| k == &marker_key)),
        "VAULTOS_SIM_SEED={seed}: missing server activity row for {marker_key} after race"
    );
}

#[test]
fn environment_change_vs_control_race() {
    let seed = seed();
    let home = tempfile::tempdir().expect("env race home");
    let (mut owner1, mut server, mut owner2) = trio(home.path());
    for project in ["Demo", "Consumer"] {
        owner1
            .store
            .create_project(project, HUMAN)
            .expect("project");
    }
    for env in ["dev", "prod"] {
        owner1
            .store
            .configure_environment("Demo", env, Some(env == "prod"), HUMAN)
            .expect("configure env");
    }
    write(&mut owner1, "Demo", "API_KEY", None, "base-val");
    write(&mut owner1, "Demo", "API_KEY", Some("dev"), "dev-0");
    write(&mut owner1, "Demo", "API_KEY", Some("prod"), "prod-0");
    write(&mut owner1, "Demo", "ALT_SRC", None, "alt-val");
    owner1
        .store
        .link_item("Consumer", "LINKED", "Demo", "API_KEY", false, HUMAN)
        .expect("initial link");
    owner1.push();
    converge(&mut [&mut owner1, &mut owner2, &mut server]);

    // Concurrent #106 catalog + override merge: both owners create "qa" and edit
    // different override slots of Demo/API_KEY. owner1 pushes first; owner2 pulls
    // (producing a #106 merged catalog + merged record), updates the link, and
    // stages its push. Before owner2 delivers, owner1 wins with a control change!
    owner1
        .store
        .configure_environment("Demo", "qa", Some(false), HUMAN)
        .expect("owner1 qa");
    write(&mut owner1, "Demo", "API_KEY", Some("prod"), "prod-1");
    owner1.push();

    owner2
        .store
        .configure_environment("Demo", "qa", Some(false), HUMAN)
        .expect("owner2 qa");
    owner2
        .store
        .configure_environment("Demo", "staging", Some(false), HUMAN)
        .expect("owner2 staging");
    write(&mut owner2, "Demo", "API_KEY", Some("dev"), "dev-1");
    write(&mut owner2, "Demo", "API_KEY", Some("staging"), "staging-1");
    owner2
        .store
        .delete_item("Consumer", "LINKED", HUMAN)
        .expect("trash old link");
    owner2
        .store
        .purge_item("Consumer", "LINKED", HUMAN)
        .expect("purge old link");
    owner2
        .store
        .link_item("Consumer", "LINKED", "Demo", "ALT_SRC", false, HUMAN)
        .expect("relink to ALT_SRC");
    owner2.pull();

    let staged = owner2
        .sync
        .stage_push(&owner2.store, None)
        .expect("stage merged env+link");

    // owner1 wins the race with a real control change AND another prod edit.
    write(&mut owner1, "Demo", "API_KEY", Some("prod"), "prod-2");
    owner1.push();
    assert_eq!(
        owner1
            .sync
            .set_role(&mut owner1.store, &server.id, Role::Owner)
            .expect("promote server")["delivered"],
        true
    );
    assert_eq!(owner2.sync.deliver(&staged)["delivered"], false);

    owner2.restart();
    converge(&mut [&mut owner2, &mut owner1, &mut server]);
    for peer in [&mut owner1, &mut owner2, &mut server] {
        check(peer, "Demo", "API_KEY", None, "base-val");
        check(peer, "Demo", "API_KEY", Some("dev"), "dev-1");
        check(peer, "Demo", "API_KEY", Some("prod"), "prod-2");
        check(peer, "Demo", "API_KEY", Some("staging"), "staging-1");
        check(peer, "Consumer", "LINKED", None, "alt-val");
    }
    let _ = seed;
}
