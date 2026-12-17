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
