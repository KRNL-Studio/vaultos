//! Multiple enrolled devices, signed format 4 records, and actual push/pull plans.
use super::{contains, pair, Dev};
use vaultos_core::environments::Lookup;
use vaultos_core::model::HUMAN;
use vaultos_core::{Fields, SecretString};

#[test]
fn rename_chains_swaps_and_reusing_a_key_as_a_link_pull_atomically() {
    let (_root, _repo, mut a, mut b) = pair();
    for (name, value) in [("API_KEY", "first"), ("B", "second"), ("C", "third")] {
        a.set("App", name, value);
    }
    a.set("Source", "ONE", "shared");
    a.set("Other", "VERSION", "before");
    a.push();
    b.pull();
    b.set("App", "C", "changed");
    b.push();
    a.pull();
    a.store.rename_item("App", "API_KEY", "OLD", HUMAN).unwrap();
    a.set("App", "API_KEY", "replacement");
    a.set("Other", "VERSION", "after");
    a.push();
    assert!(b.pull().conflicts.is_empty());
    assert!(b.value("App", "API_KEY") == "replacement");
    assert!(b.value("App", "OLD") == "first");
    assert!(b.value("Other", "VERSION") == "after");
    for (from, to) in [
        ("OLD", "TMP"),
        ("B", "OLD"),
        ("C", "B"),
        ("TMP", "C"),
        ("API_KEY", "D"),
    ] {
        a.store.rename_item("App", from, to, HUMAN).unwrap();
    }
    a.store
        .link_item("App", "API_KEY", "Source", "ONE", false, HUMAN)
        .unwrap();
    a.push();
    b.pull();
    assert!(b.value("App", "API_KEY") == "shared");
    assert!(b.value("App", "D") == "replacement");
    assert!(b.value("App", "B") == "changed");
    assert!(b.value("App", "C") == "first");
    assert!(b.value("App", "OLD") == "second");
    assert!(!b.store.item_history("App", "B", HUMAN).unwrap().is_empty());
    assert!(b.store.item_history("App", "C", HUMAN).unwrap().is_empty());
    assert_eq!(a.fingerprint(), b.fingerprint());
    assert!(!b.pull().changes());
}

#[test]
fn final_duplicate_names_abort_the_whole_pull() {
    let (_root, _repo, mut a, mut b) = pair();
    a.set("App", "OLD", "first");
    a.set("Other", "VERSION", "before");
    a.push();
    b.pull();
    b.set("App", "NEW", "second");
    a.store.rename_item("App", "OLD", "NEW", HUMAN).unwrap();
    a.set("Other", "VERSION", "after");
    a.push();
    let before = b.fingerprint();
    for accept in [false, true] {
        let error = b.sync.pull(&mut b.store, true, accept).unwrap_err();
        assert!(error.message.contains("collision"));
        assert_eq!(b.fingerprint(), before);
    }
}

fn override_value(d: &mut Dev, key: &str, env: &str, value: &str) {
    let fields = Fields {
        key: key.into(),
        value: Some(SecretString::new(value)),
        ..Default::default()
    };
    d.store
        .set_item_in("App", &fields, Some(env), HUMAN)
        .unwrap();
}

fn expect_override(d: &mut Dev, key: &str, env: &str, expected: &str) {
    let lookup = Lookup {
        strict: true,
        ..Lookup::named(env)
    };
    assert!(
        d.store
            .reveal_in("App", key, &lookup, HUMAN)
            .unwrap()
            .value
            .expose()
            == expected
    );
}

#[test]
fn concurrent_catalogs_unify_names_keep_protection_and_remap_both_devices() {
    let (_root, repo, mut a, mut b) = pair();
    a.set("App", "LEFT", "normal-left");
    a.set("App", "RIGHT", "normal-right");
    a.push();
    b.pull();
    for (d, protected, extra, key) in [
        (&mut a, true, "east", "LEFT"),
        (&mut b, false, "west", "RIGHT"),
    ] {
        d.store
            .configure_environment("App", "staging", Some(protected), HUMAN)
            .unwrap();
        d.store
            .configure_environment("App", extra, None, HUMAN)
            .unwrap();
        override_value(d, key, "staging", "named-synthetic");
        override_value(d, key, extra, "other-synthetic");
        d.set("App", &format!("{key}_NEW"), "default");
        override_value(d, &format!("{key}_NEW"), "staging", "added-synthetic");
    }
    a.push();
    assert!(b.pull().conflicts.is_empty());
    assert!(b.pull().conflicts.is_empty(), "pull again before pushing");
    b.push();
    a.pull();
    for d in [&mut a, &mut b] {
        assert_eq!(d.store.environments("App").unwrap().len(), 3);
        assert!(d.store.environment("App", "staging").unwrap().protected);
        for (key, extra) in [("LEFT", "east"), ("RIGHT", "west")] {
            expect_override(d, key, "staging", "named-synthetic");
            expect_override(d, key, extra, "other-synthetic");
            expect_override(d, &format!("{key}_NEW"), "staging", "added-synthetic");
        }
        let index =
            std::fs::read_to_string(d.store.data_dir().join(vaultos_sync::INDEX_FILE)).unwrap();
        for hidden in [
            "staging",
            "RIGHT",
            "named-synthetic",
            &d.store.environment("App", "staging").unwrap().id,
        ] {
            assert!(!index.contains(hidden));
        }
    }
    assert!(contains(&repo, "named-synthetic").is_empty());
    assert_eq!(a.fingerprint(), b.fingerprint());
}

#[test]
fn disjoint_edits_to_normal_and_overrides_survive_pull_in_both_directions() {
    let (_root, _repo, mut a, mut b) = pair();
    a.set("App", "HOST", "normal-first");
    a.push();
    b.pull();
    a.store
        .configure_environment("App", "staging", None, HUMAN)
        .unwrap();
    override_value(&mut a, "HOST", "staging", "staging-first");
    b.set("App", "HOST", "normal-second");
    a.push();
    assert!(b.pull().conflicts.is_empty());
    b.push();
    a.pull();
    for d in [&mut a, &mut b] {
        assert!(d.value("App", "HOST") == "normal-second");
        expect_override(d, "HOST", "staging", "staging-first");
    }
    a.store
        .configure_environment("App", "prod", None, HUMAN)
        .unwrap();
    override_value(&mut a, "HOST", "prod", "prod-first");
    a.push();
    b.pull();
    override_value(&mut a, "HOST", "prod", "prod-second");
    override_value(&mut b, "HOST", "staging", "staging-second");
    b.push();
    a.pull();
    a.push();
    b.pull();
    for d in [&mut a, &mut b] {
        expect_override(d, "HOST", "prod", "prod-second");
        expect_override(d, "HOST", "staging", "staging-second");
    }
    a.store
        .clear_override("App", "HOST", "staging", HUMAN)
        .unwrap();
    b.set("App", "HOST", "normal-last");
    b.push();
    a.pull();
    a.push();
    b.pull();
    for d in [&mut a, &mut b] {
        assert!(d.value("App", "HOST") == "normal-last");
        assert_eq!(
            d.store
                .list_items_in("App", &Lookup::named("staging"))
                .unwrap()[0]
                .source,
            Some(vaultos_core::environments::Source::Fallback)
        );
        expect_override(d, "HOST", "prod", "prod-second");
    }
    assert_eq!(a.fingerprint(), b.fingerprint());
}

#[test]
fn conflicts_name_only_the_disputed_environment_and_preserve_other_edits() {
    let (_root, _repo, mut a, mut b) = pair();
    a.set("App", "HOST", "normal-first");
    for name in ["prod", "staging"] {
        a.store
            .configure_environment("App", name, None, HUMAN)
            .unwrap();
        override_value(&mut a, "HOST", name, "before-synthetic");
    }
    a.push();
    b.pull();
    override_value(&mut a, "HOST", "prod", "local-synthetic");
    override_value(&mut a, "HOST", "staging", "independent-synthetic");
    override_value(&mut b, "HOST", "prod", "remote-synthetic");
    b.set("App", "HOST", "normal-second");
    override_value(&mut b, "HOST", "prod", "latest-synthetic");
    b.push();
    let plan = a.sync.pull(&mut a.store, false, false).unwrap();
    assert_eq!(plan.conflicts.len(), 1);
    assert!(plan.conflicts[0]["environment"] == "prod");
    assert!(plan.conflicts[0]["key"] == "HOST");
    assert!(!plan.detail().to_string().contains("synthetic"));
    assert!(a.sync.pull(&mut a.store, true, false).is_err());
    a.accept();
    a.push();
    b.pull();
    for d in [&mut a, &mut b] {
        expect_override(d, "HOST", "prod", "latest-synthetic");
        expect_override(d, "HOST", "staging", "independent-synthetic");
        assert!(d.value("App", "HOST") == "normal-second");
    }
    assert_eq!(a.fingerprint(), b.fingerprint());
}

fn remove(d: &mut Dev, name: &str) -> String {
    let review = d
        .store
        .remove_environment("App", name, None, HUMAN)
        .unwrap();
    let result = d
        .store
        .remove_environment("App", name, review["digest"].as_str(), HUMAN)
        .unwrap();
    result["historyId"].as_str().unwrap().to_owned()
}

#[test]
fn removal_and_recovery_sync_with_a_fresh_id_and_preserve_concurrent_normal_edits() {
    use vaultos_core::agents::{EnvironmentChange, Wildcards};
    let (_root, _repo, mut a, mut b) = pair();
    a.set("App", "HOST", "first");
    let env = a
        .store
        .configure_environment("App", "prod", None, HUMAN)
        .unwrap();
    override_value(&mut a, "HOST", "prod", "prod-synthetic");
    a.push();
    b.pull();
    let pid = b.store.find_project("App").unwrap().unwrap().0;
    let agent = b
        .store
        .enrol_agent(
            "local",
            None,
            std::slice::from_ref(&pid),
            &[],
            Wildcards::default(),
        )
        .unwrap();
    b.store
        .set_agent_environments(
            &agent.id,
            &EnvironmentChange {
                project: pid.clone(),
                names: vec!["prod".into()],
            },
        )
        .unwrap();
    b.set("App", "HOST", "second");
    let id = remove(&mut a, "prod");
    a.push();
    assert!(b.pull().conflicts.is_empty());
    assert!(b.store.environments("App").unwrap().is_empty());
    assert!(b.value("App", "HOST") == "second");
    b.push();
    a.pull();
    a.store.restore_environment(&id, HUMAN).unwrap();
    a.push();
    b.pull();
    assert!(b.store.environment("App", "prod").unwrap().id != env.id);
    let local = b
        .store
        .authenticate_agent(agent.token.expose())
        .unwrap()
        .unwrap();
    assert!(local.environment_grants[&pid].environments.is_empty());
    assert!(!local.allows_lookup(&b.store, &pid, &Lookup::named("prod")));
    assert!(!local.allows_lookup(&b.store, &pid, &Lookup::default()));
    expect_override(&mut b, "HOST", "prod", "prod-synthetic");
    assert!(b.value("App", "HOST") == "second");
    assert_eq!(a.fingerprint(), b.fingerprint());
}

#[test]
fn removal_vs_new_or_edited_override_needs_explicit_review() {
    let (_root, _repo, mut a, mut b) = pair();
    for key in ["ONE", "TWO"] {
        a.set("App", key, "first");
    }
    a.store
        .configure_environment("App", "prod", None, HUMAN)
        .unwrap();
    override_value(&mut a, "ONE", "prod", "original");
    a.push();
    b.pull();
    remove(&mut a, "prod");
    for key in ["ONE", "TWO"] {
        override_value(&mut b, key, "prod", "new-synthetic");
    }
    a.push();
    let before = b.fingerprint();
    assert!(b.sync.pull(&mut b.store, true, false).is_err());
    assert_eq!(before, b.fingerprint());
    let plan = b.accept();
    assert_eq!(plan.conflicts.len(), 2);
    for c in &plan.conflicts {
        assert!(
            c["environment"] == "prod"
                && c["remoteState"] == "removed"
                && c["resolution"] == "remote"
        );
    }
    assert!(b.store.environments("App").unwrap().is_empty());
    assert!(b.pull().conflicts.is_empty());
    b.push();
    a.pull();
    assert_eq!(a.fingerprint(), b.fingerprint());
}

#[test]
fn same_name_additions_do_not_extend_either_devices_grant_or_link() {
    use vaultos_core::agents::{EnvironmentChange, Wildcards};
    let (_root, _repo, mut a, mut b) = pair();
    a.set("App", "ONE", "base-one");
    a.set("App", "TWO", "base-two");
    a.set("Alias", "HOST", "base");
    a.store
        .configure_environment("Alias", "stage", None, HUMAN)
        .unwrap();
    a.push();
    b.pull();
    let pid = b.store.find_project("App").unwrap().unwrap().0;
    let mut old = Vec::new();
    for (d, key, protected) in [(&mut a, "ONE", false), (&mut b, "TWO", true)] {
        let id = d
            .store
            .configure_environment("App", "stage", Some(protected), HUMAN)
            .unwrap()
            .id;
        old.push(id);
        override_value(d, key, "stage", "synthetic-named");
        let agent = d
            .store
            .enrol_agent(
                "local",
                None,
                std::slice::from_ref(&pid),
                &[],
                Wildcards::default(),
            )
            .unwrap();
        d.store
            .set_agent_environments(
                &agent.id,
                &EnvironmentChange {
                    project: "App".into(),
                    names: vec!["stage".into()],
                },
            )
            .unwrap();
        d.store
            .link_item("Alias", key, "App", key, false, HUMAN)
            .unwrap();
    }
    a.push();
    b.pull();
    b.push();
    a.pull();
    for d in [&mut a, &mut b] {
        let stage = d.store.environment("App", "stage").unwrap();
        assert!(stage.protected && !old.contains(&stage.id));
        let agent = &d.store.agent_records().unwrap()[0];
        assert!(!agent.allows_lookup(&d.store, &pid, &Lookup::named("stage")));
        assert!(!agent.allows_lookup(&d.store, &pid, &Lookup::default()));
        for key in ["ONE", "TWO"] {
            expect_override(d, key, "stage", "synthetic-named");
            assert!(d
                .store
                .reveal_in("Alias", key, &Lookup::named("stage"), HUMAN)
                .is_err());
        }
    }
    assert_eq!(a.fingerprint(), b.fingerprint());
}
