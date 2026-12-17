//! Disposable vaults. Never log decrypted records or compare secrets with debug formatting.
use vaultos_core::env::{EnvImport, Format};
use vaultos_core::environments::{Lookup, Source};
use vaultos_core::model::HUMAN;
use vaultos_core::refs::SecretRef;
use vaultos_core::store::{InjectOptions, SyncChanges, VAULT_FILE};
use vaultos_core::{Fields, KdfParams, SecretString, Store};

type Test = Result<(), Box<dyn std::error::Error>>;

fn setup() -> Result<(tempfile::TempDir, Store), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let mut store = Store::new(dir.path().join("data"))?;
    store.create(&password(), None, KdfParams::FLOOR)?;
    for project in ["Consumer", "Provider"] {
        store.create_project(project, HUMAN)?;
    }
    Ok((dir, store))
}

fn password() -> SecretString {
    SecretString::new("synthetic-environment-test-only")
}

fn item(key: &str, value: &str) -> Fields {
    Fields {
        key: key.into(),
        value: Some(SecretString::new(value)),
        ..Default::default()
    }
}

#[test]
fn normal_fallback_strict_and_protected_are_consistent() -> Test {
    let (dir, mut s) = setup()?;
    s.set_item("Consumer", &item("HOST", "normal-synthetic"), HUMAN)?;
    let file = s.data_dir().join(VAULT_FILE);
    let before = std::fs::read_to_string(&file)?;
    assert!(!before.contains("requiresProjectValuesV1"));
    assert!(
        !s.configure_environment("Consumer", "dev", None, HUMAN)?
            .protected
    );
    assert!(
        s.configure_environment("Consumer", "prod", None, HUMAN)?
            .protected
    );
    assert!(s
        .configure_environment("Consumer", "bad/name", None, HUMAN)
        .is_err());
    assert!(s
        .configure_environment("Consumer", "test", None, "agent:a")
        .is_err());
    let dev = Lookup::named("dev");
    let prod = Lookup::named("prod");
    let strict = Lookup {
        strict: true,
        ..dev.clone()
    };
    let listed = s.list_items_in("Consumer", &dev)?;
    assert_eq!(listed[0].source, Some(Source::Fallback));
    assert!(s.reveal_in("Consumer", "HOST", &dev, HUMAN)?.value.expose() == "normal-synthetic");
    for lookup in [&strict, &prod, &Lookup::named("missing")] {
        assert!(s.reveal_in("Consumer", "HOST", lookup, HUMAN).is_err());
        assert!(s
            .env_values_in("Consumer", None, lookup, "test", HUMAN)
            .is_err());
        assert!(s.export_project_in("Consumer", lookup, HUMAN).is_err());
    }
    let target = dir.path().join("out.env");
    std::fs::write(&target, "unchanged")?;
    let opts = || InjectOptions {
        format: Format::Dotenv,
        merge: false,
        keys: None,
        lookup: &prod,
    };
    assert!(s.inject_in("Consumer", &target, opts(), HUMAN).is_err());
    assert!(std::fs::read_to_string(&target)? == "unchanged");
    s.set_item_in(
        "Consumer",
        &item("HOST", "prod-synthetic"),
        Some("prod"),
        HUMAN,
    )?;
    s.set_item("Consumer", &item("HOST", "changed-synthetic"), HUMAN)?;
    let result = s.inject_in("Consumer", &target, opts(), HUMAN)?;
    assert_eq!(result.origins[0].source, Source::Override);
    assert!(std::fs::read_to_string(&target)?.contains("prod-synthetic"));
    let (name, items) = s.export_project_in("Consumer", &prod, HUMAN)?;
    assert_eq!(name, "Consumer");
    assert!(items[0].value.expose() == "prod-synthetic");
    let diff = s.environment_diff("Consumer", &dev, &prod, HUMAN)?;
    assert!(diff[0]["differs"] == true);
    assert!(!serde_json::to_string(&diff)?.contains("synthetic"));
    let encoded = std::fs::read_to_string(&file)?;
    assert!(encoded.contains("requiresProjectValuesV1"));
    for hidden in ["synthetic", "HOST", "prod", "Consumer"] {
        assert!(!encoded.contains(&format!("\"{hidden}\"")));
    }
    s.lock();
    s.unlock(&password(), None)?;
    let uri = SecretRef::parse("vault://Consumer/HOST?env=prod&strict=true")?;
    assert_eq!(uri, SecretRef::parse(&uri.to_uri())?);
    let values = s.resolve_with_origins(std::slice::from_ref(&uri), "read", HUMAN)?;
    assert!(values.values[0].as_str() == "prod-synthetic");
    assert_eq!(values.origins[0].source, Source::Override);
    s.clear_override("Consumer", "HOST", "prod", HUMAN)?;
    assert!(s.resolve_refs(&[uri], "read", HUMAN).is_err());
    assert!(s.reveal("Consumer", "HOST", HUMAN)?.value.expose() == "changed-synthetic");
    for invalid in [
        "?env=",
        "?env=dev&env=prod",
        "?strict=true",
        "?env=prod&strict=false",
    ] {
        assert!(SecretRef::parse(&format!("vault://Consumer/HOST{invalid}")).is_err());
    }
    Ok(())
}

#[test]
fn reviewed_import_checks_override_revision_and_never_touches_normal() -> Test {
    let (_dir, mut s) = setup()?;
    s.configure_environment("Consumer", "prod", None, HUMAN)?;
    s.set_item("Consumer", &item("HOST", "original-synthetic"), HUMAN)?;
    let import = EnvImport::parse(&SecretString::new(
        "HOST=synthetic-replacement\nEXTRA=synthetic-extra",
    ))?;
    let first = import.preview_in(&s, "Consumer", Some("prod"))?;
    assert_eq!(first.new_keys, ["HOST", "EXTRA"]);
    assert!(first.overwritten_keys.is_empty());
    assert!(!serde_json::to_string(&first)?.contains("synthetic"));
    import.apply(&mut s, &first)?;
    assert!(import.apply(&mut s, &first).is_err());
    let second = import.preview_in(&s, "Consumer", Some("prod"))?;
    assert_eq!(second.overwritten_keys, ["HOST", "EXTRA"]);
    let normal = s.env_values("Consumer", None, "test", HUMAN)?;
    assert_eq!(normal.pairs.len(), 1);
    assert!(normal.pairs[0].1.as_str() == "original-synthetic");
    let prod = s.env_values_in("Consumer", None, &Lookup::named("prod"), "test", HUMAN)?;
    assert_eq!(prod.pairs.len(), 2);
    assert!(prod.pairs[0].1.as_str() == "synthetic-replacement");
    assert!(import.preview_in(&s, "Consumer", Some("prdo")).is_err());
    Ok(())
}

#[test]
fn links_require_two_sides_and_survive_rename_trash_and_restore() -> Test {
    let (_dir, mut s) = setup()?;
    let mut f = item("SOURCE", "shared-synthetic");
    f.username = Some("private-username".into());
    f.password = Some(SecretString::new("private-synthetic-password"));
    s.set_item("Provider", &f, HUMAN)?;
    s.set_item("Provider", &item("UNRELATED", "unrelated-synthetic"), HUMAN)?;
    for project in ["Consumer", "Provider"] {
        s.configure_environment(project, "prod", None, HUMAN)?;
        s.configure_environment(project, "dev", None, HUMAN)?;
    }
    let actor = "agent:limited";
    assert!(s
        .link_item("Consumer", "ALIAS", "Provider", "SOURCE", false, actor)
        .is_err());
    s.link_item("Consumer", "ALIAS", "Provider", "SOURCE", false, HUMAN)?;
    assert!(s
        .link_item("Provider", "SOURCE", "Consumer", "ALIAS", true, HUMAN)
        .is_err());
    assert!(s
        .link_item("Provider", "CHAIN", "Consumer", "ALIAS", false, HUMAN)
        .is_err());
    assert!(s
        .link_item("Consumer", "ALIAS", "Provider", "UNRELATED", true, actor)
        .is_err());
    assert!(s
        .set_item("Consumer", &item("ALIAS", "synthetic-change"), actor)
        .is_err());
    assert!(s
        .set_item("Consumer", &item("ALIAS", "synthetic-change"), HUMAN)
        .is_err());
    assert!(s.delegate("Consumer", "ALIAS", actor, true).is_err());
    assert!(s.linked_from("Provider", Some("SOURCE"), actor).is_err());
    assert!(s.link_source("Consumer", "ALIAS", actor).is_err());
    let shown = s.reveal("Consumer", "ALIAS", actor)?;
    assert!(shown.value.expose() == "shared-synthetic");
    assert!(shown.password.is_empty() && shown.username.is_empty() && shown.fields.is_empty());
    let alias = s
        .sync_records()?
        .into_iter()
        .find(|r| r.record.key == "ALIAS")
        .expect("alias");
    let json = serde_json::to_string(&alias.record)?;
    for hidden in [
        "synthetic",
        "Provider",
        "SOURCE",
        "private-username",
        "UNRELATED",
    ] {
        assert!(!json.contains(hidden));
    }
    let dev = Lookup::named("dev");
    let prod = Lookup::named("prod");
    assert_eq!(
        s.reveal_in("Consumer", "ALIAS", &dev, actor)?.origin.source,
        Source::Fallback
    );
    assert!(s.reveal_in("Consumer", "ALIAS", &prod, actor).is_err());
    s.set_item_in(
        "Provider",
        &item("SOURCE", "synthetic-production"),
        Some("prod"),
        HUMAN,
    )?;
    assert!(
        s.reveal_in("Consumer", "ALIAS", &prod, actor)?
            .value
            .expose()
            == "synthetic-production"
    );
    s.rename_project("Provider", "Renamed", HUMAN)?;
    s.rename_item("Renamed", "SOURCE", "ROTATED", HUMAN)?;
    let source = s
        .link_source("Consumer", "ALIAS", HUMAN)?
        .expect("live source");
    assert_eq!(
        (source.project.as_str(), source.key.as_str()),
        ("Renamed", "ROTATED")
    );
    assert_eq!(
        s.linked_from("Renamed", Some("ROTATED"), HUMAN)?,
        ["Consumer/ALIAS"]
    );
    s.set_item("Renamed", &item("ROTATED", "updated-synthetic"), HUMAN)?;
    assert!(s.reveal("Consumer", "ALIAS", actor)?.value.expose() == "updated-synthetic");
    s.delete_item("Renamed", "ROTATED", HUMAN)?;
    let error = s
        .reveal("Consumer", "ALIAS", actor)
        .expect_err("trashed")
        .to_string();
    assert!(error.contains("unavailable on this device"));
    assert!(!error.contains("ROTATED") && !error.contains("Renamed"));
    s.restore_item("Renamed", "ROTATED", HUMAN)?;
    assert!(s.reveal("Consumer", "ALIAS", actor)?.value.expose() == "updated-synthetic");
    s.delete_item("Renamed", "ROTATED", HUMAN)?;
    s.purge_item("Renamed", "ROTATED", HUMAN)?;
    s.set_item("Renamed", &item("ROTATED", "other-synthetic"), HUMAN)?;
    assert!(s.reveal("Consumer", "ALIAS", actor).is_err());
    s.link_item("Consumer", "ALIAS", "Renamed", "ROTATED", true, HUMAN)?;
    assert!(s.reveal("Consumer", "ALIAS", actor)?.value.expose() == "other-synthetic");
    Ok(())
}

#[test]
fn alias_only_sync_and_forged_repoint_cannot_open_a_source() -> Test {
    let (_dir, mut s) = setup()?;
    s.set_item("Provider", &item("HOST", "first-synthetic"), HUMAN)?;
    let other = s.set_item("Provider", &item("OTHER", "other-synthetic"), HUMAN)?;
    s.link_item("Consumer", "ALIAS", "Provider", "HOST", false, HUMAN)?;
    let dst = tempfile::tempdir()?;
    let mut device = Store::new(dst.path())?;
    device.create(&password(), None, KdfParams::FLOOR)?;
    let (a, b): (Vec<_>, _) = s
        .sync_records()?
        .into_iter()
        .partition(|r| r.project_name == "Consumer");
    device.apply_sync(&SyncChanges {
        upsert: a.clone(),
        ..Default::default()
    })?;
    assert_eq!(
        device.list_items("Consumer")?[0].source,
        Some(Source::Unavailable)
    );
    assert!(device.env_values("Consumer", None, "run", HUMAN).is_err());
    // Destination metadata alone cannot identify the source's signed files.
    let encoded = serde_json::to_string(&a[0].record)?;
    let link = serde_json::to_value(a[0].record.link.as_ref().expect("link"))?;
    assert!(link.as_object().expect("object").len() == 1);
    assert!(link["approval"].as_str().is_some_and(|v| v.len() == 64));
    for source in &b {
        assert!(!encoded.contains(&source.project_id) && !encoded.contains(&source.record.id));
        assert!(!encoded.contains(&source.record.key));
    }
    device.apply_sync(&SyncChanges {
        upsert: b.clone(),
        ..Default::default()
    })?;
    assert!(device.reveal("Consumer", "ALIAS", HUMAN)?.value.expose() == "first-synthetic");
    // Even copying the source grant onto a different key cannot redirect it.
    let mut swapped = b;
    let grant = swapped
        .iter_mut()
        .find(|r| r.record.key == "HOST")
        .expect("source")
        .record
        .shares
        .pop()
        .expect("grant");
    assert!(!encoded.contains(&grant.approval));
    swapped
        .iter_mut()
        .find(|r| r.record.id == other.id)
        .expect("other")
        .record
        .shares
        .push(grant);
    device.apply_sync(&SyncChanges {
        upsert: swapped,
        ..Default::default()
    })?;
    assert!(device.reveal("Consumer", "ALIAS", HUMAN).is_err());
    let mut forged = a;
    forged[0].record.link.as_mut().expect("link").approval = "0".repeat(64);
    device.apply_sync(&SyncChanges {
        upsert: forged,
        ..Default::default()
    })?;
    assert!(device.reveal("Consumer", "ALIAS", HUMAN).is_err());
    Ok(())
}

#[test]
fn old_grants_never_expand_and_removed_project_forgets_environments() -> Test {
    use vaultos_core::agents::{EnvironmentChange, Wildcards};
    let (_dir, mut s) = setup()?;
    let pid = s.find_project("Consumer")?.expect("consumer").0;
    let issued = s.enrol_agent(
        "old",
        None,
        &[],
        &[],
        Wildcards {
            all_projects: true,
            any_root: false,
        },
    )?;
    let dev = Lookup::named("dev");
    let prod = Lookup::named("prod");
    s.configure_environment(&pid, "dev", None, HUMAN)?;
    s.configure_environment(&pid, "prod", None, HUMAN)?;
    let agent = s
        .authenticate_agent(issued.token.expose())?
        .expect("active");
    assert!(agent.allows_lookup(&s, &pid, &Lookup::default()));
    assert!(!agent.allows_lookup(&s, &pid, &dev));
    assert!(!agent.allows_lookup(&s, &pid, &prod));
    let change = EnvironmentChange {
        project: pid.clone(),
        names: vec!["dev".into()],
    };
    s.set_agent_environments(&issued.id, &change)?;
    s.lock();
    s.unlock(&password(), None)?;
    let agent = s
        .authenticate_agent(issued.token.expose())?
        .expect("active");
    assert!(agent.allows_lookup(&s, &pid, &dev));
    assert!(agent.restrict_lookup(&pid, &dev).strict);
    assert!(!agent.allows_lookup(&s, &pid, &prod));
    assert!(!agent.allows_lookup(&s, &pid, &Lookup::default()));
    s.set_agent_access(&issued.id, &[], &[], Wildcards::default())?;
    s.set_agent_access(
        &issued.id,
        std::slice::from_ref(&pid),
        &[],
        Wildcards::default(),
    )?;
    assert!(!s
        .authenticate_agent(issued.token.expose())?
        .expect("active")
        .allows_lookup(&s, &pid, &dev));
    Ok(())
}

#[test]
fn upgraded_fixture_keeps_its_normal_value_and_rejects_a_stripped_reader_requirement() -> Test {
    let d = tempfile::tempdir()?;
    let file = d.path().join(VAULT_FILE);
    std::fs::write(&file, include_str!("fixtures/v3-vault.json").trim_end())?;
    let password = SecretString::new("synthetic-fixture-password");
    vaultos_core::upgrade::upgrade(d.path(), &password, None, KdfParams::FLOOR)?;
    let old = std::fs::read(&file)?;
    let mut store = Store::new(d.path())?;
    store.unlock(&password, None)?;
    let normal = store.reveal("Example App", "OPENAI_API_KEY", HUMAN)?.value;
    assert!(std::fs::read(&file)? == old);
    store.configure_environment("Example App", "prod", None, HUMAN)?;
    store.set_item_in(
        "Example App",
        &item("OPENAI_API_KEY", "synthetic-override"),
        Some("prod"),
        HUMAN,
    )?;
    store.lock();
    store.unlock(&password, None)?;
    assert!(
        store
            .reveal("Example App", "OPENAI_API_KEY", HUMAN)?
            .value
            .expose()
            == normal.expose()
    );
    store.lock();
    let upgraded = std::fs::read(&file)?;
    for marker in ["requiresProjectValuesV1", "requiresProjectValuesV2"] {
        let mut parsed: serde_json::Value = serde_json::from_slice(&upgraded)?;
        assert!(parsed
            .as_object_mut()
            .expect("object")
            .remove(marker)
            .is_some());
        std::fs::write(&file, serde_json::to_vec(&parsed)?)?;
        assert!(store.unlock(&password, None).is_err());
    }
    Ok(())
}

#[test]
fn aliases_require_a_new_review_when_matches_appear_and_keep_stricter_side() -> Test {
    let (_dir, mut s) = setup()?;
    s.set_item("Provider", &item("SECRET", "base-synthetic"), HUMAN)?;
    s.configure_environment("Consumer", "dev", None, HUMAN)?;
    s.link_item("Consumer", "ALIAS", "Provider", "SECRET", false, HUMAN)?;
    let dev = Lookup::named("dev");
    let value = |store: &mut Store| store.reveal_in("Consumer", "ALIAS", &dev, HUMAN);
    assert_eq!(value(&mut s)?.origin.source, Source::Fallback);
    s.configure_environment("Provider", "dev", Some(true), HUMAN)?;
    assert!(value(&mut s).is_err());
    s.link_item("Consumer", "ALIAS", "Provider", "SECRET", true, HUMAN)?;
    assert!(value(&mut s).is_err());
    s.set_item_in(
        "Provider",
        &item("SECRET", "private-synthetic"),
        Some("dev"),
        HUMAN,
    )?;
    assert!(value(&mut s)?.value.expose() == "private-synthetic");
    let pid = s.find_project("Provider")?.expect("source").0;
    s.apply_sync(&SyncChanges {
        excluded_link_projects: Some(vec![pid]),
        ..Default::default()
    })?;
    assert!(value(&mut s).is_err());
    s.lock();
    s.unlock(&password(), None)?;
    assert!(value(&mut s).is_err());
    s.apply_sync(&SyncChanges {
        excluded_link_projects: Some(Vec::new()),
        ..Default::default()
    })?;
    assert!(value(&mut s).is_ok());
    s.delete_item("Consumer", "ALIAS", HUMAN)?;
    s.restore_item("Consumer", "ALIAS", HUMAN)?;
    assert!(value(&mut s).is_ok());
    s.delete_item("Consumer", "ALIAS", HUMAN)?;
    s.purge_item("Consumer", "ALIAS", HUMAN)?;
    let records = s.sync_records()?;
    assert!(records.iter().all(|r| r.record.shares.is_empty()));
    Ok(())
}

#[test]
fn project_undo_restores_catalog_overrides_and_approved_links_together() -> Test {
    let (_dir, mut s) = setup()?;
    for project in ["Consumer", "Provider"] {
        s.configure_environment(project, "prod", None, HUMAN)?;
    }
    s.set_item("Provider", &item("SOURCE", "base-synthetic"), HUMAN)?;
    s.set_item_in(
        "Provider",
        &item("SOURCE", "override-synthetic"),
        Some("prod"),
        HUMAN,
    )?;
    s.link_item("Consumer", "ALIAS", "Provider", "SOURCE", false, HUMAN)?;
    let prod = Lookup::named("prod");
    for project in ["Consumer", "Provider"] {
        s.delete_project(project, HUMAN)?;
        assert!(s.reveal_in("Consumer", "ALIAS", &prod, HUMAN).is_err());
        let deleted = s
            .list_history(10)?
            .into_iter()
            .find(|h| h.action == "delete_project" && !h.reverted)
            .expect("delete");
        s.revert(&deleted.id, HUMAN)?;
        assert!(
            s.reveal_in("Consumer", "ALIAS", &prod, HUMAN)?
                .value
                .expose()
                == "override-synthetic"
        );
        assert!(s.sync_records()?.iter().any(|r| r.project_name == project
            && r.record.environment_catalog.is_some()
            && r.record.rev > 1));
    }
    Ok(())
}

#[test]
fn sync_validates_the_catalog_even_when_it_arrives_last() -> Test {
    let (_dir, mut s) = setup()?;
    s.configure_environment("Provider", "dev", None, HUMAN)?;
    s.set_item_in(
        "Provider",
        &item("VALUE", "override-synthetic"),
        Some("dev"),
        HUMAN,
    )?;
    let mut records = s.sync_records()?;
    records.sort_by_key(|r| r.record.environment_catalog.is_some());
    let dir = tempfile::tempdir()?;
    let mut other = Store::new(dir.path())?;
    other.create(&password(), None, KdfParams::FLOOR)?;
    assert!(other
        .apply_sync(&SyncChanges {
            upsert: vec![records[0].clone()],
            ..Default::default()
        })
        .is_err());
    assert!(other.list_projects()?.is_empty());
    let mut duplicate = records[0].clone();
    duplicate
        .record
        .extra
        .insert("overrideIds".into(), serde_json::json!([]));
    assert!(vaultos_core::store::check_record(&duplicate.record).is_err());
    other.apply_sync(&SyncChanges {
        upsert: records.clone(),
        ..Default::default()
    })?;
    assert!(
        other
            .reveal_in("Provider", "VALUE", &Lookup::named("dev"), HUMAN)?
            .value
            .expose()
            == "override-synthetic"
    );
    let delete: Vec<_> = records
        .iter()
        .map(|r| (format!("{}:{}", r.project_id, r.record.id), "sync".into()))
        .collect();
    other.apply_sync(&SyncChanges {
        delete: delete.clone(),
        ..Default::default()
    })?;
    let tombs = other.tombstones()?;
    assert!(delete
        .iter()
        .all(|(id, _)| tombs.iter().any(|t| t.reference == *id)));
    Ok(())
}

#[test]
fn old_question_marks_and_explicit_queries_round_trip() -> Test {
    let r = SecretRef::parse("vault://Which?/KEY/question?")?;
    assert_eq!(r.project, "Which?");
    assert_eq!(r.field, "question?");
    assert_eq!(r, SecretRef::parse(&r.to_uri())?);
    let older = SecretRef::parse("vault://Which/KEY/field?tag=one")?;
    assert_eq!(older.field, "field?tag=one");
    assert_eq!(older.lookup, Lookup::default());
    assert_eq!(older, SecretRef::parse(&older.to_uri())?);
    let r = SecretRef::parse("vault://Which%3F/KEY%3F?env=dev")?;
    assert_eq!(r.item, "KEY?");
    assert_eq!(r.lookup, Lookup::named("dev"));
    Ok(())
}

#[test]
fn source_only_device_warns_without_foreign_names_and_agents_cannot_delete_shared_values() -> Test {
    let (_dir, mut s) = setup()?;
    let actor = "agent:builder";
    for project in ["Consumer", "Provider"] {
        s.configure_environment(project, "dev", None, HUMAN)?;
    }
    s.set_item("Provider", &item("SOURCE", "synthetic-original"), actor)?;
    s.set_item_in(
        "Provider",
        &item("SOURCE", "synthetic-override"),
        Some("dev"),
        actor,
    )?;
    s.approve_inject("Provider", "SOURCE", true)?;
    s.link_item("Consumer", "ALIAS", "Provider", "SOURCE", false, HUMAN)?;
    assert!(s.delete_item("Provider", "SOURCE", actor).is_err());
    assert!(s
        .clear_override("Provider", "SOURCE", "dev", actor)
        .is_err());
    let from = s
        .sync_records()?
        .into_iter()
        .filter(|r| r.project_name == "Provider")
        .collect();
    let dir = tempfile::tempdir()?;
    let mut only = Store::new(dir.path().join("data"))?;
    only.create(&password(), None, KdfParams::FLOOR)?;
    only.apply_sync(&SyncChanges {
        upsert: from,
        ..Default::default()
    })?;
    let warnings = only.linked_from("Provider", Some("SOURCE"), HUMAN)?;
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("without a matching alias"));
    assert!(!warnings[0].contains("Consumer") && !warnings[0].contains("ALIAS"));
    Ok(())
}

#[test]
fn old_versions_cannot_carry_removed_overrides_into_a_different_project() -> Test {
    let (_dir, mut store) = setup()?;
    for project in ["Provider", "Consumer"] {
        store.configure_environment(project, "prod", None, HUMAN)?;
    }
    store.set_item("Provider", &item("KEY", "normal-synthetic"), HUMAN)?;
    store.set_item_in(
        "Provider",
        &item("KEY", "prod-synthetic"),
        Some("prod"),
        HUMAN,
    )?;
    let old = store.list_history(1)?.remove(0).id;
    store.clear_override("Provider", "KEY", "prod", HUMAN)?;
    store.move_item("Provider", "KEY", "Consumer", HUMAN)?;
    let before = store.content_fingerprint()?;
    assert!(store.restore_version(&old, HUMAN).is_err());
    assert!(store.content_fingerprint()? == before);
    let prod = Lookup::named("prod");
    assert!(store.reveal_in("Consumer", "KEY", &prod, HUMAN).is_err());

    // The same historical version is valid again in its original project.
    store.move_item("Consumer", "KEY", "Provider", HUMAN)?;
    store.restore_version(&old, HUMAN)?;
    assert!(store.reveal_in("Provider", "KEY", &prod, HUMAN).is_err());
    let review = store.preview_version(&old, &prod, HUMAN)?;
    store.restore_version_reviewed(&old, &prod, &review, HUMAN)?;
    assert!(
        store
            .reveal_in("Provider", "KEY", &prod, HUMAN)?
            .value
            .expose()
            == "prod-synthetic"
    );
    Ok(())
}

#[test]
fn destination_deletion_retires_approvals_and_undo_never_follows_a_moved_source() -> Test {
    let (_dir, mut s) = setup()?;
    s.create_project("Other", HUMAN)?;
    s.set_item("Provider", &item("HOST", "synthetic"), HUMAN)?;
    s.link_item("Consumer", "ALIAS", "Provider", "HOST", false, HUMAN)?;
    let old: Vec<_> = s
        .sync_records()?
        .into_iter()
        .filter(|r| r.project_name == "Provider")
        .collect();
    assert!(s.move_item("Provider", "HOST", "Other", HUMAN).is_err());
    s.delete_project("Consumer", HUMAN)?;
    let undo = s.list_history(1)?[0].id.clone();
    assert!(s.linked_from("Provider", None, HUMAN)?.is_empty());
    assert!(s.sync_records()?.iter().all(|r| r.record.shares.is_empty()));
    // Replay the stale source from the first preview. The authenticated
    // tombstone positively identifies this as a deletion, not a scope change.
    s.apply_sync(&SyncChanges {
        upsert: old,
        ..Default::default()
    })?;
    s.lock();
    s.unlock(&password(), None)?;
    assert!(s.linked_from("Provider", None, HUMAN)?.is_empty());
    assert!(s.move_item("Provider", "HOST", "Other", HUMAN)?);
    s.set_item("Provider", &item("HOST", "new-synthetic"), HUMAN)?;
    s.revert(&undo, HUMAN)?;
    assert!(s.reveal("Consumer", "ALIAS", HUMAN).is_err());
    assert!(s.linked_from("Provider", None, HUMAN)?.is_empty());
    assert!(s.linked_from("Other", None, HUMAN)?.is_empty());
    Ok(())
}

#[test]
fn preview_link_upgrades_to_one_opaque_approval_and_survives_without_source_ids() -> Test {
    let (_dir, mut s) = setup()?;
    s.set_item("Provider", &item("HOST", "synthetic"), HUMAN)?;
    s.link_item("Consumer", "ALIAS", "Provider", "HOST", false, HUMAN)?;
    let mut records = s.sync_records()?;
    let src = records
        .iter()
        .find(|r| r.project_name == "Provider")
        .expect("source");
    let preview = serde_json::json!({
        "projectId": src.project_id, "itemId": src.record.id,
        "approval": src.record.shares[0].approval,
    });
    let alias = records
        .iter_mut()
        .find(|r| r.project_name == "Consumer")
        .expect("alias");
    let expected = alias.record.link.clone();
    alias.record.link = Some(serde_json::from_value(preview)?);
    s.apply_sync(&SyncChanges {
        upsert: records,
        ..Default::default()
    })?;
    let current = s
        .sync_records()?
        .into_iter()
        .find(|r| r.project_name == "Consumer")
        .expect("alias");
    assert!(current.record.link == expected);
    assert!(s.reveal("Consumer", "ALIAS", HUMAN)?.value.expose() == "synthetic");
    Ok(())
}

#[test]
fn restore_reviews_one_value_and_keeps_other_overrides_even_after_rotation() -> Test {
    let (_dir, mut s) = setup()?;
    let p = "Consumer";
    for name in ["dev", "staging", "prod"] {
        s.configure_environment(p, name, None, HUMAN)?;
    }
    s.set_item(p, &item("HOST", "previous-synthetic"), HUMAN)?;
    let first = s.list_history(1)?[0].id.clone();
    s.set_item_in(p, &item("HOST", "outdated-synthetic"), Some("prod"), HUMAN)?;
    s.set_item_in(
        p,
        &item("HOST", "staging-before-synthetic"),
        Some("staging"),
        HUMAN,
    )?;
    let old = s.list_history(1)?[0].id.clone();
    s.set_item_in(
        p,
        &item("HOST", "staging-after-synthetic"),
        Some("staging"),
        HUMAN,
    )?;
    s.set_item_in(p, &item("HOST", "rotated-synthetic"), Some("prod"), HUMAN)?;
    s.set_item(p, &item("HOST", "second-synthetic"), HUMAN)?;
    let normal = Lookup::default();
    let prod = Lookup::named("prod");
    let staging = Lookup::named("staging");
    let review = s.preview_version(&first, &normal, HUMAN)?;
    assert!(review["affectedFallbacks"] == serde_json::json!(["dev"]));
    assert!(!review.to_string().contains("synthetic"));
    assert!(s.preview_version(&first, &normal, "agent:one").is_err());
    assert!(s
        .restore_version_reviewed(&first, &prod, &review, HUMAN)
        .is_err());
    assert!(s
        .restore_version_reviewed(&first, &normal, &review, "agent:one")
        .is_err());
    s.restore_version_reviewed(&first, &normal, &review, HUMAN)?;
    assert!(s.reveal(p, "HOST", HUMAN)?.value.expose() == "previous-synthetic");
    assert!(s.reveal_in(p, "HOST", &staging, HUMAN)?.value.expose() == "staging-after-synthetic");
    assert!(s.reveal_in(p, "HOST", &prod, HUMAN)?.value.expose() == "rotated-synthetic");
    let review = s.preview_version(&old, &staging, HUMAN)?;
    assert!(!review.to_string().contains("synthetic"));
    assert!(review["action"]
        .as_str()
        .expect("review action")
        .contains("only the staging override"));
    s.set_item(p, &item("HOST", "newest-synthetic"), HUMAN)?;
    assert!(s
        .restore_version_reviewed(&old, &staging, &review, HUMAN)
        .is_err());
    let review = s.preview_version(&old, &staging, HUMAN)?;
    s.restore_version_reviewed(&old, &staging, &review, HUMAN)?;
    assert!(s.reveal_in(p, "HOST", &staging, HUMAN)?.value.expose() == "staging-before-synthetic");
    assert!(s.reveal_in(p, "HOST", &prod, HUMAN)?.value.expose() == "rotated-synthetic");
    assert!(s.reveal(p, "HOST", HUMAN)?.value.expose() == "newest-synthetic");
    let removal = s.preview_version(&first, &prod, HUMAN)?;
    assert!(removal["action"]
        .as_str()
        .expect("review action")
        .contains("no value in prod"));
    s.restore_version_reviewed(&first, &prod, &removal, HUMAN)?;
    assert!(s.reveal_in(p, "HOST", &prod, HUMAN).is_err());
    assert!(s.reveal_in(p, "HOST", &staging, HUMAN)?.value.expose() == "staging-before-synthetic");
    s.revert(&s.list_history(1)?[0].id, HUMAN)?;
    assert!(s.reveal_in(p, "HOST", &prod, HUMAN)?.value.expose() == "rotated-synthetic");
    Ok(())
}

#[test]
fn removing_and_recovering_never_auto_approves_an_environment_or_widens_a_grant() -> Test {
    use vaultos_core::agents::{EnvironmentChange, Wildcards};
    let (_dir, mut s) = setup()?;
    for p in ["Consumer", "Provider"] {
        s.configure_environment(p, "prod", None, HUMAN)?;
        s.configure_environment(p, "dev", None, HUMAN)?;
    }
    let pid = s.find_project("Provider")?.expect("project").0;
    let issued = s.enrol_agent(
        "deploy",
        None,
        std::slice::from_ref(&pid),
        &[],
        Wildcards::default(),
    )?;
    s.set_agent_environments(
        &issued.id,
        &EnvironmentChange {
            project: pid.clone(),
            names: vec!["prod".into()],
        },
    )?;
    s.set_item("Provider", &item("KEY", "normal-synthetic"), HUMAN)?;
    s.set_item_in(
        "Provider",
        &item("KEY", "dev-synthetic"),
        Some("dev"),
        HUMAN,
    )?;
    s.set_item_in(
        "Provider",
        &item("KEY", "prod-synthetic"),
        Some("prod"),
        HUMAN,
    )?;
    s.link_item("Consumer", "ALIAS", "Provider", "KEY", false, HUMAN)?;
    let prod = Lookup::named("prod");
    let original = s.environment("Provider", "prod")?.id.clone();
    assert!(
        s.reveal_in("Consumer", "ALIAS", &prod, HUMAN)?
            .value
            .expose()
            == "prod-synthetic"
    );
    assert!(s
        .remove_environment("Provider", "prod", None, "agent:deploy")
        .is_err());
    let preview = s.remove_environment("Provider", "prod", None, HUMAN)?;
    assert!(preview["overrides"] == serde_json::json!(["KEY"]));
    assert!(preview["linkedKeys"] == serde_json::json!(["KEY"]));
    assert!(preview["agentGrants"] == serde_json::json!(["deploy"]));
    assert!(!preview.to_string().contains("synthetic"));
    s.set_item_in(
        "Provider",
        &item("KEY", "prod-rotated-synthetic"),
        Some("prod"),
        HUMAN,
    )?;
    assert!(s
        .remove_environment("Provider", "prod", preview["digest"].as_str(), HUMAN)
        .is_err());
    let preview = s.remove_environment("Provider", "prod", None, HUMAN)?;
    let removed = s.remove_environment("Provider", "prod", preview["digest"].as_str(), HUMAN)?;
    let id = removed["historyId"].as_str().ok_or("history")?;
    assert!(s.environment("Provider", "prod").is_err());
    assert!(s.reveal_in("Consumer", "ALIAS", &prod, HUMAN).is_err());
    assert!(s.reveal("Provider", "KEY", HUMAN)?.value.expose() == "normal-synthetic");
    assert!(
        s.reveal_in("Provider", "KEY", &Lookup::named("dev"), HUMAN)?
            .value
            .expose()
            == "dev-synthetic"
    );
    assert!(s.restore_environment(id, "agent:deploy").is_err());
    s.lock();
    s.unlock(&password(), None)?;
    s.rename_item("Provider", "KEY", "CHANGED", HUMAN)?;
    s.set_item(
        "Provider",
        &item("CHANGED", "latest-normal-synthetic"),
        HUMAN,
    )?;
    s.restore_environment(id, HUMAN)?;
    assert!(s.restore_environment(id, HUMAN).is_err());
    let restored = s.environment("Provider", "prod")?;
    assert!(restored.protected && restored.id != original);
    assert!(
        s.reveal_in("Provider", "CHANGED", &prod, HUMAN)?
            .value
            .expose()
            == "prod-rotated-synthetic"
    );
    assert!(s.reveal("Provider", "CHANGED", HUMAN)?.value.expose() == "latest-normal-synthetic");
    assert!(s.reveal_in("Consumer", "ALIAS", &prod, HUMAN).is_err());
    let agent = s
        .authenticate_agent(issued.token.expose())?
        .ok_or("agent")?;
    assert!(agent.environment_grants[&pid].environments.is_empty());
    for lookup in [&prod, &Lookup::default(), &Lookup::named("dev")] {
        assert!(!agent.allows_lookup(&s, &pid, lookup));
    }
    s.link_item("Consumer", "ALIAS", "Provider", "CHANGED", true, HUMAN)?;
    assert!(
        s.reveal_in("Consumer", "ALIAS", &prod, HUMAN)?
            .value
            .expose()
            == "prod-rotated-synthetic"
    );
    let preview = s.remove_environment("Consumer", "prod", None, HUMAN)?;
    assert!(preview["linkedKeys"] == serde_json::json!(["ALIAS"]));
    let removed = s.remove_environment("Consumer", "prod", preview["digest"].as_str(), HUMAN)?;
    s.restore_environment(removed["historyId"].as_str().ok_or("id")?, HUMAN)?;
    assert!(s.reveal_in("Consumer", "ALIAS", &prod, HUMAN).is_err());
    Ok(())
}

#[test]
fn environment_undo_omits_purged_keys_and_rejects_reused_names() -> Test {
    let (_dir, mut s) = setup()?;
    let p = "Consumer";
    s.configure_environment(p, "dev", None, HUMAN)?;
    for key in ["KEPT", "PURGED"] {
        s.set_item(p, &item(key, "normal-synthetic"), HUMAN)?;
        s.set_item_in(p, &item(key, "dev-synthetic"), Some("dev"), HUMAN)?;
    }
    s.delete_item(p, "PURGED", HUMAN)?;
    let preview = s.remove_environment(p, "dev", None, HUMAN)?;
    assert!(preview["overrides"].as_array().ok_or("keys")?.len() == 2);
    let removed = s.remove_environment(p, "dev", preview["digest"].as_str(), HUMAN)?;
    let id = removed["historyId"].as_str().ok_or("entry")?;
    s.purge_item(p, "PURGED", HUMAN)?;
    s.lock();
    s.unlock(&password(), None)?;
    s.set_item(p, &item("PURGED", "replacement-synthetic"), HUMAN)?;
    s.configure_environment(p, "dev", None, HUMAN)?;
    assert!(s.restore_environment(id, HUMAN).is_err());
    let preview = s.remove_environment(p, "dev", None, HUMAN)?;
    s.remove_environment(p, "dev", preview["digest"].as_str(), HUMAN)?;
    s.restore_environment(id, HUMAN)?;
    let lookup = Lookup::named("dev");
    assert!(s.reveal_in(p, "KEPT", &lookup, HUMAN)?.value.expose() == "dev-synthetic");
    assert!(s.reveal_in(p, "PURGED", &lookup, HUMAN)?.origin.source == Source::Fallback);
    Ok(())
}

#[test]
fn whole_exports_report_unavailable_items_but_explicit_and_strict_exports_fail_closed() -> Test {
    let (dir, mut s) = setup()?;
    let p = "Consumer";
    let target = dir.path().join("out.json");
    let dev = Lookup::named("dev");
    let normal = Lookup::default();
    s.configure_environment(p, "dev", None, HUMAN)?;
    s.configure_environment(p, "prod", None, HUMAN)?;
    s.set_item(p, &item("HOST", "synthetic-valid"), HUMAN)?;
    s.set_item(
        p,
        &Fields {
            key: "LOGIN".into(),
            password: Some(SecretString::new("synthetic-login")),
            ..Fields::default()
        },
        HUMAN,
    )?;
    s.set_item("Provider", &item("ORIGINAL", "synthetic-private"), HUMAN)?;
    s.link_item(p, "ALIAS", "Provider", "ORIGINAL", false, HUMAN)?;
    let pid = s.find_project("Provider")?.ok_or("source")?.0;
    s.apply_sync(&SyncChanges {
        excluded_link_projects: Some(vec![pid]),
        ..SyncChanges::default()
    })?;
    let report = s.export_project_report(p, &normal, HUMAN)?;
    assert!(report.items.len() == 2);
    assert!(report
        .items
        .iter()
        .any(|i| i.meta.key == "LOGIN" && i.password.expose() == "synthetic-login"));
    assert!(
        report.skipped.len() == 1 && report.skipped[0].key == "ALIAS" && report.skipped[0].linked
    );
    let report = s.export_project_report(p, &dev, HUMAN)?;
    assert!(report.items.len() == 1 && report.items[0].meta.key == "HOST");
    assert!(report.skipped.iter().any(|i| i.key == "ALIAS" && i.linked));
    assert!(report.skipped.iter().any(|i| i.key == "LOGIN" && !i.linked));
    let skips = serde_json::to_string(&report.skipped)?;
    for private in ["Provider", "ORIGINAL", "synthetic"] {
        assert!(!skips.contains(private));
    }
    let inject = |s: &mut Store, keys: Option<&[String]>, lookup: &Lookup| {
        s.inject_in(
            p,
            &target,
            InjectOptions {
                format: Format::Json,
                merge: false,
                keys,
                lookup,
            },
            HUMAN,
        )
    };
    let done = inject(&mut s, None, &dev)?;
    assert_eq!(done.count, 1);
    assert_eq!(done.skipped, report.skipped);
    let saved = std::fs::read(&target)?;
    assert!(serde_json::from_slice::<serde_json::Value>(&saved)?["HOST"] == "synthetic-valid");
    for key in ["ALIAS", "LOGIN"] {
        assert!(inject(&mut s, Some(&[key.into()]), &dev).is_err());
        assert!(inject(&mut s, Some(&[key.into()]), &normal).is_err());
    }
    for lookup in [
        Lookup {
            strict: true,
            ..dev.clone()
        },
        Lookup::named("prod"),
        Lookup::named("unknown"),
    ] {
        assert!(s.export_project_in(p, &lookup, HUMAN).is_err());
        assert!(inject(&mut s, None, &lookup).is_err());
    }
    assert!(std::fs::read(&target)? == saved);
    assert!(s.env_values_in(p, None, &dev, "run", HUMAN).is_err());
    Ok(())
}

#[test]
fn protected_link_source_requires_an_override_even_for_a_whole_export() -> Test {
    let (_dir, mut s) = setup()?;
    s.configure_environment("Provider", "dev", Some(true), HUMAN)?;
    s.configure_environment("Consumer", "dev", Some(false), HUMAN)?;
    s.set_item("Provider", &item("PRIVATE", "synthetic-base"), HUMAN)?;
    s.link_item("Consumer", "ALIAS", "Provider", "PRIVATE", false, HUMAN)?;
    assert!(s
        .export_project_report("Consumer", &Lookup::named("dev"), HUMAN)
        .is_err());
    Ok(())
}
