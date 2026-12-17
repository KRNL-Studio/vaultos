//! Only authenticated, value-free metadata leaves the local chain.
use std::path::Path;
use vaultos_core::activity::{Event, Fields, Outcome, Query};
use vaultos_core::{audit, KdfParams, SecretString, Store};

fn vault(dir: &Path) -> Store {
    let mut s = Store::new(dir).expect("new");
    s.create(
        &SecretString::new("synthetic test password"),
        None,
        KdfParams::FLOOR,
    )
    .expect("vault");
    s
}

fn events(s: &Store) -> Vec<Event> {
    let mut rows = Vec::new();
    let problem = s.visit_activity(|row, _| rows.push(row)).expect("visit");
    assert_eq!(problem, None);
    rows
}

#[test]
fn free_text_never_reaches_the_owner_or_the_wire() {
    let dir = tempfile::tempdir().expect("root");
    let mut store = vault(dir.path());
    for (action, detail) in [
        ("reveal", "Example App/STRIPE_KEY"),
        (
            "inject",
            "Example App -> /private/never-display (1 keys, dotenv)",
        ),
        ("resolve", "run never-display: Example App/KEY/value"),
        ("run", "Example App (3 keys): never-display (3 keys): sh"),
        (
            "job-start",
            "abc: never-display, Example App, 2 keys, 1 seconds",
        ),
        ("job-exit", "abc: never-display"),
        (
            "access-grant",
            "codex (agent:123): read on App for 5 min: never-display",
        ),
        ("sync_halted", "invalid credential: never-display"),
        (
            "sync_halted",
            r#"@activity/1 {"outcome":"failed","project":"never-display"}"#,
        ),
        (
            "run",
            r#"@activity/1 {"outcome":"recorded","project":"fake (1 keys): never-display"}"#,
        ),
        ("audit_log_reset", "never-display"),
        ("unknown_action", "never-display"),
    ] {
        store.audit(action, detail, "agent:codex").expect("audit");
    }
    let rows = events(&store);
    assert_eq!(
        rows[0].description(),
        "codex used STRIPE_KEY in Example App"
    );
    assert_eq!(rows[3].fields.project.as_deref(), Some("Example App"));
    assert!(!serde_json::to_string(&rows)
        .expect("events")
        .contains("never-display"));
    let after = vaultos_core::format::AuditHead {
        seq: 0,
        hash: "0".repeat(64),
    };
    let mut packets = store
        .activity_batches("group", "device", &after, 2)
        .expect("project");
    assert_eq!(packets.len(), 1);
    let packet = &mut packets[0];
    assert!(!serde_json::to_string(&packet)
        .expect("wire")
        .contains("never-display"));
    let public = store.activity_key().expect("public");
    assert!(packet.verify(public));
    packet.batch.events[0].fields.project = Some("Altered".into());
    assert!(!packet.verify(public));
}

#[test]
fn structured_actions_filter_without_parsing_sentences() {
    let dir = tempfile::tempdir().expect("root");
    let mut store = vault(dir.path());
    store
        .audit_event(
            "remote_decision",
            "human",
            &Fields {
                agent: Some("codex".into()),
                project: Some("Example/App".into()),
                keys: vec!["K".into(), "SECOND".into()],
                outcome: Outcome::Denied,
            },
        )
        .expect("typed");
    let row = events(&store).pop().expect("entry");
    let mut query = Query {
        agent: Some("Codex".into()),
        project: Some("Example/App".into()),
        key: Some("SECOND".into()),
        device: Some("Mac".into()),
        action: Some("remote_decision".into()),
        outcome: Some(Outcome::Denied),
        since: Some(row.at[..10].into()),
        until: Some(row.at.clone()),
        ..Default::default()
    };
    assert!(query
        .filter()
        .expect("valid")
        .matches("id", "Mac", false, &row));
    query.until = Some("2020-01-01".into());
    assert!(query.filter().is_err());
    query.until = Some("not a date".into());
    assert!(query.filter().is_err());
}

#[test]
fn a_bad_suffix_never_becomes_a_visible_or_signed_row() {
    let dir = tempfile::tempdir().expect("root");
    let mut s = vault(dir.path());
    s.audit("reveal", "App/FIRST", "human").expect("first");
    let first = s.activity_head().expect("checkpoint");
    s.audit("reveal", "App/SECOND", "human").expect("second");
    let path = dir.path().join(audit::FILE);
    let original = std::fs::read_to_string(&path).expect("log");
    let (one, two) = original.split_once('\n').expect("two");
    for bad in [
        format!("{one}\n").into_bytes(),
        format!("{one}\n{one}\n").into_bytes(),
        format!("{one}\n{}", two.trim_end()).into_bytes(),
        format!("{one}\n {}", two).into_bytes(),
        format!("{one}\n{}", two.replace("SECOND", "unverified-data")).into_bytes(),
        [format!("{one}\n").into_bytes(), vec![255, b'\n']].concat(),
    ] {
        std::fs::write(&path, bad).expect("damage");
        let mut visible = 0;
        let problem = s
            .visit_activity(|_, _| visible += 1)
            .expect("scan")
            .expect("problem");
        assert_eq!(visible, 1);
        assert_eq!(problem.from, 2);
        assert!(!problem.message.contains("unverified-data"));
        assert!(s.activity_batches("group", "device", &first, 1).is_err());
    }
}

#[test]
fn an_unlocked_writer_does_not_hide_the_loss_of_the_entire_log() {
    let dir = tempfile::tempdir().expect("root");
    let mut s = vault(dir.path());
    s.audit("reveal", "App/FIRST", "human").expect("first");
    let log = dir.path().join(audit::FILE);
    let good = std::fs::read(&log).expect("read");
    std::fs::remove_file(&log).expect("remove");
    for missing in [true, false] {
        if !missing {
            std::fs::write(&log, b"").expect("truncate");
        }
        assert!(s.audit("reveal", "App/SECOND", "human").is_err());
        let problem = s
            .visit_activity(|_, _| panic!("a replacement chain was accepted"))
            .expect("check")
            .expect("lost log");
        assert_eq!(problem.from, 1);
    }
    std::fs::write(log, good).expect("restore");
    s.audit("reveal", "App/SECOND", "human").expect("resume");
    assert_eq!(events(&s).len(), 2);
}

#[test]
fn a_large_action_preserves_all_names_and_splits_the_wire_at_both_limits() {
    let dir = tempfile::tempdir().expect("root");
    let mut store = vault(dir.path());
    let names: Vec<_> = (0..300).map(|i| format!("KEY_{i:03}")).collect();
    store
        .audit_keys(
            "import",
            "human",
            "Example/App",
            names.iter().map(String::as_str),
            Outcome::Success,
        )
        .expect("import");
    let (_, raw) = store.verify_audit().expect("local evidence");
    assert!(raw
        .iter()
        .all(|e| e.detail.ends_with("Example/App: 300 keys")));
    let rows = events(&store);
    assert!(rows.len() > 1);
    assert_eq!(
        rows.into_iter()
            .flat_map(|e| e.fields.keys)
            .collect::<Vec<_>>(),
        names
    );
    let mut previous = store.activity_head().expect("head");
    let long = "K".repeat(250);
    for _ in 0..270 {
        store
            .audit("reveal", &format!("{long}/{long}"), "human")
            .expect("long");
    }
    for _ in 0..270 {
        store.audit("reveal", "Example/K", "human").expect("short");
    }
    let batches = store
        .activity_batches("group", "device", &previous, 8)
        .expect("sign");
    assert!(batches.len() >= 3);
    assert!(batches[0].batch.events.len() < vaultos_core::activity::MAX_BATCH_ROWS);
    assert!(batches
        .iter()
        .any(|b| b.batch.events.len() == vaultos_core::activity::MAX_BATCH_ROWS));
    let key = store.activity_key().expect("key");
    for signed in batches {
        assert!(signed.verify(key));
        assert_eq!(signed.batch.previous, previous);
        assert!(signed.batch.events.len() <= vaultos_core::activity::MAX_BATCH_ROWS);
        assert!(
            serde_json::to_vec(&signed)
                .expect("serialize")
                .len()
                .next_multiple_of(256)
                <= vaultos_core::activity::MAX_BATCH_BYTES
        );
        previous = signed.batch.last;
    }
    assert_eq!(store.activity_head().expect("end"), previous);
}

#[test]
fn access_changes_use_plain_language_and_hide_control_records() {
    let dir = tempfile::tempdir().expect("root");
    let mut store = vault(dir.path());
    for (action, phrase) in [
        ("sync_discard", "discarded an undelivered access change"),
        ("sync_cancel", "cancelled a pending access change"),
        ("sync_dismiss", "dismissed an access change notice"),
        ("sync_void", "invalidated an abandoned access change"),
    ] {
        store
            .audit(
                action,
                r#"{"kind":"void","abandoned":"private-id"}"#,
                "human",
            )
            .expect("audit");
        let row = events(&store).pop().expect("row");
        assert!(row.description().ends_with(phrase));
        assert!(!serde_json::to_string(&row)
            .expect("row")
            .contains("private-id"));
    }
}
