//! Debug-only fixtures for the existing UI runner. No key, password, token or
//! record passes through a test command. All reviews use the real main window.
use crate::app::App;
use serde_json::Value;
use std::path::Path;
use vaultos_core::admin::Admin;
use vaultos_core::agents::Wildcards;
use vaultos_core::model::HUMAN;
use vaultos_core::{Fields, KdfParams, SecretString, Store};
use vaultos_sync::{Result, Sync, SyncError};

fn set(s: &mut Store, project: &str, key: &str, text: &str, actor: &str) -> Result<()> {
    let fields = Fields {
        key: key.into(),
        value: Some(SecretString::new(text)),
        ..Default::default()
    };
    s.set_item(project, &fields, actor)?;
    Ok(())
}

fn push(sync: &Sync, store: &mut Store) -> Result<()> {
    if sync.push_remote(store, None)?["delivered"] != true {
        return Err(SyncError::new(
            "TEST",
            "Test device did not deliver its changes",
        ));
    }
    Ok(())
}

fn admit(sync: &Sync, store: &mut Store, identity: &Value) -> Result<()> {
    sync.approve(
        store,
        identity["id"].as_str().unwrap_or_default(),
        identity["code"].as_str().unwrap_or_default(),
    )?;
    Ok(())
}

fn prepare(root: &Path, store: &mut Store, action: &str) -> Result<()> {
    let dir = root.join("peer-vault");
    let peer_sync = Sync::new(&dir, &root.join("peer-repo"));
    let mut peer = Store::new(&dir)?;
    let peer_password = SecretString::new("synthetic-ui-peer");
    if action == "changeRemote" {
        peer.unlock(&peer_password, None)?;
        set(&mut peer, "Tools", "SECOND", "synthetic-latest", HUMAN)?;
        return push(&peer_sync, &mut peer);
    }
    if action == "changePending" {
        let rows = store.pending_reviews()?;
        let actor = &rows
            .iter()
            .find(|r| r.key == "AGENT_B")
            .ok_or_else(|| SyncError::new("TEST", "Missing test key"))?
            .modified_by;
        return set(store, "Work", "AGENT_B", "synthetic-next", actor);
    }
    let remote = root.join("unreachable.git");
    std::fs::rename(root.join("ready.git"), &remote)
        .map_err(|_| SyncError::new("TEST", "Missing bare test repository"))?;
    let owner = Sync::new(&root.join("data"), &root.join("sync-repository"));
    let identity = owner.init(store, "Laptop")?;
    store.create_project("Tools", HUMAN)?;
    store.create_project("Work", HUMAN)?;
    for key in ["FIRST", "SECOND"] {
        set(store, "Tools", key, "synthetic-base", HUMAN)?;
    }
    push(&owner, store)?;
    peer.create(&peer_password, None, KdfParams::FLOOR)?;
    let joined = peer_sync.setup(&mut peer, remote.to_str().unwrap_or_default(), "Office")?;
    admit(&peer_sync, &mut peer, &identity)?;
    push(&peer_sync, &mut peer)?;
    owner.pull_remote(store, false)?;
    admit(&owner, store, &joined["identity"])?;
    push(&owner, store)?;
    peer_sync.pull_remote(&mut peer, false)?;
    for key in ["FIRST", "SECOND", "NEW"] {
        set(store, "Tools", key, "synthetic-here", HUMAN)?;
        set(&mut peer, "Tools", key, "synthetic-away", HUMAN)?;
    }
    push(&peer_sync, &mut peer)?;
    let projects = ["Tools".to_string(), "Work".to_string()];
    let agent = store.enrol_agent("Builder", None, &projects, &[], Wildcards::default())?;
    set(
        store,
        "Tools",
        "AGENT_A",
        "synthetic-waiting",
        &agent.reference,
    )?;
    set(
        store,
        "Work",
        "AGENT_B",
        "synthetic-waiting",
        &agent.reference,
    )?;
    set(
        store,
        "Work",
        "AGENT_B",
        "synthetic-replacement",
        &agent.reference,
    )?;
    Admin::Connect {
        name: "Helper".into(),
        projects: projects.to_vec(),
        token: SecretString::default(),
        dry_run: false,
    }
    .execute_for_owner(store, true)?;
    Ok(())
}

pub(super) fn fixture(app: &App, action: &str) -> std::result::Result<(), String> {
    let root = app.data_dir.parent().ok_or("Missing temporary vault")?;
    if !app.human_unlocked()
        || super::script().is_none()
        || !root
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("vaultos-desktop-ui-"))
        || app.data_dir != root.join("data")
        || std::env::var_os("VAULTOS_SYNC_REPO").as_deref()
            != Some(root.join("sync-repository").as_os_str())
    {
        return Err("Expected the desktop test runner's temporary vault".into());
    }
    app.with_store(|s| Ok(prepare(root, s, action)))?
        .map_err(|e| e.message)?;
    app.changed();
    Ok(())
}
