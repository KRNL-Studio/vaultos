//! Run with the desktop's ui-test feature on an interactive desktop or Xvfb.
//! The page uses the normal IPC gate. The only test hook reports completion.
#![cfg(feature = "ui-test")]

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use vaultos_core::{KdfParams, SecretString, Store};
use vaultos_sync::approvals::{Choice, Command as Action, Description, Field};
use vaultos_sync::Sync;

struct Desktop(Child);

impl Drop for Desktop {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn device(root: &Path, label: &str) -> (Store, Sync, Value) {
    let data = root.join(label);
    let mut store = Store::new(&data).expect("data");
    store
        .create(
            &SecretString::new("synthetic-desktop-test"),
            None,
            KdfParams::FLOOR,
        )
        .expect("vault");
    let sync = Sync::new(&data, &data.join("checkout"));
    let setup = sync
        .setup(
            &mut store,
            root.join("remote.git").to_str().expect("path"),
            label,
        )
        .expect("pair");
    (store, sync, setup["identity"].clone())
}

#[test]
fn paired_owner_reviews_the_signed_batch_through_the_main_webview() {
    let root = tempfile::tempdir().expect("test home");
    let home = root.path().canonicalize().expect("home");
    assert!(Command::new("git")
        .args(["init", "--bare", "--quiet", "-b", "main"])
        .arg(home.join("remote.git"))
        .env("HOME", &home)
        .status()
        .expect("git")
        .success());
    let (mut owner, desktop, a) = device(&home, "Desktop");
    desktop.push_remote(&mut owner, None).expect("create group");
    let (mut agent, server, b) = device(&home, "Build server");
    server
        .approve(
            &mut agent,
            a["id"].as_str().expect("id"),
            a["code"].as_str().expect("code"),
        )
        .expect("pin");
    server
        .push_remote(&mut agent, None)
        .expect("request pairing");
    desktop.fetch().expect("fetch");
    desktop
        .approve(
            &mut owner,
            b["id"].as_str().expect("id"),
            b["code"].as_str().expect("code"),
        )
        .expect("pair server");
    desktop.push_remote(&mut owner, None).expect("publish");
    server.pull_remote(&mut agent, false).expect("verify");
    let channel = server.approval_channel(&agent).expect("current group");
    // Put the risky scopes last on purpose. A caller controls the length
    // of the preceding command/folder lists and the order on the wire.
    let access = channel
        .request(
            Description {
                command: Action::RequestAccess,
                details: vec![
                    (
                        Field::Agent,
                        vec![format!("Test reader {} end-agent", "builder".repeat(16))],
                    ),
                    (
                        Field::Projects,
                        vec![format!(
                            "Demo <project> {} end-project",
                            "service".repeat(24)
                        )],
                    ),
                    (
                        Field::AllowedCommands,
                        (1..=30)
                            .map(|i| format!("build-{i} --package {}", "web".repeat(15)))
                            .collect(),
                    ),
                    (
                        Field::Folders,
                        (1..=16)
                            .map(|i| format!("/synthetic/{i}/{}", "workspace/".repeat(7)))
                            .collect(),
                    ),
                    (
                        Field::Scopes,
                        vec!["read".into(), "run".into(), "reveal".into()],
                    ),
                    (Field::Caller, vec!["Synthetic caller".into()]),
                    (Field::Reason, vec!["Review through the last line".into()]),
                ],
            },
            "1".repeat(64),
            &Default::default(),
        )
        .expect("access");
    let command = channel
        .request_at(
            Description {
                command: Action::Edit,
                details: vec![
                    (Field::Projects, vec!["Example".into()]),
                    (Field::ReplaceKeys, vec!["DEMO_KEY".into()]),
                ],
            },
            "2".repeat(64),
            &Default::default(),
            vaultos_sync::approvals::now() - 30,
        )
        .expect("edit");
    let staged = server
        .stage_with_approvals(
            &agent,
            None,
            Some(&[command.packet().clone(), access.packet().clone()]),
        )
        .expect("stage");
    assert_eq!(server.deliver(&staged)["delivered"], true);
    owner
        .update_settings(
            serde_json::Map::from_iter([("autoSync".into(), json!({"enabled":true}))]),
            "human",
        )
        .expect("enable");
    let data = owner.data_dir().to_owned();
    std::fs::write(
        data.join("desktop-prefs.json"),
        br#"{"shortcut":"","menuBar":false,"notifyRemoteApprovals":true}"#,
    )
    .expect("preferences");
    drop(owner);
    let script =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/desktop-remote-flow.js");
    let mut desktop_process = Desktop(
        Command::new(env!("CARGO_BIN_EXE_vaultos-desktop"))
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("VAULTOS_DATA_DIR", &data)
            .env("VAULTOS_SYNC_REPO", desktop.repo())
            .env("VAULTOS_SYNC_NUDGE", "off")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .env("VAULTOS_UI_TEST_SCRIPT", script)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .expect("desktop"),
    );
    let child = &mut desktop_process.0;
    let end = Instant::now() + Duration::from_secs(120);
    let mut confirmed = false;
    let mut next = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("ui-test") {
            assert!(status.success(), "remote webview flow");
            break;
        }
        assert!(Instant::now() < end, "remote webview timed out");
        if !confirmed && Instant::now() >= next {
            server.fetch_refs().expect("fetch decisions");
            server.prepare_ff(&agent).expect("verify decisions");
            let plan = server
                .reload_and_pull(&mut agent, false)
                .expect("verify decisions");
            if plan.approvals.is_some_and(|inbox| inbox.answers.len() == 2) {
                vaultos_client::Client::with_token(data.clone(),None)
                    .owner("POST","/human/admin",Some(&json!({"password":"synthetic-desktop-test","command":{"createProject":{"name":"Delivery confirmed"}}})))
                    .expect("signal verified delivery");
                confirmed = true;
            }
            next = Instant::now() + Duration::from_secs(1);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    server.fetch_refs().expect("fetch decisions");
    server.prepare_ff(&agent).expect("verify decisions");
    let inbox = server
        .reload_and_pull(&mut agent, false)
        .expect("verify decisions")
        .approvals
        .expect("current remote tip");
    assert!(inbox
        .answers
        .iter()
        .any(|v| access.accepts(v) && v.choice() == Choice::Hour));
    assert!(inbox
        .answers
        .iter()
        .any(|v| command.accepts(v) && v.choice() == Choice::Deny));
}
