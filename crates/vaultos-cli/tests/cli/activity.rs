//! Exercise the actual human command with a private temporary vault.
use super::*;
use std::io::{BufRead, BufReader, Write};
use std::sync::mpsc::channel;
use vaultos_core::activity::{Fields as ActivityFields, Outcome};

fn seed(env: &Env) -> Store {
    let mut s = Store::new(&env.data).unwrap();
    s.unlock(&SecretString::new(PW), None).unwrap();
    let agent = s
        .enrol_agent("codex", None, &[], &[], Wildcards::default())
        .unwrap();
    s.audit(
        "run",
        &format!("Example App (1 keys): tool {VALUE}"),
        "human",
    )
    .unwrap();
    s.audit("sync_halted", &format!("failed {VALUE}"), "autosync")
        .unwrap();
    s.audit(
        "reveal",
        "Example App/HUMAN_KEY",
        &format!("agent:{}", agent.id),
    )
    .unwrap();
    s.audit_event(
        "review",
        "human",
        &ActivityFields {
            agent: Some("codex".into()),
            outcome: Outcome::Denied,
            ..Default::default()
        },
    )
    .unwrap();
    // Anchor all four entries without generating a fifth.
    s.create_project("Anchor", "human").unwrap();
    s
}

#[test]
fn activity_json_text_filters_and_sharing_controls() {
    let env = Env::with_vault();
    seed(&env);
    let text = env.admin(&["audit"]);
    assert_eq!(text.code, 0);
    assert!(text.stdout.contains("codex used HUMAN_KEY in Example App"));
    assert!(!text.stdout.contains(VALUE));
    let all = env.admin(&["audit", "--json", "--verify"]);
    assert!(!all.stdout.contains(VALUE) && !all.stdout.contains("tool "));
    let data = all.json();
    assert_eq!(data["verified"], true);
    assert_eq!(data["entries"][0]["seq"], 4);
    assert_eq!(data["entries"][3]["seq"], 1);
    let at = data["entries"][1]["at"].as_str().unwrap();
    let filtered = env
        .admin(&[
            "audit",
            "--agent",
            "Codex",
            "--project",
            "Example App",
            "--key",
            "HUMAN_KEY",
            "--action",
            "reveal",
            "--outcome",
            "success",
            "--device",
            "local",
            "--since",
            at,
            "--until",
            at,
            "--json",
        ])
        .json();
    assert_eq!(filtered["entries"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["entries"][0]["seq"], 3);
    for (flag, value) in [
        ("--key", "missing"),
        ("--agent", "missing"),
        ("--project", "Other"),
        ("--action", "missing"),
        ("--device", "Other"),
        ("--outcome", "pending"),
        ("--since", "2100-01-01"),
        ("--until", "2000-01-01"),
    ] {
        assert_eq!(
            env.admin(&["audit", "--json", flag, value]).json()["entries"],
            json!([]),
            "{flag}"
        );
    }
    assert_eq!(
        env.admin(&["audit", "--outcome", "denied", "--json"])
            .json()["entries"][0]["seq"],
        4
    );
    assert_eq!(env.admin(&["audit", "--since", "invalid"]).code, 2);
    assert_eq!(
        env.admin(&["audit", "--sharing", "off", "--json"]).json()["sharing"],
        false
    );
    assert_eq!(env.admin(&["audit", "--json"]).json()["sharing"], false);
    let paused = env.admin(&["audit", "--verify", "--json"]);
    assert_eq!(paused.code, 3);
    assert_eq!(
        serde_json::from_str::<Value>(&paused.stdout).unwrap()["complete"],
        false
    );
    assert_eq!(
        env.admin(&["audit", "--sharing", "on", "--json"]).json()["sharing"],
        true
    );
}

#[test]
fn activity_json_crosses_owner_page_boundaries_without_skips() {
    let env = Env::with_vault();
    let mut store = seed(&env);
    for i in 0..211 {
        store
            .audit("reveal", &format!("Example App/K_{i}"), "human")
            .unwrap();
    }
    let page = env
        .admin(&["audit", "--json", "--action", "reveal", "--limit", "205"])
        .json();
    let rows = page["entries"].as_array().unwrap();
    assert_eq!(rows.len(), 205);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row["keys"][0], format!("K_{}", 210 - i));
    }
    assert_eq!(page["next"]["local"], rows.last().unwrap()["seq"]);
}

#[test]
fn activity_verify_reports_first_damage_even_outside_filters_and_never_repairs() {
    let env = Env::with_vault();
    seed(&env);
    let log = env.data.join(vaultos_core::audit::FILE);
    let text = std::fs::read_to_string(&log).unwrap();
    for (damage, first) in [
        (text.replace("sync_halted", "untrusted"), 2),
        (
            text.lines().take(2).collect::<Vec<_>>().join("\n") + "\n",
            3,
        ),
        (text.trim_end().to_owned(), 4),
    ] {
        std::fs::write(&log, &damage).unwrap();
        let out = env.admin(&["audit", "--verify", "--action", "absent", "--json"]);
        assert_eq!(out.code, 2);
        let data: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(data["verified"], false);
        assert_eq!(data["devices"][0]["problem"]["from"], first);
        assert_eq!(data["entries"], json!([]));
        assert!(!out.stdout.contains("untrusted") && !out.stdout.contains(VALUE));
        let plain = env.admin(&["audit", "--verify"]);
        assert_eq!(plain.code, 2);
        assert!(plain.stdout.contains(&format!("entry {first}")));
        assert_eq!(std::fs::read_to_string(&log).unwrap(), damage);
    }
}

#[test]
fn activity_follow_releases_the_lock_streams_matches_and_stops_on_damage() {
    let env = Env::with_vault();
    let key = vaultos_core::SecretKey::generate();
    let kit = env.path("one-time-key-file");
    vaultos_core::fs_safe::atomic_write(Path::new(&kit), key.display().expose().as_bytes())
        .unwrap();
    seed(&env)
        .set_secret_key(&SecretString::new(PW), None, Some(&key))
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_vaultos"))
        .args([
            "--password-stdin",
            "--secret-key-file",
            &kit,
            "audit",
            "--follow",
            "--verify",
            "--action",
            "reveal",
            "--json",
        ])
        .env("HOME", &env.root)
        .env("VAULTOS_DATA_DIR", &env.data)
        .env_remove("VAULTOS_SYNC_REPO")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{PW}").unwrap();
    let reader = BufReader::new(child.stdout.take().unwrap());
    let (send, receive) = channel();
    std::thread::spawn(move || {
        for line in reader.lines().map_while(std::result::Result::ok) {
            if send.send(line).is_err() {
                break;
            }
        }
    });
    let first = receive.recv_timeout(Duration::from_secs(10));
    // A second owner must be able to open while following. Pausing
    // would now intentionally stop --verify with incomplete coverage.
    let parallel = env.admin(&["--secret-key-file", &kit, "audit", "--verify"]);
    // The follower must authenticate again without a second key prompt or read.
    std::fs::remove_file(&kit).unwrap();
    let mut store = Store::new(&env.data).unwrap();
    store.unlock(&SecretString::new(PW), Some(&key)).unwrap();
    store.audit("review", "Example App", "human").unwrap();
    store
        .audit("reveal", "Example App/SECOND", "human")
        .unwrap();
    let next = receive.recv_timeout(Duration::from_secs(10));
    // A non-matching, malformed suffix must still stop a verifying follower.
    let mut log = std::fs::OpenOptions::new()
        .append(true)
        .open(env.data.join(vaultos_core::audit::FILE))
        .unwrap();
    writeln!(log, "damaged {VALUE}").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("follower did not stop after verification failed");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let stopped = child.wait_with_output().unwrap();
    assert_eq!(stopped.status.code(), Some(2));
    let status = String::from_utf8(stopped.stderr).unwrap();
    assert!(status.contains("entry 7"));
    assert!(!status.contains(VALUE));
    assert!(receive.recv_timeout(Duration::from_secs(1)).is_err());
    assert_eq!(parallel.code, 0);
    let first: Value = serde_json::from_str(&first.expect("initial row")).unwrap();
    let second: Value = serde_json::from_str(&next.expect("new row")).unwrap();
    assert_eq!(first["seq"], 3);
    assert_eq!(second["seq"], 6);
    assert_eq!(second["keys"], json!(["SECOND"]));
}

#[test]
fn activity_through_a_live_owner_requires_the_human_password() {
    use vaultos_daemon::server::run_embedded;
    let env = Env::with_vault();
    seed(&env);
    let cfg = Config {
        data_dir: env.data.clone(),
        idle_lock: None,
        wait_for_owner: false,
        sync_repo: None,
        confirm: None,
    };
    let (ready, handle) = channel();
    let (done, exited) = channel();
    std::thread::spawn(move || {
        let result = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(run_embedded(cfg, |handle| ready.send(handle).unwrap()));
        let _ = done.send(result);
    });
    let owner = handle.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_ne!(env.admin(&["audit"]).code, 0);
    assert_eq!(env.admin(&["unlock"]).code, 0);
    let wrong = env.human(&["--password-stdin", "audit", "--json"], "wrong\n");
    assert_ne!(wrong.code, 0);
    assert!(!wrong.stdout.contains("HUMAN_KEY"));
    let ok = env.admin(&["audit", "--agent", "codex", "--json"]);
    assert!(!ok.stdout.contains(VALUE));
    assert_eq!(ok.json()["entries"].as_array().unwrap().len(), 2);
    assert_eq!(
        env.admin(&["audit", "--sharing", "off", "--json"]).json()["sharing"],
        false
    );
    assert!(!owner.with_store(|s| s.shares_activity()).unwrap());
    owner.shutdown();
    exited
        .recv_timeout(Duration::from_secs(10))
        .unwrap()
        .unwrap();
}

fn paired_activity(env: &Env) -> (Store, vaultos_sync::Sync, Store, vaultos_sync::Sync, Value) {
    use vaultos_sync::{Role, Sync};
    let mut owner = Store::new(&env.data).unwrap();
    owner.unlock(&SecretString::new(PW), None).unwrap();
    let repo = env.data.join("sync-repository");
    let local = Sync::new(&env.data, &repo);
    let id = local.init(&mut owner, "Laptop").unwrap();
    let dir = env.root.join("server");
    let mut server = Store::new(&dir).unwrap();
    server
        .create(&SecretString::new(PW), None, KdfParams::FLOOR)
        .unwrap();
    let remote = Sync::new(&dir, &repo);
    let peer = remote.init(&mut server, "Server").unwrap();
    local
        .trust(
            &mut owner,
            &peer,
            peer["code"].as_str().unwrap(),
            Role::AgentServer,
        )
        .unwrap();
    remote
        .trust(&mut server, &id, id["code"].as_str().unwrap(), Role::Owner)
        .unwrap();
    local.push_local(&owner).unwrap();
    remote.push_local(&server).unwrap();
    local.pull(&mut owner, true, false).unwrap();
    (owner, local, server, remote, peer)
}

#[test]
fn activity_acknowledges_only_the_requested_restart_and_later_damage_still_fails() {
    let env = Env::with_vault();
    let (mut owner, local, mut server, remote, peer) = paired_activity(&env);
    let device = peer["id"].as_str().unwrap();
    server.audit("reveal", "Example/BEFORE", "human").unwrap();
    remote.push_local(&server).unwrap();
    local.pull(&mut owner, true, false).unwrap();
    let seq = server.activity_head().unwrap().seq + 1;
    server.lock();
    std::fs::remove_file(server.data_dir().join(vaultos_core::audit::FILE)).unwrap();
    server.unlock(&SecretString::new(PW), None).unwrap();
    server.audit("reveal", "Example/AFTER", "human").unwrap();
    remote.push_local(&server).unwrap();
    local.pull(&mut owner, true, false).unwrap();
    drop(owner);
    let verify = ["audit", "--verify", "--json"];
    let issue = env.admin(&verify);
    assert_eq!(issue.code, 2);
    assert!(issue.stdout.contains("restarted"));
    let ack = |n: u64| {
        env.admin(&[
            "audit",
            "--device",
            device,
            "--acknowledge-restart",
            &n.to_string(),
            "--json",
        ])
    };
    assert_ne!(ack(seq + 1).code, 0);
    assert_eq!(ack(seq).json()["acknowledged"], seq);
    assert_ne!(ack(seq).code, 0);
    let accepted = env.admin(&verify);
    assert_eq!(accepted.code, 0, "{}", accepted.stdout);
    assert!(accepted.stdout.contains("BEFORE") && accepted.stdout.contains("AFTER"));
    let mut owner = Store::new(&env.data).unwrap();
    owner.unlock(&SecretString::new(PW), None).unwrap();
    server.audit("reveal", "Example/NEXT", "human").unwrap();
    remote.push_local(&server).unwrap();
    assert!(local
        .pull(&mut owner, true, false)
        .unwrap()
        .activity_warnings
        .is_empty());
    drop(owner);
    let header = local.repo().join(format!("audit/{device}.json"));
    std::fs::write(header, b"changed").unwrap();
    let altered = env.admin(&verify);
    assert_eq!(altered.code, 2);
    assert!(altered
        .stdout
        .contains("Invalid signed activity checkpoint"));
    assert!(!altered.stdout.contains("restarted"));
}

#[test]
fn activity_verify_distinguishes_coverage_and_lists_every_failure_before_gaps() {
    let env = Env::with_vault();
    let (mut owner, local, mut server, remote, peer) = paired_activity(&env);
    let repo = local.repo();
    server.set_activity_sharing(false).unwrap();
    server
        .audit("reveal", "Example/PRIVATE", "agent:codex")
        .unwrap();
    remote.push_local(&server).unwrap();
    local.pull(&mut owner, true, false).unwrap();
    server.set_activity_sharing(true).unwrap();
    for key in ["AFTER", "LATEST"] {
        server
            .audit("reveal", &format!("Example/{key}"), "agent:codex")
            .unwrap();
        remote.push_local(&server).unwrap();
        local.pull(&mut owner, true, false).unwrap();
    }
    drop(owner);
    let args = ["audit", "--verify", "--json"];
    let gap = env.admin(&args);
    assert_eq!(gap.code, 3, "{}", gap.stderr);
    let data: Value = serde_json::from_str(&gap.stdout).unwrap();
    assert_eq!(data["verified"], true);
    assert_eq!(data["complete"], false);
    assert_eq!(data["devices"][1]["gaps"].as_array().unwrap().len(), 1);
    assert!(!gap.stdout.contains("PRIVATE"));
    let device = peer["id"].as_str().unwrap();
    let header = repo.join(format!("audit/{device}.json"));
    let h: Value = serde_json::from_slice(&std::fs::read(&header).unwrap()).unwrap();
    let parts = h["head"]["parts"].as_array().unwrap();
    for (index, part) in parts.iter().rev().take(2).enumerate() {
        let seq = part["first"].as_u64().unwrap();
        let path = repo.join(format!("audit/{device}-{seq:016x}.age"));
        if index == 0 {
            std::fs::remove_file(path).unwrap()
        } else {
            std::fs::write(path, b"changed").unwrap()
        }
    }
    std::fs::remove_file(header).unwrap();
    let out = env.admin(&args);
    assert_eq!(out.code, 2);
    let data: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(data["verified"], false);
    assert_eq!(data["devices"][1]["problems"].as_array().unwrap().len(), 3);
    assert_eq!(data["devices"][1]["gaps"].as_array().unwrap().len(), 1);
    let text = env.admin(&["audit", "--verify"]);
    assert_eq!(text.code, 2);
    let coverage = text.stdout.find("sharing was paused").unwrap();
    for message in [
        "Missing activity checkpoint",
        "Altered activity segment",
        "Missing or unreadable activity segment",
    ] {
        assert!(text.stdout.find(message).unwrap() < coverage);
    }
}
