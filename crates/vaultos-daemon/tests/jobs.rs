//! Real owner socket, temporary synthetic vaults and isolated child process groups.
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use vaultos_client::{Client, ClientError};
use vaultos_core::agents::Wildcards;
use vaultos_core::crypto::{hex, random_array};
use vaultos_core::{Fields, KdfParams, SecretString, Store};
use vaultos_daemon::server::{run_embedded, Config, Confirm, Handle};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const PW: &str = "synthetic-job-test-password";

struct Fixture {
    _dir: tempfile::TempDir,
    data: PathBuf,
    work: PathBuf,
    agent_id: String,
    agent: Client,
    other: Client,
    owner: Client,
    handle: Handle,
    server: Option<thread::JoinHandle<vaultos_core::Result<()>>>,
}

impl Fixture {
    fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let data = root.join("data");
        let work = root.join("build");
        std::fs::create_dir(&work)?;
        let mut store = Store::new(&data)?;
        store.create(&SecretString::new(PW), None, KdfParams::FLOOR)?;
        store.create_project("Example", "human")?;
        for (key, value) in [
            ("BUILD_KEY", hex(&random_array::<16>())),
            ("SHORT_KEY", "abc".into()),
        ] {
            store.set_item(
                "Example",
                &Fields {
                    key: key.into(),
                    value: Some(SecretString::new(value)),
                    ..Default::default()
                },
                "human",
            )?;
        }
        let mut enroll = |name: &str| -> vaultos_core::Result<_> {
            let a = store.enrol_agent(
                name,
                Some(&["run".into()]),
                &["Example".into()],
                &[work.to_string_lossy().into_owned()],
                Wildcards::default(),
            )?;
            store.set_agent_run_commands(&a.id, &["/bin/sh -c".into()])?;
            Ok(a)
        };
        let first = enroll("Builder")?;
        let second = enroll("Tester")?;
        drop(store);
        let cfg = Config {
            data_dir: data.clone(),
            idle_lock: None,
            wait_for_owner: false,
            sync_repo: None,
            confirm: None,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(run_embedded(cfg, |h| tx.send(h).expect("ready")))
        });
        let handle = rx.recv_timeout(Duration::from_secs(10))?;
        handle.with_store(|s| s.unlock(&SecretString::new(PW), None))?;
        Ok(Self {
            _dir: dir,
            work,
            agent_id: first.id,
            agent: Client::with_token(data.clone(), Some(first.token)),
            other: Client::with_token(data.clone(), Some(second.token)),
            owner: Client::with_token(data.clone(), None),
            data,
            handle,
            server: Some(server),
        })
    }

    fn body(&self, script: &str) -> Value {
        json!({"project":"Example", "cwd":self.work, "command":["/bin/sh","-c",script],
               "path":"/usr/bin:/bin"})
    }

    fn start(&self, script: &str) -> Result<String> {
        let r = self
            .agent
            .request("POST", "/jobs/start", Some(&self.body(script)))?;
        assert_eq!(r["tooShortToMask"], json!(["SHORT_KEY"]));
        Ok(r["jobId"].as_str().ok_or("missing job id")?.to_owned())
    }

    fn audit(&self, id: &str) -> Result<Vec<String>> {
        let (_, entries) = self.handle.with_store(|s| s.verify_audit())?;
        assert!(entries
            .iter()
            .all(|e| !e.detail.contains("printf") && !e.detail.contains("do-not-log")));
        Ok(entries
            .into_iter()
            .filter(|e| e.detail.contains(id))
            .map(|e| e.action)
            .collect())
    }

    fn shutdown(&mut self) {
        if let Some(server) = self.server.take() {
            self.handle.shutdown();
            server.join().expect("owner thread").expect("shutdown");
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn query(agent: &Client, action: &str, id: &str) -> std::result::Result<Value, ClientError> {
    agent.request(
        "POST",
        "/jobs",
        Some(&json!({"action":action, "job_id":id})),
    )
}

fn eventually<T>(mut check: impl FnMut() -> Option<T>) -> T {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(found) = check() {
            return found;
        }
        assert!(
            Instant::now() < until,
            "job did not reach the expected state"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn state(agent: &Client, id: &str, expected: &str) -> Value {
    eventually(|| {
        query(agent, "status", id)
            .ok()
            .filter(|v| v["state"] == expected)
    })
}

#[test]
fn a_live_cursor_never_sees_an_unmasked_prefix_even_across_streams() -> Result {
    let f = Fixture::new()?;
    // The second half cannot be written until a different request has read the first.
    // The split is inside a random value, and the two writes use different descriptors.
    let job = f.start(
        r#"
        test -z "$SHORT_KEY$VAULTOS_AGENT_TOKEN$CARGO_PKG_NAME" || exit 9
        test "${#BUILD_KEY}" = 32 || exit 8
        printf 'ready|%s' "${BUILD_KEY%????????????????}"
        while test ! -f go; do sleep 0.05; done
        printf '%s|done' "${BUILD_KEY#????????????????}" >&2
        exit 7
    "#,
    )?;
    let first = eventually(|| {
        query(&f.agent, "output", &job)
            .ok()
            .filter(|p| p["nextOffset"] != 0)
    });
    assert_eq!(first["state"], "running");
    assert!(first["output"] == "ready|");
    assert_eq!(first["nextOffset"], 6);
    let next = json!({"action":"output", "job_id":job, "offset":first["nextOffset"]});
    assert!(f.agent.request("POST", "/jobs", Some(&next))?["output"] == "");
    std::fs::write(f.work.join("go"), [])?;
    assert_eq!(state(&f.agent, &job, "exited")["exitCode"], 7);
    let last = f.agent.request("POST", "/jobs", Some(&next))?;
    assert!(last["output"] == "<concealed by VaultOS>|done");
    assert_eq!(last["truncated"], false);
    assert_eq!(last["hasMore"], false);
    assert_eq!(f.audit(&job)?, ["job-start", "job-exit"]);
    Ok(())
}

#[test]
fn a_slow_reader_can_resume_at_the_retained_tail_of_a_large_job() -> Result {
    let f = Fixture::new()?;
    let id =
        f.start(r#"head -c 300000 /dev/zero | tr '\000' x; printf '|%s|done' "$BUILD_KEY""#)?;
    assert_eq!(state(&f.agent, &id, "exited")["exitCode"], 0);
    let mut offset = 0;
    let mut tail = String::new();
    let marker = "|<concealed by VaultOS>|done";
    let end = 300_000 + marker.len();
    loop {
        let request = json!({"action":"output", "job_id":id, "offset":offset});
        let page = f.agent.request("POST", "/jobs", Some(&request))?;
        assert_eq!(page["truncated"], offset == 0);
        assert_eq!(page["offset"], end - 256 * 1024 + tail.len());
        let text = page["output"].as_str().ok_or("output")?;
        assert!(!text.is_empty() && text.len() <= 32 * 1024);
        tail.push_str(text);
        offset = page["nextOffset"].as_u64().ok_or("cursor")?;
        assert_eq!(offset as usize, end - 256 * 1024 + tail.len());
        if page["hasMore"] == false {
            break;
        }
    }
    assert_eq!(tail.len(), 256 * 1024);
    assert!(tail.ends_with(marker));
    Ok(())
}

#[test]
fn scope_limits_and_ownership_are_checked_at_the_socket() -> Result {
    let f = Fixture::new()?;
    let body = f.body("true");
    for (route, max) in [("/run", 600), ("/jobs/start", 86400)] {
        for invalid in [json!(0), json!(max + 1), json!(1.5), json!("2")] {
            let mut b = body.clone();
            b["timeout_seconds"] = invalid;
            assert_eq!(
                f.agent
                    .request("POST", route, Some(&b))
                    .expect_err("range")
                    .status,
                Some(400)
            );
        }
    }
    for (field, invalid) in [
        ("cwd", json!("/")),
        ("project", json!("Other")),
        ("command", json!(["/bin/echo", "no"])),
        ("keys", json!(["UNKNOWN"])),
    ] {
        let mut b = body.clone();
        b[field] = invalid;
        assert!(f.agent.request("POST", "/jobs/start", Some(&b)).is_err());
    }
    let id = f.start("echo do-not-log; sleep 30")?;
    for action in ["status", "output", "stop"] {
        let denied = query(&f.other, action, &id).expect_err("different agent");
        assert_eq!(denied.status, Some(404));
        assert_eq!(
            denied.message,
            query(&f.other, action, "missing")
                .expect_err("not found")
                .message
        );
    }
    let list = json!({"action":"list"});
    assert_eq!(f.other.request("POST", "/jobs", Some(&list))?, json!([]));
    assert_eq!(
        f.owner
            .owner("POST", "/jobs", Some(&list))
            .expect_err("session only")
            .status,
        Some(403)
    );
    let admin = json!({"password":PW, "command":{"job":list}});
    assert_eq!(
        f.other
            .request("POST", "/human/admin", Some(&admin))
            .expect_err("agent header")
            .status,
        Some(403)
    );
    let wrong = json!({"password":"incorrect", "command":{"job":list}});
    assert_eq!(
        f.owner
            .owner("POST", "/human/admin", Some(&wrong))
            .expect_err("fresh credentials required")
            .status,
        Some(401)
    );
    assert_eq!(
        f.owner.owner("POST", "/human/admin", Some(&admin))?[0]["jobId"],
        id
    );
    assert_eq!(query(&f.agent, "status", &id)?["state"], "running");
    query(&f.agent, "stop", &id)?;
    state(&f.agent, &id, "stopped");
    assert_eq!(f.audit(&id)?, ["job-start", "job-stop", "job-exit"]);
    Ok(())
}

// The child ignores TERM. It can only be stopped by the final group kill.
// Check its own pid as well as the launching shell's pid, allowing an unreaped zombie.
const TREE: &str = r#"
    (trap '' TERM; : > ready; exec sleep 30) &
    printf '%s %s' "$$" "$!" > pids
    wait
"#;

fn pids(f: &Fixture) -> Vec<u32> {
    eventually(|| {
        if !f.work.join("ready").exists() {
            return None;
        }
        let ids = std::fs::read_to_string(f.work.join("pids"))
            .ok()?
            .split_whitespace()
            .map(str::parse)
            .collect::<std::result::Result<Vec<u32>, _>>()
            .ok()?;
        (ids.len() == 2).then_some(ids)
    })
}

fn assert_gone(ids: &[u32]) {
    for pid in ids {
        eventually(|| {
            let ps = Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .expect("ps");
            let state = String::from_utf8_lossy(&ps.stdout);
            (state.trim().is_empty() || state.trim().starts_with('Z')).then_some(())
        });
    }
}

#[test]
fn stopping_kills_the_process_group_and_is_idempotent() -> Result {
    let f = Fixture::new()?;
    let id = f.start(TREE)?;
    let ids = pids(&f);
    query(&f.agent, "stop", &id)?;
    assert_eq!(state(&f.agent, &id, "stopped")["stopReason"], "agent");
    query(&f.agent, "stop", &id)?;
    assert_gone(&ids);
    assert_eq!(f.audit(&id)?, ["job-start", "job-stop", "job-exit"]);
    Ok(())
}

#[test]
fn expiry_stops_the_group_without_a_polling_client() -> Result {
    let f = Fixture::new()?;
    let mut body = f.body(TREE);
    body["timeout_seconds"] = json!(1);
    let job = f.agent.request("POST", "/jobs/start", Some(&body))?;
    let id = job["jobId"].as_str().ok_or("id")?;
    let ids = pids(&f);
    assert_gone(&ids);
    // Read only the signed audit, so a status request cannot do the reaping for us.
    eventually(|| f.audit(id).ok().filter(|a| a.len() == 3));
    assert_eq!(state(&f.agent, id, "timed_out")["stopReason"], "timeout");
    assert_eq!(f.audit(id)?, ["job-start", "job-stop", "job-exit"]);
    Ok(())
}

#[test]
fn revocation_kills_jobs_and_a_new_token_cannot_recover_them() -> Result {
    let f = Fixture::new()?;
    let id = f.start(TREE)?;
    let ids = pids(&f);
    f.handle.with_store(|s| s.revoke_agent(&f.agent_id))?;
    assert_gone(&ids);
    assert_eq!(
        query(&f.agent, "output", &id).expect_err("revoked").status,
        Some(403)
    );
    let new = f.handle.with_store(|s| s.reissue_agent(&f.agent_id))?;
    let client = Client::with_token(f.data.clone(), Some(new.token));
    assert_eq!(
        query(&client, "output", &id).expect_err("new token").status,
        Some(404)
    );
    eventually(|| f.audit(&id).ok().filter(|a| a.len() == 3));
    Ok(())
}

#[test]
fn removing_an_injected_keys_approval_is_final_for_that_job() -> Result {
    let f = Fixture::new()?;
    let id = f.start(TREE)?;
    let ids = pids(&f);
    // Re-approve immediately. A periodic poll alone could miss the revocation.
    f.handle
        .with_store(|s| s.approve_inject("Example", "BUILD_KEY", false))?;
    f.handle
        .with_store(|s| s.approve_inject("Example", "BUILD_KEY", true))?;
    assert_gone(&ids);
    assert_eq!(
        query(&f.agent, "output", &id).expect_err("old job").status,
        Some(404)
    );
    let admin = json!({"password":PW, "command":{"job":{"action":"status", "job_id":id}}});
    let status = f.owner.owner("POST", "/human/admin", Some(&admin))?;
    assert_eq!(status["state"], "stopped");
    assert_eq!(status["stopReason"], "revoked");
    assert_eq!(f.audit(&id)?, ["job-start", "job-stop", "job-exit"]);
    Ok(())
}

#[test]
fn removing_the_allowed_command_stops_its_active_group() -> Result {
    let f = Fixture::new()?;
    let id = f.start(TREE)?;
    let ids = pids(&f);
    f.handle
        .with_store(|s| s.set_agent_run_commands(&f.agent_id, &[]))?;
    assert_gone(&ids);
    assert_eq!(
        query(&f.agent, "status", &id).expect_err("revoked").status,
        Some(404)
    );
    Ok(())
}

#[test]
fn ending_temporary_run_access_stops_the_job() -> Result {
    let f = Fixture::new()?;
    f.handle
        .with_store(|s| s.set_agent_scopes(&f.agent_id, &["inject".into()]))?;
    assert_eq!(
        f.agent
            .request("POST", "/jobs/start", Some(&f.body("true")))
            .expect_err("no run")
            .status,
        Some(403)
    );
    f.handle
        .set_access_confirm(Some(Confirm(Arc::new(|_| Some(true)))));
    f.agent.request(
        "POST",
        "/access/request",
        Some(&json!({
            "project":"Example", "scopes":["run"], "minutes":1, "reason":"test this build"
        })),
    )?;
    let id = f.start(TREE)?;
    let ids = pids(&f);
    assert_eq!(f.handle.end_access(&f.agent_id, None), 1);
    assert_gone(&ids);
    assert_eq!(
        query(&f.agent, "status", &id)
            .expect_err("access ended")
            .status,
        Some(404)
    );
    Ok(())
}

#[test]
fn lock_then_immediate_unlock_stops_and_forgets_jobs_after_signing_the_exit() -> Result {
    let f = Fixture::new()?;
    let id = f.start(TREE)?;
    let ids = pids(&f);
    f.handle.with_store(|s| {
        s.lock();
        s.unlock(&SecretString::new(PW), None)
    })?;
    assert_gone(&ids);
    assert_eq!(
        query(&f.agent, "output", &id)
            .expect_err("forgotten")
            .status,
        Some(404)
    );
    assert_eq!(f.audit(&id)?, ["job-start", "job-stop", "job-exit"]);
    let after = f.start("exit 0")?;
    state(&f.agent, &after, "exited");
    Ok(())
}

#[test]
fn jobs_share_the_four_execution_slots_and_shutdown_stops_them_all() -> Result {
    let mut f = Fixture::new()?;
    let id = f.start(TREE)?;
    let ids = pids(&f);
    for _ in 0..3 {
        f.start("sleep 30")?;
    }
    for route in ["/jobs/start", "/run"] {
        assert_eq!(
            f.agent
                .request("POST", route, Some(&f.body("true")))
                .expect_err("busy")
                .status,
            Some(429)
        );
    }
    f.shutdown();
    assert_gone(&ids);
    let mut s = Store::new(&f.data)?;
    s.unlock(&SecretString::new(PW), None)?;
    let (_, entries) = s.verify_audit()?;
    for action in ["job-start", "job-stop", "job-exit"] {
        assert_eq!(entries.iter().filter(|e| e.action == action).count(), 4);
    }
    assert!(entries
        .iter()
        .any(|e| e.detail.contains(&id) && e.detail.contains("shutdown")));
    Ok(())
}

#[test]
fn history_evicts_finished_jobs_only_after_a_successful_start() -> Result {
    let f = Fixture::new()?;
    let running = f.start("sleep 60")?;
    let oldest = f.start("exit 0")?;
    state(&f.agent, &oldest, "exited");
    for _ in 0..30 {
        let next = f.start("exit 0")?;
        state(&f.agent, &next, "exited");
    }
    // An embedded NUL cannot be passed to exec. The start fails after planning.
    let failure = f
        .agent
        .request("POST", "/jobs/start", Some(&f.body("do-not-log\0")))
        .expect_err("spawn");
    assert_eq!(failure.status, Some(400));
    assert!(!failure.message.contains("do-not-log"));
    assert_eq!(query(&f.agent, "status", &oldest)?["exitCode"], 0);
    let last = f.start("exit 0")?;
    state(&f.agent, &last, "exited");
    let list = f
        .agent
        .request("POST", "/jobs", Some(&json!({"action":"list"})))?;
    assert_eq!(list.as_array().ok_or("list")?.len(), 32);
    assert_eq!(query(&f.agent, "status", &running)?["state"], "running");
    assert_eq!(
        query(&f.agent, "status", &oldest)
            .expect_err("evicted")
            .status,
        Some(404)
    );
    assert_eq!(f.audit(&last)?, ["job-start", "job-exit"]);
    Ok(())
}

/// Only the vaultosd child launched here is signalled. A Drop guard also stops it if
/// an assertion fails before the simulated crash or during the restart.
struct Daemon(std::process::Child);

impl Daemon {
    fn start(f: &Fixture) -> Result<Self> {
        let daemon = Self(
            Command::new(env!("CARGO_BIN_EXE_vaultosd"))
                .arg("--data-dir")
                .arg(&f.data)
                .env("VAULTOS_DATA_DIR", &f.data)
                .env_remove("VAULTOS_SYNC_REPO")
                .stdin(std::process::Stdio::null())
                .spawn()?,
        );
        eventually(|| f.owner.live(Duration::from_millis(200)));
        f.owner
            .owner("POST", "/unlock", Some(&json!({"password": PW})))?;
        Ok(daemon)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn an_abrupt_owner_exit_kills_the_group_and_restart_has_no_old_jobs() -> Result {
    let mut f = Fixture::new()?;
    f.shutdown();
    let daemon = Daemon::start(&f)?;
    let id = f.start(TREE)?;
    let ids = pids(&f);
    drop(daemon);
    assert_gone(&ids);
    let mut restarted = Daemon::start(&f)?;
    assert_eq!(
        query(&f.agent, "status", &id)
            .expect_err("forgotten")
            .status,
        Some(404)
    );
    f.owner.owner("POST", "/shutdown", None)?;
    assert!(restarted.0.wait()?.success());
    Ok(())
}
