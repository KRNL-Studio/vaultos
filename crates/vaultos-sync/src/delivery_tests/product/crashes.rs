//! Run the actual library in a child so a crash skips all destructors and
//! leaves locks, journals, staging files and the Git checkout exactly as found.
use super::{check, converge, seed, sim_fail, write, Peer, Rng};
use crate::Sync;
use std::cell::{Cell, RefCell};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use vaultos_core::fs_safe::test_io;
use vaultos_core::model::HUMAN;
use vaultos_core::{SecretString, Store};

const CRASH: i32 = 86;
const CHILD: &str = "VAULTOS_TEST_CRASH_HOME";
const DEFAULT_CRASH_ROUNDS: usize = 4;
thread_local! {
    static TRACE: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    static STOP: Cell<usize> = const { Cell::new(0) };
}

fn record(step: &'static str) {
    TRACE.with_borrow_mut(|steps| steps.push(step));
}

fn cut(_: &'static str) {
    let remaining = STOP.get();
    if remaining == 1 {
        std::process::exit(CRASH);
    }
    STOP.set(remaining - 1);
}

fn reopen(home: &Path, name: &str) -> Peer {
    let dir = home.join(name);
    let mut store = Store::new(&dir).expect("reopen");
    store
        .unlock(&SecretString::new("synthetic-sync-password"), None)
        .expect("unlock");
    let sync = Sync::new(&dir, &home.join(format!("checkout-{name}")));
    let identity = sync.identity(&store).expect("device");
    Peer {
        store,
        sync,
        id: identity["id"].as_str().expect("id").into(),
        code: identity["code"].as_str().expect("code").into(),
    }
}

fn round(a: &mut Peer, b: &mut Peer, revision: u64) {
    write(
        a,
        "Demo",
        "IN_FLIGHT",
        None,
        &format!("candidate-{revision}"),
    );
    write(
        a,
        "Demo",
        "IN_FLIGHT",
        Some("dev"),
        &format!("dev-candidate-{revision}"),
    );
    let _ = a.store.reveal("Demo", "IN_FLIGHT", HUMAN).expect("audit");
    a.push();
    b.pull();
}

fn run_child(seed: u64, home: &Path, revision: u64, step: usize) {
    let mut child = Command::new(std::env::current_exe().expect("test program"))
        .args([
            "--exact",
            "delivery_tests::product::crashes::abrupt_restart",
        ])
        .env(CHILD, home)
        .env("VAULTOS_TEST_REVISION", revision.to_string())
        .env("VAULTOS_TEST_CUT", step.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start crash simulation");
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            if status.code() != Some(CRASH) {
                sim_fail(
                    seed,
                    format!(
                        "child did not hit I/O boundary {step}: exit {:?}",
                        status.code()
                    ),
                );
            }
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            sim_fail(seed, format!("crash simulation timed out at step {step}"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn abrupt_restart() {
    if let Some(dir) = std::env::var_os(CHILD) {
        let home = Path::new(&dir);
        assert!(home.join("simulation-only").is_file());
        let revision = std::env::var("VAULTOS_TEST_REVISION")
            .expect("revision")
            .parse()
            .expect("number");
        let mut a = reopen(home, "Owner");
        let mut b = reopen(home, "Peer");
        STOP.set(
            std::env::var("VAULTOS_TEST_CUT")
                .expect("cut")
                .parse()
                .expect("step"),
        );
        test_io::observe(Some(cut));
        round(&mut a, &mut b, revision);
        panic!("I/O boundary not reached");
    }
    let seed = seed();
    let mut rng = Rng::new(seed ^ 0xc4a5_cafe);
    let rounds = std::env::var("VAULTOS_SIM_CRASHES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 2)
        .unwrap_or(DEFAULT_CRASH_ROUNDS);
    let root = tempfile::tempdir().expect("test home");
    let home = root.path();
    std::fs::write(home.join("simulation-only"), []).expect("marker");
    let (mut a, mut b) = super::super::pair(home);
    a.store.create_project("Demo", HUMAN).expect("project");
    a.store
        .configure_environment("Demo", "dev", Some(false), HUMAN)
        .expect("dev env");
    write(&mut a, "Demo", "KEEP", None, "original");
    round(&mut a, &mut b, 0);
    b.push();
    a.pull();
    // Trace an ordinary remote update. Every before/after Git step and
    // each lock, temporary write, fsync, rename, audit append and journal
    // removal in a save, push and verified pull is a possible stopping point.
    write(&mut a, "Demo", "KEEP", None, "known-0");
    test_io::observe(Some(record));
    round(&mut a, &mut b, 1);
    test_io::observe(None);
    let steps = TRACE.take();
    assert!(
        steps.contains(&"audit")
            && steps.contains(&"rename")
            && steps.contains(&"git-before")
            && steps.contains(&"git-after"),
        "VAULTOS_SIM_SEED={seed}: trace missed expected boundaries: {steps:?}"
    );
    let file_steps: Vec<_> = steps
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.starts_with("git-"))
        .collect();
    let git_steps: Vec<_> = steps
        .iter()
        .enumerate()
        .filter(|(_, s)| s.starts_with("git-"))
        .collect();
    for i in 0..rounds {
        let choices = if i % 2 == 0 { &file_steps } else { &git_steps };
        let (position, name) = choices[rng.usize(choices.len())];
        eprintln!(
            "VAULTOS_SIM_SEED={seed} crash {}/{rounds} at {name} #{} of {}",
            i + 1,
            position + 1,
            steps.len()
        );
        let revision = i as u64 + 2;
        let ack = format!("known-{revision}");
        write(&mut a, "Demo", "KEEP", None, &ack);
        drop((a, b));
        run_child(seed, home, revision, position + 1);
        a = reopen(home, "Owner");
        b = reopen(home, "Peer");
        check(&mut a, "Demo", "KEEP", None, &ack);
        // Only the last unacknowledged save may be absent. Once visible it
        // must be complete and both peers must converge on the same value.
        let actual = a
            .store
            .reveal("Demo", "IN_FLIGHT", HUMAN)
            .expect("atomic value");
        if !(1..=revision).any(|r| actual.value.expose() == format!("candidate-{r}")) {
            sim_fail(
                seed,
                format!(
                    "corrupted normal value after crash at {name} #{}: {}",
                    position + 1,
                    actual.value.expose()
                ),
            );
        }
        let dev_actual = a
            .store
            .reveal_in(
                "Demo",
                "IN_FLIGHT",
                &vaultos_core::environments::Lookup {
                    environment: Some("dev".into()),
                    strict: true,
                },
                HUMAN,
            )
            .expect("atomic override");
        if !(1..=revision).any(|r| dev_actual.value.expose() == format!("dev-candidate-{r}")) {
            sim_fail(
                seed,
                format!(
                    "corrupted override after crash at {name} #{}: {}",
                    position + 1,
                    dev_actual.value.expose()
                ),
            );
        }
        converge(&mut [&mut a, &mut b]);
        for p in [&mut a, &mut b] {
            check(p, "Demo", "KEEP", None, &ack);
            check(p, "Demo", "IN_FLIGHT", None, actual.value.expose());
            check(
                p,
                "Demo",
                "IN_FLIGHT",
                Some("dev"),
                dev_actual.value.expose(),
            );
        }
    }
}

#[cfg(unix)]
mod sigkill {
    use super::*;
    use nix::sys::signal::{killpg, Signal};
    use nix::unistd::Pid;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    const KILL_CHILD: &str = "VAULTOS_TEST_KILL_HOME";

    thread_local! {
        static READY_PATH: RefCell<Option<std::path::PathBuf>> = const { RefCell::new(None) };
    }

    fn pause_at(_: &'static str) {
        let remaining = STOP.get();
        if remaining == 1 {
            if let Some(marker) = READY_PATH.with_borrow(|p| p.clone()) {
                let _ = std::fs::write(marker, b"ready");
            }
            loop {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        STOP.set(remaining - 1);
    }

    struct GroupGuard(Pid);
    impl Drop for GroupGuard {
        fn drop(&mut self) {
            let _ = killpg(self.0, Signal::SIGKILL);
        }
    }

    fn spawn_and_kill(seed: u64, home: &Path, step: usize, lock_shim: bool) {
        let ready = home.join("ready");
        let _ = std::fs::remove_file(&ready);
        let mut cmd = Command::new(std::env::current_exe().expect("test program"));
        cmd.args([
            "--exact",
            "delivery_tests::product::crashes::sigkill::sigkill_mid_push",
        ])
        .process_group(0)
        .env(KILL_CHILD, home)
        .env("VAULTOS_TEST_CUT", step.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        let repo = home.join("checkout-Owner");
        let attrs = repo.join(".git/info/attributes");
        if lock_shim {
            let shim_dir = home.join("shim");
            std::fs::create_dir_all(&shim_dir).expect("shim dir");
            let shim = shim_dir.join("git");
            std::fs::write(
                &shim,
                r#"#!/bin/sh
set -eu
export PATH="$REAL_PATH"
cmd=$6
if [ "$cmd" = add ]; then
    exec git -c 'filter.pause.clean=: > "$KILL_READY"; exec sleep 60' "$@"
fi
exec git "$@"
"#,
            )
            .expect("write git shim");
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o700))
                .expect("chmod shim");
            std::fs::write(&attrs, "* filter=pause\n").expect("write attributes");
            let path = std::env::var_os("PATH").expect("PATH");
            let joined =
                std::env::join_paths(std::iter::once(shim_dir).chain(std::env::split_paths(&path)))
                    .expect("join PATH");
            cmd.env("PATH", joined)
                .env("REAL_PATH", path)
                .env("KILL_READY", &ready)
                .env("VAULTOS_TEST_LOCK_SHIM", "1");
        }
        let mut child = cmd.spawn().expect("spawn kill child");
        let group = GroupGuard(Pid::from_raw(child.id() as i32));
        let deadline = Instant::now() + Duration::from_secs(30);
        while !ready.exists() {
            if let Some(status) = child.try_wait().expect("poll child") {
                sim_fail(
                    seed,
                    format!(
                        "sigkill child exited early before reaching step {step} (shim={lock_shim}): {status}"
                    ),
                );
            }
            if Instant::now() >= deadline {
                sim_fail(
                    seed,
                    format!("sigkill child timed out waiting for step {step} (shim={lock_shim})"),
                );
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        if lock_shim {
            assert!(
                repo.join(".git/index.lock").is_file(),
                "VAULTOS_SIM_SEED={seed}: expected live .git/index.lock before SIGKILL"
            );
        }
        let _ = killpg(group.0, Signal::SIGKILL);
        let status = child.wait().expect("wait killed child");
        assert_eq!(
            status.signal(),
            Some(nix::libc::SIGKILL),
            "VAULTOS_SIM_SEED={seed}: expected SIGKILL"
        );
        if lock_shim {
            assert!(
                repo.join(".git/index.lock").is_file(),
                "VAULTOS_SIM_SEED={seed}: expected orphaned .git/index.lock after SIGKILL"
            );
            let _ = std::fs::remove_file(&attrs);
        }
    }

    struct UnrelatedHelpers {
        children: Vec<std::process::Child>,
    }

    impl UnrelatedHelpers {
        fn start(root: &Path) -> Self {
            let other = root.join("unrelated-git-repo");
            assert!(Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(["init", "-q", "-b", "main"])
                .arg(&other)
                .status()
                .expect("init unrelated repo")
                .success());
            let mut children = Vec::new();
            children.push(
                Command::new("git")
                    .current_dir(&other)
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .args(["cat-file", "--batch"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("start unrelated git cat-file --batch"),
            );
            if let Ok(check) = Command::new("git")
                .current_dir(&other)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(["fsmonitor--daemon", "status"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .output()
            {
                let stderr = String::from_utf8_lossy(&check.stderr);
                if !stderr.contains("not a git command") && !stderr.contains("not supported") {
                    if let Ok(mut fsmon) = Command::new("git")
                        .current_dir(&other)
                        .env("GIT_CONFIG_GLOBAL", "/dev/null")
                        .env("GIT_CONFIG_NOSYSTEM", "1")
                        .args(["fsmonitor--daemon", "run"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                    {
                        std::thread::sleep(Duration::from_millis(50));
                        if fsmon.try_wait().ok().flatten().is_none() {
                            children.push(fsmon);
                        }
                    }
                }
            }
            Self { children }
        }
    }

    impl Drop for UnrelatedHelpers {
        fn drop(&mut self) {
            for child in &mut self.children {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    #[test]
    fn sigkill_mid_push() {
        if let Some(dir) = std::env::var_os(KILL_CHILD) {
            let home = Path::new(&dir);
            assert!(home.join("simulation-only").is_file());
            let mut a = reopen(home, "Owner");
            if std::env::var_os("VAULTOS_TEST_LOCK_SHIM").is_none() {
                READY_PATH.set(Some(home.join("ready")));
                STOP.set(
                    std::env::var("VAULTOS_TEST_CUT")
                        .expect("cut")
                        .parse()
                        .expect("step"),
                );
                test_io::observe(Some(pause_at));
            }
            let _ = a.sync.push_remote(&mut a.store, None);
            panic!("SIGKILL boundary not reached");
        }
        let seed = seed();
        let mut rng = Rng::new(seed ^ 0x516b_1111);
        let root = tempfile::tempdir().expect("kill home");
        let home = root.path();
        // Keep unrelated long-lived Git processes alive before any lock is created.
        let _helpers = UnrelatedHelpers::start(home);
        std::fs::write(home.join("simulation-only"), []).expect("marker");
        let (mut a, mut b) = super::super::super::pair(home);
        a.store.create_project("Demo", HUMAN).expect("project");
        a.store
            .configure_environment("Demo", "dev", Some(false), HUMAN)
            .expect("dev env");
        write(&mut a, "Demo", "KEEP", None, "base");
        write(&mut a, "Demo", "IN_FLIGHT", None, "v0");
        write(&mut a, "Demo", "DEL_0", None, "gone0");
        a.push();
        b.pull();
        b.push();
        a.pull();

        // Trace a real push containing an edit, override and permanent deletion.
        write(&mut a, "Demo", "IN_FLIGHT", None, "v1");
        write(&mut a, "Demo", "IN_FLIGHT", Some("dev"), "dev-v1");
        a.store.delete_item("Demo", "DEL_0", HUMAN).expect("trash");
        a.store.purge_item("Demo", "DEL_0", HUMAN).expect("purge");
        test_io::observe(Some(record));
        a.push();
        test_io::observe(None);
        let steps = TRACE.take();
        let file_steps: Vec<_> = steps
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.starts_with("git-"))
            .collect();
        let git_steps: Vec<_> = steps
            .iter()
            .enumerate()
            .filter(|(_, s)| s.starts_with("git-"))
            .collect();
        assert!(!file_steps.is_empty() && !git_steps.is_empty());

        // 3 real SIGKILL trials: (1) file/journal step, (2) Git step, (3) live index.lock.
        let trials = [
            (file_steps[rng.usize(file_steps.len())].0 + 1, false),
            (git_steps[rng.usize(git_steps.len())].0 + 1, false),
            (0, true),
        ];
        for (i, (cut_step, lock_shim)) in trials.into_iter().enumerate() {
            let rev = i + 2;
            let del_key = format!("DEL_{rev}");
            let ack = format!("keep-{rev}");
            let val = format!("v{rev}");
            let dev_val = format!("dev-v{rev}");
            write(&mut a, "Demo", &del_key, None, "to-delete");
            a.push();
            b.pull();

            write(&mut a, "Demo", "KEEP", None, &ack);
            write(&mut a, "Demo", "IN_FLIGHT", None, &val);
            write(&mut a, "Demo", "IN_FLIGHT", Some("dev"), &dev_val);
            a.store.delete_item("Demo", &del_key, HUMAN).expect("trash");
            a.store.purge_item("Demo", &del_key, HUMAN).expect("purge");
            drop((a, b));

            eprintln!(
                "VAULTOS_SIM_SEED={seed} SIGKILL trial {} (cut={cut_step}, lock_shim={lock_shim})",
                i + 1
            );
            spawn_and_kill(seed, home, cut_step, lock_shim);

            a = reopen(home, "Owner");
            b = reopen(home, "Peer");
            converge(&mut [&mut a, &mut b]);
            for p in [&mut a, &mut b] {
                check(p, "Demo", "KEEP", None, &ack);
                check(p, "Demo", "IN_FLIGHT", None, &val);
                check(p, "Demo", "IN_FLIGHT", Some("dev"), &dev_val);
                assert!(
                    p.store.reveal("Demo", &del_key, HUMAN).is_err(),
                    "VAULTOS_SIM_SEED={seed}: deleted {del_key} resurrected after SIGKILL"
                );
            }
            let git_dir = home.join("checkout-Owner/.git");
            assert!(
                !git_dir.join("index.lock").exists()
                    && !git_dir.join("HEAD.lock").exists()
                    && !git_dir.join("refs/heads/main.lock").exists(),
                "VAULTOS_SIM_SEED={seed}: Git lock remained after recovery"
            );
        }
    }
}
