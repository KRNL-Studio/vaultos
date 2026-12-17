//! Kill a real push, including Git itself while it holds the index or ref locks.
//! Each trial has two independent vaults and its own local bare remote.
use super::*;
use nix::sys::signal::{killpg, Signal};
use nix::unistd::Pid;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::time::{Duration, Instant};

const STOPS: &[&str] = &[
    "before-add",
    "index",
    "add",
    "hash-object",
    "ls-files",
    "diff",
    "before-commit",
    "refs",
    "commit",
    "rev-parse",
    "heartbeat",
];

// The shim runs the real command with the original PATH. At a command boundary
// it blocks before returning control to the CLI. Inside add, a test-only clean
// filter pauses Git with its real index.lock open. The reference-transaction
// hook does the same after Git has acquired the locks for the commit.
const SHIM: &str = r#"#!/bin/sh
set -eu
export PATH="$REAL_PATH"
stop() { : > "$HOME/reached"; exec sleep 60; }
# VaultOS passes --literal-pathspecs -c core.hooksPath=/dev/null -C <repo>.
cmd=$6
if [ "$cmd" = add ]; then
    if [ -e "$HOME/adding" ]; then cmd=heartbeat; fi
    : > "$HOME/adding"
fi
if [ ! -e "$HOME/adding" ]; then exec git "$@"; fi
if [ "$STOP" = "before-$cmd" ]; then stop; fi
if [ "$STOP" = index ] && [ "$cmd" = add ]; then
    exec git -c 'filter.pause.clean=: > "$HOME/reached"; exec sleep 60' "$@"
fi
if [ "$STOP" = refs ] && [ "$cmd" = commit ]; then
    repo=$5
    shift 5
    exec git --literal-pathspecs -C "$repo" -c core.hooksPath="$HOME/hooks" "$@"
fi
git "$@"
if [ "$STOP" = "$cmd" ]; then stop; fi
"#;

fn executable(path: &Path, body: &str) {
    fs::write(path, body).expect("write helper");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("permit helper");
}

// Only signal the dedicated process group created below, even on an assertion failure.
struct PushGroup(Pid);
impl Drop for PushGroup {
    fn drop(&mut self) {
        let _ = killpg(self.0, Signal::SIGKILL);
    }
}

fn interrupt(a: &Device, args: &[&str], stop: &str, keep_git_alive: bool) {
    executable(&a.home.join("git"), SHIM);
    if stop == "index" {
        fs::write(a.repo.join(".git/info/attributes"), "* filter=pause\n").expect("attributes");
    }
    if stop == "refs" {
        fs::create_dir(a.home.join("hooks")).expect("hook directory");
        executable(
            &a.home.join("hooks/reference-transaction"),
            "#!/bin/sh\nif [ \"$1\" = prepared ]; then : > \"$HOME/reached\"; exec sleep 60; fi\n",
        );
    }
    let path = std::env::var_os("PATH").expect("PATH");
    let shim = std::iter::once(a.home.clone()).chain(std::env::split_paths(&path));
    let mut child = a
        .command()
        .process_group(0)
        .env("PATH", std::env::join_paths(shim).expect("helper path"))
        .env("REAL_PATH", path)
        .env("STOP", stop)
        .args(["--password-stdin", "sync"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start push");
    let group = PushGroup(Pid::from_raw(child.id() as i32));
    writeln!(child.stdin.take().expect("input"), "{PASSWORD}").expect("unlock");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !a.home.join("reached").exists() {
        assert!(
            child.try_wait().expect("status").is_none() && Instant::now() < deadline,
            "did not reach {stop}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let git = if args[0] == "scope" {
        fs::read_dir(a.repo.join(".git/worktrees"))
            .expect("staging")
            .next()
            .expect("worktree")
            .expect("entry")
            .path()
    } else {
        a.repo.join(".git")
    };
    let lock = git.join("index.lock");
    if stop == "index" {
        assert!(lock.is_file());
    }
    if stop == "refs" {
        assert!(git.join("HEAD.lock").is_file() || git.join("refs/heads/main.lock").is_file());
    }
    child.kill().expect("kill CLI");
    assert_eq!(
        child.wait().expect("CLI status").signal(),
        Some(libc::SIGKILL)
    );
    if keep_git_alive {
        let inode = lock.metadata().expect("live index lock").ino();
        let manifest = a.repo.join(format!("manifests/{}.json", a.id));
        let signed = fs::read(&manifest).expect("snapshot");
        let busy = a.run(&["sync", "push"], "");
        assert!(!busy.status.success());
        assert!([busy.stdout, busy.stderr]
            .iter()
            .any(|text| String::from_utf8_lossy(text).contains("Git may still be updating")));
        assert_eq!(lock.metadata().expect("still locked").ino(), inode);
        assert!(fs::read(manifest).expect("preserved snapshot") == signed);
    }
    drop(group);
    if stop == "index" {
        assert!(lock.is_file(), "expected to reproduce an orphaned lock");
        fs::remove_file(a.repo.join(".git/info/attributes")).expect("remove test filter");
    }
}

#[derive(Debug, Clone, Copy)]
enum Change {
    Edit,
    Delete,
    Move,
    Rotation,
    PrivateRotation,
}

fn trial(change: Change, stop: &str, live: bool) {
    let root = group();
    let a = Device::join(root.path(), "Laptop", "owner", &[]);
    let b = Device::join(root.path(), "Office", "owner", &[&a]);
    let restrict = ["scope", "set", "Work", "--devices", "Laptop"];
    a.put("Work", "KEY", "synthetic-base");
    if matches!(change, Change::Rotation) {
        a.sync(&restrict);
    }
    a.push();
    b.pull();
    match change {
        Change::Edit => a.put("Work", "KEY", "synthetic-edit"),
        Change::Delete => {
            let mut store = a.store();
            store.delete_item("Work", "KEY", "human").expect("trash");
            store.purge_item("Work", "KEY", "human").expect("purge");
        }
        Change::Move => {
            let mut store = a.store();
            store.create_project("Other", "human").expect("project");
            store
                .move_item("Work", "KEY", "Other", "human")
                .expect("move");
        }
        Change::Rotation => {
            // Office cannot decrypt the record yet. The next ordinary laptop
            // push must finish re-encrypting it for the expanded audience.
            let scope = a.sync(&["scope", "show", "Work"]);
            let tag = scope["tag"].as_str().expect("tag");
            assert_eq!(
                b.sync(&["scope", "set", tag, "--devices", "all"])["pendingRotation"],
                1
            );
            a.pull();
        }
        Change::PrivateRotation => {}
    }
    let args: &[&str] = if matches!(change, Change::PrivateRotation) {
        &restrict
    } else {
        &["push"]
    };
    interrupt(&a, args, stop, live);
    a.push();
    b.pull();
    let absent = || assert!(!b.run(&["read", "vault://Work/KEY"], "").status.success());
    match change {
        Change::Edit => b.read("Work", "KEY", "synthetic-edit"),
        Change::Delete => absent(),
        Change::Move => {
            absent();
            b.read("Other", "KEY", "synthetic-base");
        }
        Change::Rotation => {
            b.read("Work", "KEY", "synthetic-base");
            assert_eq!(a.sync(&["scope", "show", "Work"])["pendingRotation"], 0);
        }
        Change::PrivateRotation => {
            let files = fs::read_dir(b.repo.join("records"))
                .expect("ciphertext")
                .map(|entry| entry.expect("file").path())
                .collect::<Vec<_>>();
            assert_eq!(files.len(), 1);
            assert_eq!(b.decryptable(&files), 0);
            a.read("Work", "KEY", "synthetic-base");
        }
    }
    assert!(!a.repo.join(".git/index.lock").exists());
    assert!(!a.repo.join(".git/HEAD.lock").exists());
    assert!(!a.repo.join(".git/refs/heads/main.lock").exists());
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

fn exercise(change: Change) {
    let unrelated = tempfile::tempdir().expect("unrelated git dir");
    let _helpers = UnrelatedHelpers::start(unrelated.path());
    for stop in STOPS {
        eprintln!("interrupting {change:?} at {stop}");
        trial(change, stop, false);
    }
}

#[test]
fn edit() {
    exercise(Change::Edit);
}
#[test]
fn deletion() {
    exercise(Change::Delete);
}
#[test]
fn project_move() {
    exercise(Change::Move);
}
#[test]
fn rotation() {
    exercise(Change::Rotation);
}
#[test]
fn private_rotation() {
    exercise(Change::PrivateRotation);
}
#[test]
fn live_index_lock_survives_cli_death() {
    let unrelated = tempfile::tempdir().expect("unrelated git dir");
    let _helpers = UnrelatedHelpers::start(unrelated.path());
    trial(Change::Edit, "index", true);
    trial(Change::PrivateRotation, "index", true);
}
