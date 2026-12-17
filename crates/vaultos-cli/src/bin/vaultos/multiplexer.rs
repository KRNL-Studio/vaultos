//! Check the terminal's local process ancestry too. A shell or launcher may
//! clear TMUX/STY/ZELLIJ or replace TERM. An SSH client's ancestors are remote.
use nix::libc;

pub(super) fn detected() -> bool {
    ["TMUX", "STY", "ZELLIJ", "ZELLIJ_SESSION_NAME"]
        .iter()
        .any(|name| std::env::var_os(name).is_some())
        || std::env::var("TERM").is_ok_and(|term| {
            ["screen", "tmux", "zellij"]
                .iter()
                .any(|name| term.starts_with(name))
        })
        || ancestor()
}

fn ancestor() -> bool {
    // Check the session leader's parent too: that is normally the server
    // which created this pty. Stop there to avoid attributing a different
    // controlling terminal (for example a parent test runner) to this one.
    // SAFETY: getsid(0), getpid and getppid have no pointer arguments.
    let (sid, mut pid, mut outside) = unsafe {
        let sid = libc::getsid(0);
        (sid, libc::getppid(), libc::getpid() == sid)
    };
    for _ in 0..64 {
        if pid <= 1 {
            break;
        }
        let Some((parent, name)) = process(pid) else {
            break;
        };
        let name = name.to_ascii_lowercase();
        if matches!(name.as_str(), "tmux" | "screen" | "zellij")
            || name.starts_with("tmux: ")
            || name.starts_with("zellij-")
        {
            return true;
        }
        if outside || name.starts_with("sshd") {
            break;
        }
        outside = pid == sid;
        pid = parent;
    }
    false
}

#[cfg(target_os = "linux")]
fn process(pid: libc::pid_t) -> Option<(libc::pid_t, String)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The comm field can contain spaces and parentheses.
    let (head, rest) = stat.rsplit_once(')')?;
    let (_, name) = head.split_once('(')?;
    let parent = rest.split_ascii_whitespace().nth(1)?.parse().ok()?;
    Some((parent, name.to_owned()))
}

#[cfg(target_os = "macos")]
fn process(pid: libc::pid_t) -> Option<(libc::pid_t, String)> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let len = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: PROC_PIDTBSDINFO writes a proc_bsdinfo to the supplied buffer.
    // Require a complete record and bound the name by the fixed-size field.
    let info = unsafe {
        if libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            len,
        ) != len
        {
            return None;
        }
        info.assume_init()
    };
    let name = if info.pbi_name[0] != 0 {
        &info.pbi_name[..]
    } else {
        &info.pbi_comm[..]
    };
    let name = name
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8 as char)
        .collect();
    Some((info.pbi_ppid as libc::pid_t, name))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process(_: libc::pid_t) -> Option<(libc::pid_t, String)> {
    None
}
