//! Both ends use the same command. A joining machine verifies its sponsor
//! and submits a public request. Only an enrolled owner gets the role and
//! project choices. Each chosen restriction must arrive before admission.

use super::*;
use confirmation::Confirm;
use std::io::{BufRead, Read};
use vaultos_sync::Sync;

#[derive(Debug, clap::Args)]
pub(super) struct Pair {
    /// Pending device id (or an existing owner's id when joining)
    id: Option<String>,
    /// Set up a new device with this private repository address
    #[arg(long)]
    repo: Option<String>,
    /// Public label to use during setup
    #[arg(long)]
    label: Option<String>,
    /// Role to grant the new device, on the approving owner
    #[arg(long, value_parser = role, value_name = "owner|agent-server")]
    role: Option<Role>,
    /// Pairing code read from the other device over a trusted channel
    #[arg(long)]
    code: Option<String>,
    /// Limit this currently open project to current owners before pairing (repeatable)
    #[arg(long, value_name = "PROJECT", conflicts_with = "skip_restrictions")]
    restrict: Vec<String>,
    /// Leave the existing project device lists unchanged
    #[arg(long)]
    skip_restrictions: bool,
    /// Never prompt for pairing choices. Omitted restrictions mean no changes
    #[arg(long)]
    non_interactive: bool,
}

pub(super) fn role(value: &str) -> std::result::Result<Role, String> {
    match value {
        "owner" => Ok(Role::Owner),
        "agent-server" => Ok(Role::AgentServer),
        _ => Err("Choose owner or agent-server".into()),
    }
}

fn line() -> Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::with_capacity(8193));
    let n = std::io::stdin()
        .lock()
        .take(8193)
        .read_line(&mut line)
        .map_err(|_| Fail::new("Cannot read pairing input"))?;
    if n == 0 || n > 8192 {
        return Err(Fail::new("Pairing input ended or was too long"));
    }
    Ok(line)
}

pub(super) fn password_line() -> Result<SecretString> {
    let line = line()?;
    let text = line.trim_end_matches(['\r', '\n']);
    if text.is_empty() {
        return Err(Fail::new("Expected the password on the first line"));
    }
    Ok(SecretString::new(text))
}

pub(super) fn ask(prompt: &str) -> Result<String> {
    if std::io::stdin().is_terminal() {
        return session::choice(&format!("{prompt} "));
    }
    eprint!("{prompt} ");
    std::io::stderr()
        .flush()
        .map_err(|_| Fail::new("Cannot display prompt"))?;
    Ok(line()?.trim().to_owned())
}

pub(super) fn required(
    value: Option<String>,
    interactive: bool,
    prompt: &str,
    flag: &str,
) -> Result<String> {
    match value {
        Some(s) => Ok(s),
        None if interactive => ask(prompt),
        None => Err(Fail::usage(format!(
            "Supply {flag} for non-interactive pairing"
        ))),
    }
}

fn choose_device(args: &Pair, waiting: &Value) -> Result<String> {
    let candidates = waiting["pending"]
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            Fail::new("No pending device. Run vaultos sync pair on the joining device first")
        })?;
    if let Some(id) = &args.id {
        if candidates.iter().any(|p| p["id"] == *id) {
            return Ok(id.clone());
        }
        return Err(Fail::new("That device is not waiting for approval"));
    }
    if candidates.len() == 1 {
        return Ok(candidates[0]["id"].as_str().unwrap_or_default().to_owned());
    }
    if args.non_interactive {
        return Err(Fail::usage(
            "More than one device is waiting. Specify its device id",
        ));
    }
    for (n, p) in candidates.iter().enumerate() {
        eprintln!(
            "  {}. {} ({})",
            n + 1,
            visible::json(&p["label"].to_string()),
            visible::json(&p["id"].to_string())
        );
    }
    let i = number(
        &ask("Choose the number of the other device")?,
        candidates.len(),
    )?;
    Ok(candidates[i]["id"].as_str().unwrap_or_default().to_owned())
}

fn number(text: &str, len: usize) -> Result<usize> {
    text.trim()
        .parse::<usize>()
        .ok()
        .and_then(|i| i.checked_sub(1))
        .filter(|i| *i < len)
        .ok_or_else(|| Fail::usage("Choose a number from the list"))
}

fn review(
    sync: &Sync,
    store: &mut Store,
    args: &Pair,
    id: &str,
    code: &str,
    password: Option<&SecretString>,
) -> Result<Value> {
    // Fetch and merge first, so a project created on another device is
    // included in the review. Conflicts and verification failures stop here.
    sync.pull_remote(store, false)?;
    let projects = sync.scope_list(store)?;
    let open: Vec<_> = projects["projects"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["devices"] == "all")
        .collect();
    let mut selected = Vec::new();
    if !args.non_interactive {
        eprintln!("This agent server will receive these projects, plus new projects by default.");
        for (i, p) in open.iter().enumerate() {
            let label = p["project"]
                .as_str()
                .or_else(|| p["tag"].as_str())
                .unwrap_or_default();
            let suggestion = if matches!(
                label.to_ascii_lowercase().as_str(),
                "logins" | "personal" | "private"
            ) {
                " (consider keeping private)"
            } else {
                ""
            };
            eprintln!(
                "  {}. {}{suggestion}",
                i + 1,
                visible::json(&json!(label).to_string())
            );
        }
        if open.is_empty() {
            eprintln!("  No current projects.");
        } else if args.restrict.is_empty() && !args.skip_restrictions {
            let answer = ask("Limit private projects to current owners. Enter numbers separated by commas, or press Enter to skip.")?;
            if !answer.is_empty() {
                for choice in answer.split(',') {
                    selected.push(open[number(choice, open.len())?]["tag"].clone());
                }
            }
        }
    }
    for name in &args.restrict {
        let info = sync.scope_show(store, name)?;
        if !open.iter().any(|p| p["tag"] == info["tag"]) {
            return Err(Fail::usage(
                "Only an all-devices project can be restricted during pairing",
            ));
        }
        selected.push(info["tag"].clone());
    }
    let tags: Vec<_> = selected
        .iter()
        .map(|t| {
            t.as_str()
                .map(str::to_owned)
                .ok_or_else(|| Fail::new("Invalid project tag"))
        })
        .collect::<Result<_>>()?;
    let reviewed: Vec<_> = open
        .iter()
        .filter_map(|p| p["tag"].as_str().map(str::to_owned))
        .collect();
    if let Some(password) = password {
        let shared: Vec<_> = open
            .iter()
            .filter(|p| !selected.contains(&p["tag"]))
            .collect();
        Confirm::Password(password).change(&json!({
            "addDevice": id, "role": Role::AgentServer, "sharedProjects": shared,
            "futureProjects": "Shared unless restricted by an owner",
        }))?;
    }
    Ok(sync.pair_server(store, id, code, &reviewed, &tags)?)
}

pub(super) fn run(
    sync: &Sync,
    store: &mut Store,
    args: Pair,
    password: Option<&SecretString>,
) -> Result<Value> {
    run_inner(sync, store, args, PairMode::Standard(password))
}

enum PairMode<'a> {
    Standard(Option<&'a SecretString>),
    #[cfg(target_os = "linux")]
    Server {
        guided: bool,
    },
}

/// Join only. Role and project review belong to the existing owner.
#[cfg(target_os = "linux")]
pub(super) fn server(
    sync: &Sync,
    store: &mut Store,
    id: Option<String>,
    code: Option<String>,
    guided: bool,
) -> Result<Value> {
    if store.sync_keys()?.is_none() {
        return Err(Fail::new("Join an existing sync group before pairing"));
    }
    let args = Pair {
        id,
        code,
        repo: None,
        label: None,
        role: None,
        restrict: Vec::new(),
        skip_restrictions: false,
        non_interactive: true,
    };
    run_inner(sync, store, args, PairMode::Server { guided })
}

fn run_inner(sync: &Sync, store: &mut Store, mut args: Pair, mode: PairMode<'_>) -> Result<Value> {
    let (server, guided, password) = match mode {
        PairMode::Standard(password) => (false, false, password),
        #[cfg(target_os = "linux")]
        PairMode::Server { guided } => (true, guided, None),
    };
    let interactive = !args.non_interactive;
    if store.sync_keys()?.is_none() {
        if args.role.is_some() || !args.restrict.is_empty() || args.skip_restrictions {
            return Err(Fail::usage(
                "Choose the role and restrictions on the approving owner device",
            ));
        }
        let url = required(
            args.repo.take(),
            interactive,
            "Private Git repository address",
            "--repo",
        )?;
        let label = required(
            args.label.take(),
            interactive,
            "Name of this device",
            "--label",
        )?;
        let setup = sync.prepare_pairing(
            store,
            &url,
            &label,
            args.id.is_some() || args.code.is_some(),
        )?;
        store.audit("sync_init", &label, HUMAN)?;
        if setup["joined"] != true {
            let mut out = sync.push_remote(store, None)?;
            out["identity"] = setup["identity"].clone();
            if interactive && out["delivered"] == true {
                eprintln!("This is the first owner device. Run vaultos sync pair on the next device and enter this owner's code there.");
            }
            return Ok(out);
        }
    } else if args.repo.is_some() || args.label.is_some() {
        return Err(Fail::usage("Already set up. Omit --repo and --label"));
    }
    if sync.git.is_repo() {
        sync.fetch()?;
    }
    let waiting = sync.pending(store)?;
    if server {
        if waiting["joining"] != true && waiting["awaitingApproval"] != true {
            if sync.git.is_repo() {
                sync.prepare_ff(store)?;
            }
            return Ok(json!({"identity": sync.identity(store)?}));
        }
        sync.resume_request(store)?;
        if guided && args.id.is_none() && waiting["joining"] == true {
            if let Some(code) = args.code.as_deref() {
                args.id = Sync::sponsor_for_code(&waiting, code);
            }
        }
    }
    if waiting["awaitingApproval"] == true {
        let mut out = sync.push_remote(store, None)?;
        out["identity"] = sync.identity(store)?;
        return Ok(out);
    }
    let joining = waiting["joining"] == true;
    let me = sync.identity(store)?;
    if !joining && (server || me["role"] != "owner") {
        return Err(Fail::new("Only an owner device can approve a pairing"));
    }
    if interactive {
        eprintln!(
            "This device is {}. Its pairing code is {}.",
            visible::json(&me["label"].to_string()),
            visible::json(&me["code"].to_string())
        );
    }
    let id = choose_device(&args, &waiting)?;
    if interactive {
        let peer = waiting["pending"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|p| p["id"] == id)
            .ok_or_else(|| Fail::new("Device no longer waiting"))?;
        eprintln!(
            "Verify {} ({}) directly on the other device.",
            visible::json(&peer["label"].to_string()),
            visible::text(&id)
        );
    }
    let grant = if joining {
        if args.role.is_some() || !args.restrict.is_empty() || args.skip_restrictions {
            return Err(Fail::usage(
                "Choose the role and restrictions on the approving owner device",
            ));
        }
        Role::Owner
    } else if let Some(role) = args.role {
        role
    } else if interactive {
        match ask("Grant owner access [o] or pair an agent server [a, default]?")?.as_str() {
            "o" | "owner" => Role::Owner,
            "a" | "agent-server" | "" => Role::AgentServer,
            _ => return Err(Fail::usage("Choose o or a")),
        }
    } else {
        return Err(Fail::usage("Supply --role owner or --role agent-server"));
    };
    let code = required(
        args.code.take(),
        interactive,
        "Enter the pairing code displayed on that device",
        "--code",
    )?;
    let approval = if joining {
        if let Some(password) = password {
            Confirm::Password(password)
                .change(&json!({"trustOwner": id, "joinGroup": me["group"]}))?;
        }
        sync.approve_role(store, &id, &code, grant)?
    } else {
        sync.verify_request(store, &id, &code)?;
        if grant == Role::AgentServer {
            review(sync, store, &args, &id, &code, password)?
        } else if !args.restrict.is_empty() || args.skip_restrictions {
            return Err(Fail::usage("Project review is for a new agent server"));
        } else {
            sync.pull_remote(store, false)?;
            if let Some(password) = password {
                Confirm::Password(password).change(&json!({"addDevice": id, "role": grant}))?;
            }
            sync.approve_role(store, &id, &code, grant)?
        }
    };
    let mut out = sync.push_remote(store, None)?;
    let discarded = out["discarded"] == true || out["code"] == "REMOTE_CHANGED";
    out["approval"] = approval;
    out["approval"]["delivered"] = out["delivered"].clone();
    out["approval"]["pending"] = json!(joining || (out["delivered"] != true && !discarded));
    out["approval"]["discarded"] = json!(discarded);
    if joining {
        out["identity"] = me;
        if interactive && !server {
            eprintln!("Run vaultos sync pair on the owner, compare this device's code, then run vaultos sync pull here.");
        }
    }
    Ok(out)
}
