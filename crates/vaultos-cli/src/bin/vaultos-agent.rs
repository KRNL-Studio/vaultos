//! `vaultos-agent`: ask for enrollment, then make requests to `vaultosd` with the
//! agent token. `exec` runs locally with approved values in the environment or explicit
//! key files. `run` has the owner start an allowed command. Both mask command output.

use clap::error::ErrorKind;
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{json, Map, Value};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use vaultos_cli::project_values;
use vaultos_cli::{
    emit, enroll_live, read_stdin, remote, unsaved_token, write_token, Enroll, Fail, JobCommand,
    Result,
};
use vaultos_client::run::{RunMode, JOB_DEFAULT_SECONDS, JOB_MAX_SECONDS, RUN_SECONDS};
use vaultos_client::{enc, Client};
use vaultos_core::admin::JobQuery;
use vaultos_core::environments::Lookup;

const TOKEN_HELP: &str = "Token: VAULTOS_AGENT_TOKEN, VAULTOS_AGENT_TOKEN_FILE (mode 0600), or \
VAULTOS_AGENT=NAME for <data dir>/agents/NAME.token. VAULTOS_DATA_DIR selects a non-default \
data directory.";

#[derive(Debug, Parser)]
#[command(
    name = "vaultos-agent",
    version,
    about = "VaultOS for enrolled agents (values are never printed)",
    after_help = TOKEN_HELP
)]
struct Cli {
    #[command(flatten)]
    remote: remote::Options,
    #[command(flatten)]
    values: project_values::Options,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Format {
    Dotenv,
    Json,
    Shell,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Is VaultOS running and unlocked?
    Status,
    /// This agent's identity and grants
    Whoami,
    /// Ask the desktop to approve enrollment and save the token to a private file
    RequestEnroll(Enroll),
    /// Ask the human for temporary scopes on one project; they confirm in the app
    RequestAccess {
        #[arg(long)]
        project: String,
        /// A scope to ask for (repeatable): read, add, edit:own, edit:delegated, delete:own,
        /// inject, run or reveal
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        /// 1 to 60 (default 15)
        #[arg(long)]
        minutes: Option<u64>,
        /// What the access is for, shown to the human
        #[arg(long)]
        reason: String,
    },
    /// Check this agent's own access or key approval by ID
    RequestStatus { id: String },
    /// Approved projects
    Projects,
    /// Key names and metadata
    Keys { project: String },
    /// Find keys across approved projects
    Search {
        #[arg(required = true, num_args = 1..)]
        text: Vec<String>,
    },
    /// Run COMMAND here with approved keys via a one-use local socket (inject scope).
    /// Only --file writes a secret file. Output masks values under 4 bytes as whole tokens.
    Exec {
        project: String,
        /// Require these approved keys (comma-separated). Missing keys stop the command
        #[arg(long, value_name = "A,B")]
        keys: Option<String>,
        /// Give KEY as a 0600 file in the VaultOS secrets folder, removed on exit.
        /// Sets VAR (default KEY_FILE) to its path. Repeat for more files
        #[arg(long = "file", value_name = "KEY[=VAR]")]
        files: Vec<String>,
        /// The command and its arguments, after --
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// Write approved keys into FILE (merges by default). Use exec for environment variables
    /// or --temp for a file in the VaultOS secrets folder that expires
    Inject {
        project: String,
        #[arg(required_unless_present = "temp", conflicts_with = "temp")]
        file: Option<PathBuf>,
        /// Write to a new private file in the VaultOS secrets folder, removed after --ttl-minutes
        #[arg(long)]
        temp: bool,
        /// With --temp: remove the file after this long (1 to 60)
        #[arg(long, value_name = "MINUTES", default_value_t = 10, requires = "temp",
              value_parser = clap::value_parser!(u64).range(1..=60))]
        ttl_minutes: u64,
        /// Require these approved keys (comma-separated). Missing keys leave the file unchanged
        #[arg(long, value_name = "A,B")]
        keys: Option<String>,
        #[arg(long, value_enum, default_value = "dotenv")]
        format: Format,
        /// Replace the file instead of merging into it
        #[arg(long)]
        replace: bool,
    },
    /// Store a key; the value is read from stdin only:  printf %s "$VALUE" | vaultos-agent add PROJECT KEY
    Add {
        project: String,
        key: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        provider: Option<String>,
        /// Caught so that a value passed by mistake is refused, never echoed.
        #[arg(hide = true, num_args = 0.., allow_hyphen_values = true)]
        extra: Vec<String>,
    },
    /// Store every KEY=VALUE from an env file
    Import {
        project: String,
        env_file: PathBuf,
        #[arg(long)]
        create_project: bool,
    },
    /// Explain how sync runs (owner-only)
    Sync,
    /// Agent-created keys awaiting human approval
    Pending,
    /// Run an allowed command and print masked output (run scope, up to ten minutes).
    /// Use job start for longer work or to follow output live.
    Run {
        #[command(flatten)]
        args: RunArgs,
        /// Stop the command after this long
        #[arg(long, value_name = "SECONDS", default_value_t = RUN_SECONDS,
              value_parser = clap::value_parser!(u64).range(1..=RUN_SECONDS))]
        timeout_seconds: u64,
    },
    /// Start or manage this agent's supervised commands (run scope)
    #[command(subcommand)]
    Job(AgentJob),
}

#[derive(Debug, Subcommand)]
enum AgentJob {
    /// Start an allowed command here and return its jobId immediately
    Start {
        #[command(flatten)]
        args: RunArgs,
        /// Maximum lifetime, up to 24 hours
        #[arg(long, value_name = "SECONDS", default_value_t = JOB_DEFAULT_SECONDS,
              value_parser = clap::value_parser!(u64).range(1..=JOB_MAX_SECONDS))]
        timeout_seconds: u64,
    },
    #[command(flatten)]
    Manage(JobCommand),
}

#[derive(Debug, clap::Args)]
struct RunArgs {
    project: String,
    /// Require these approved keys (comma-separated). The owner withholds values under 4 bytes
    #[arg(long, value_name = "A,B")]
    keys: Option<String>,
    /// The command and its arguments, after --
    #[arg(last = true, required = true, value_name = "COMMAND")]
    command: Vec<String>,
}

impl RunArgs {
    fn submit(
        self,
        client: &Client,
        mode: RunMode,
        timeout_seconds: u64,
        lookup: &Lookup,
    ) -> Result<Value> {
        let mut body = Map::from_iter([
            ("project".into(), json!(self.project)),
            ("command".into(), json!(self.command)),
            ("cwd".into(), json!(absolute(std::path::Path::new("."))?)),
            ("keys".into(), json!(self.keys.as_deref().map(split_keys))),
            ("timeout_seconds".into(), json!(timeout_seconds)),
        ]);
        if let Some(name) = &lookup.environment {
            body.insert("environment".into(), json!(name));
            body.insert("strict".into(), json!(lookup.strict));
        }
        Ok(client.run_command(mode, body)?)
    }
}

/// `path.resolve`: relative to the working directory, with `.` and `..` resolved.
fn absolute(p: &std::path::Path) -> Result<String> {
    let cwd =
        std::env::current_dir().map_err(|_| Fail::new("cannot read the working directory"))?;
    Ok(vaultos_core::agents::resolve_lexically(&cwd.join(p))
        .to_string_lossy()
        .into_owned())
}

fn split_keys(k: &str) -> Vec<String> {
    k.split(',')
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_owned)
        .collect()
}

fn run(
    command: Command,
    client: &Client,
    options: &remote::Options,
    values: project_values::Options,
) -> Result<()> {
    options.validate()?;
    let wait = if options.remote {
        if !matches!(
            command,
            Command::RequestEnroll(_)
                | Command::RequestAccess { .. }
                | Command::Add { .. }
                | Command::Import { .. }
        ) {
            return Err(Fail::usage(
                "Use --remote with request-enroll, request-access, add or import",
            ));
        }
        options.prepare(Some(client))?
    } else {
        None
    };
    let reading = matches!(
        command,
        Command::Keys { .. }
            | Command::Search { .. }
            | Command::Projects
            | Command::Exec { .. }
            | Command::Inject { .. }
            | Command::Run { .. }
            | Command::Job(AgentJob::Start { .. })
            | Command::Pending
    );
    let supported = reading || matches!(command, Command::Add { .. } | Command::Import { .. });
    let lookup = values.checked(supported, reading)?;
    lookup.validate()?;
    let selection = (!lookup.is_normal()).then(|| json!(lookup));
    let get = |route: &str| {
        client
            .request("GET", route, selection.as_ref())
            .map_err(Fail::from)
    };
    match command {
        Command::Status => emit(&client.status()),
        Command::Whoami => emit(&get("/whoami")?),
        Command::RequestEnroll(enroll) => {
            let (request, file) = enroll.prepare(client.data_dir())?;
            if let Some(wait) = wait {
                let reply = wait.command(&vaultos_core::admin::Admin::Enroll(request), None)?
                    .ok_or_else(|| Fail::new("Enrollment request was canceled"))?;
                let (token, mut summary) = Client::take_enrollment(reply)?;
                write_token(&file, &token).map_err(unsaved_token)?;
                summary["tokenFile"] = json!(file);
                return emit(&summary);
            }
            enroll_live(client, &request, &file)
        }
        Command::RequestAccess {
            project,
            scopes,
            minutes,
            reason,
        } => {
            let body = json!({ "project": project, "scopes": scopes, "minutes": minutes, "reason": reason });
            if let Some(wait) = wait {
                return emit(&wait.access(&body)?);
            }
            emit(&client.request("POST", "/access/request", Some(&body))?)
        }
        Command::RequestStatus { id } => remote::agent_status(client, &id),
        Command::Projects => emit(&get("/projects")?),
        Command::Keys { project } => emit(&get(&format!("/projects/{}/secrets", enc(&project)))?),
        Command::Search { text } => emit(&get(&format!("/search?q={}", enc(&text.join(" "))))?),
        Command::Pending => emit(&get("/pending")?),
        Command::Exec {
            project,
            keys,
            files,
            command,
        } => vaultos_cli::exec::run(client, &project, keys.as_deref(), &files, command, &lookup),
        Command::Inject {
            project,
            file,
            temp,
            ttl_minutes,
            keys,
            format,
            replace,
        } => {
            let keys = keys.map(|k| split_keys(&k));
            let format = match format {
                Format::Dotenv => "dotenv",
                Format::Json => "json",
                Format::Shell => "shell",
            };
            let mut body = json!({
                "project": project,
                "format": format,
                "merge": !replace,
                "keys": keys,
            });
            match file {
                Some(file) if !temp => body["target_path"] = json!(absolute(&file)?),
                _ => {
                    body["temporary"] = json!(true);
                    body["ttl_seconds"] = json!(ttl_minutes * 60);
                }
            }
            project_values::add_selection(&mut body, &lookup);
            let r = client.request("POST", "/inject", Some(&body))?;
            let mut out = Map::new();
            out.insert("project".into(), r["project"].clone());
            out.insert("file".into(), r["target"].clone());
            out.insert("format".into(), r["format"].clone());
            out.insert("wrote".into(), r["count"].clone());
            for field in ["origins", "skipped"] {
                if let Some(entries) = r.get(field) { out.insert(field.into(), entries.clone()); }
            }
            if temp {
                out.insert("deleteAfterSeconds".into(), r["deleteAfterSeconds"].clone());
            }
            if r["heldForApproval"].as_array().is_some_and(|h| !h.is_empty()) {
                out.insert("heldForApproval".into(), r["heldForApproval"].clone());
            }
            emit(&out)
        }
        Command::Add {
            project,
            key,
            note,
            provider,
            extra,
        } => {
            let usage = "pipe the value on stdin, e.g. printf %s \"$VALUE\" | vaultos-agent add PROJECT KEY";
            if !extra.is_empty() {
                return Err(Fail::usage(
                    "The value is read from stdin only; never pass it as an argument",
                ));
            }
            if std::io::stdin().is_terminal() {
                return Err(Fail::usage(usage));
            }
            let mut value = read_stdin(65536, "Value is too large")?;
            if value.ends_with('\n') {
                value.pop();
                if value.ends_with('\r') {
                    value.pop();
                }
            }
            if value.is_empty() {
                return Err(Fail::usage("No value was received on stdin"));
            }
            let mut body = Map::new();
            body.insert("key".into(), json!(key));
            body.insert("value".into(), json!(value.as_str()));
            if let Some(n) = note {
                body.insert("note".into(), json!(n));
            }
            if let Some(p) = provider {
                body.insert("provider".into(), json!(p));
            }
            let mut body = Value::Object(body);
            project_values::add_selection(&mut body, &lookup);
            let route = format!("/projects/{}/secrets", enc(&project));
            let wait = wait.map(remote::Wait::arm).transpose()?;
            let r = if wait.is_some() {
                client.request_within("POST", &route, Some(&body), remote::STATUS_TIMEOUT)
            } else {
                client.request("POST", &route, Some(&body))
            };
            if let Some(Value::String(v)) = body.get_mut("value") {
                zeroize::Zeroize::zeroize(v);
            }
            let r = r?;
            let mut out = json!({
                "project": project,
                "stored": r["key"],
                "owner": r["owner"],
                "injectApproved": r["injectApproved"],
            });
            project_values::add_selection(&mut out, &lookup);
            if let Some(approval) = r.get("approval") {
                out["approval"] = approval.clone();
            }
            match wait {
                Some(wait) => emit(&wait.keys(out)?),
                None => emit(&out),
            }
        }
        Command::Import {
            project,
            env_file,
            create_project,
        } => {
            let mut body = json!({ "project": project, "env_path": absolute(&env_file)? });
            if create_project {
                body["createProject"] = json!(true);
            }
            project_values::add_selection(&mut body, &lookup);
            let wait = wait.map(remote::Wait::arm).transpose()?;
            let result = if wait.is_some() {
                client.request_within("POST", "/import", Some(&body), remote::STATUS_TIMEOUT)?
            } else {
                client.request("POST", "/import", Some(&body))?
            };
            match wait {
                Some(wait) => emit(&wait.keys(result)?),
                None => emit(&result),
            }
        }
        Command::Job(AgentJob::Start { args, timeout_seconds }) =>
            emit(&args.submit(client, RunMode::Job, timeout_seconds, &lookup)?),
        Command::Job(AgentJob::Manage(command)) =>
            emit(&client.request("POST", "/jobs", Some(&json!(JobQuery::from(command))))?),
        Command::Run { args, timeout_seconds } => {
            use std::io::Write;
            let r = args.submit(client, RunMode::Once, timeout_seconds, &lookup)?;
            project_values::report_reply(&r)?;
            if let Some(held) = r["heldForApproval"].as_array().filter(|h| !h.is_empty()) {
                let names: Vec<&str> = held.iter().filter_map(Value::as_str).collect();
                eprintln!("vaultos-agent: left out keys awaiting approval: {}", names.join(", "));
            }
            if let Some(short) = r["tooShortToMask"].as_array().filter(|h| !h.is_empty()) {
                let names: Vec<&str> = short.iter().filter_map(Value::as_str).collect();
                eprintln!(
                    "vaultos-agent: owner withheld keys under 4 bytes: {}",
                    names.join(", ")
                );
            }
            let text = |k: &str| r[k].as_str().unwrap_or_default().as_bytes().to_vec();
            let _ = std::io::stdout().write_all(&text("stdout"));
            let _ = std::io::stderr().write_all(&text("stderr"));
            if r["truncated"] == json!(true) {
                eprintln!("vaultos-agent: output past 64 KB per stream was left out");
            }
            if r["timedOut"] == json!(true) {
                eprintln!("vaultos-agent: the command was stopped after {timeout_seconds} seconds");
                return Err(Fail::quiet(124));
            }
            match r["exitCode"].as_i64() {
                Some(0) => Ok(()),
                Some(c) => Err(Fail::quiet(u8::try_from(c).unwrap_or(1))),
                None => Err(Fail::quiet(1)),
            }
        }
        Command::Sync => match client.request("POST", "/sync", None) {
            Ok(r) => emit(&r),
            Err(e) if e.status == Some(404) => Err(Fail::new(
                "This VaultOS owner has no sync route. Ask the human to run `vaultos sync push` or `vaultos sync pull`.",
            )),
            Err(e) if e.status == Some(403) => Err(Fail::new(
                "Sync is an owner action, not an agent permission. Autosync runs in the owner when enabled; a human can run `vaultos sync now`.",
            )),
            Err(e) => Err(e.into()),
        },
    }
}

fn main() -> ExitCode {
    vaultos_core::hardening::harden_process();
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
            let _ = e.print();
            return ExitCode::SUCCESS;
        }
        // An unexpected argument may be a value typed in the wrong place; do not echo it.
        Err(e) if e.kind() == ErrorKind::UnknownArgument => {
            eprintln!("vaultos-agent: unexpected argument (not shown); run vaultos-agent help");
            return ExitCode::from(2);
        }
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(2);
        }
    };
    let data_dir = match vaultos_core::paths::default_data_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("vaultos-agent: {e}");
            return ExitCode::from(2);
        }
    };
    let client = if matches!(cli.command, Command::RequestEnroll(_)) {
        Client::with_token(data_dir, None)
    } else {
        Client::from_env(data_dir)
    };
    let client = if cli.remote.remote {
        client.with_busy_wait(std::time::Duration::ZERO)
    } else {
        client
    };
    match run(cli.command, &client, &cli.remote, cli.values) {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            if cli.remote.remote {
                remote::error(&f);
            } else if !f.message.is_empty() {
                eprintln!("vaultos-agent: {}", f.message);
            }
            ExitCode::from(f.code)
        }
    }
}
