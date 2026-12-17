//! An interactive admin session or one bounded batch, entirely in this process.
//! The same clap grammar is used for each line. No subshell, history or replay.

#[path = "batch.rs"]
mod batch;
#[path = "terminal.rs"]
mod terminal;
pub(super) use terminal::{choice, input, secret, value};

use super::*;
use admin::{Mode, Plan};
use authorization::Authorized;
use clap::CommandFactory;

const HELP: &str = "\
Admin commands (use help COMMAND for options):
  projects, project show|create|rename|delete, keys, show
  add, edit, remove, import
  agents list|enroll|grant|revoke, connect, requests, approve, deny
  pending [list|approve|decline], approver set|clear|status, job list|status|logs|stop
Quote names with spaces. Enter values only at the hidden Value prompt.
No command history is saved. Type exit or press Ctrl-D to finish.";

#[derive(Debug, clap::Args)]
pub(super) struct Options {
    /// End a prompt after this many idle seconds, including during review or value input
    #[arg(long, alias = "idle-timeout-seconds", value_name = "SECONDS", default_value_t = 600,
        value_parser = clap::value_parser!(u64).range(1..=86400), conflicts_with = "batch")]
    idle_timeout: u64,
    /// Review and run a file of admin commands. One command per line.
    /// Quote names with spaces. Enter values at hidden prompts. With
    /// --password-stdin, specify --value-stdin for add/edit and pipe one
    /// further line per value after the password. Results are JSON.
    #[arg(long, value_name = "PATH")]
    batch: Option<PathBuf>,
    /// Print the plan as JSON on stderr too
    #[arg(long, requires = "batch")]
    json: bool,
    /// Unlock to review the plan and compute its digest. Omit value lines.
    /// Without a terminal or --password-stdin, check syntax only.
    #[arg(long, requires = "batch")]
    dry_run: bool,
    /// Require the reviewed digest. Mandatory with --password-stdin for wider access.
    #[arg(long, requires = "batch", value_name = "DIGEST")]
    expect_plan: Option<String>,
}

pub(super) fn run(ctx: &Ctx, options: Options) -> Result<()> {
    if ctx.stop_backend {
        return Err(Fail::usage(
            "Omit --stop-backend. An admin session uses the current owner.",
        ));
    }
    if let Some(path) = options.batch.as_deref() {
        return batch::Batch::default().run(ctx, path, &options);
    }
    if ctx.password_stdin {
        return Err(Fail::usage(
            "Use --password-stdin only with admin --batch PATH",
        ));
    }
    let tty = terminal::Tty::hold()?;
    tty.enable_interrupts()?;
    let mut auth = ctx.authorize(ctx.admin_owner()?, None)?;
    auth.begin_session()?;
    let timeout = Duration::from_secs(options.idle_timeout);
    let _ = writeln!(
        std::io::stderr().lock(),
        "VaultOS admin. Type help for commands or exit to finish. No history."
    );
    loop {
        let line = terminal::command_line(&auth, timeout)?;
        let result = terminal::command(|| interactive(ctx, &mut auth, line.expose(), timeout));
        auth.end_review();
        match result {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) if !matches!(e.code, 1 | 2) => return Err(e),
            Err(e) => {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "vaultos: {}",
                    visible::text(&e.message)
                );
            }
        }
    }
}

fn split(line: &str) -> Result<Vec<String>> {
    if line.contains('\0') {
        return Err(Fail::usage("Invalid character in command"));
    }
    shlex::split(line).ok_or_else(|| Fail::usage("Unclosed quote or incomplete escape"))
}

fn parse(ctx: &Ctx, words: &[String], mode: Mode) -> Result<Plan> {
    // clap's normal errors may quote a value mistakenly supplied as an argument.
    let cli = Cli::try_parse_from(std::iter::once("vaultos").chain(words.iter().map(String::as_str)))
        .map_err(|_| Fail::usage("Invalid admin command or options. See vaultos help COMMAND. Never pass a value as an argument."))?;
    if cli.password_stdin
        || cli.secret_key_file.is_some()
        || cli.stop_backend
        || cli.remote.remote
        || cli.remote.wait.is_some()
    {
        return Err(Fail::usage(
            "Do not put global flags on an admin command line",
        ));
    }
    let lookup = environments::options(cli.values, &cli.command)?;
    Plan::prepare(ctx, cli.command, mode, &lookup)
}

fn interactive(ctx: &Ctx, auth: &mut Authorized, line: &str, timeout: Duration) -> Result<bool> {
    let mut words = split(line)?;
    if words.is_empty() {
        return Ok(false);
    }
    if words.len() == 1 && matches!(words[0].as_str(), "exit" | "quit") {
        return Ok(true);
    }
    if matches!(words[0].as_str(), "help" | "?") {
        words.remove(0);
    } else if words
        .last()
        .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        words.pop();
    } else {
        let mode = Mode::Prompt(timeout);
        let task = parse(ctx, &words, mode)?.review(ctx, auth, mode, None)?;
        task.confirm(auth, Some(timeout))?;
        emit(&task.run(ctx, auth)?)?;
        return Ok(false);
    }
    if words.is_empty() {
        say(HELP)?;
    } else {
        let mut command = Cli::command();
        let mut help = &mut command;
        for word in &words {
            help = help
                .find_subcommand_mut(word)
                .ok_or_else(|| Fail::usage("Try help COMMAND"))?;
        }
        say(&help.render_long_help().to_string())?;
    }
    Ok(false)
}
