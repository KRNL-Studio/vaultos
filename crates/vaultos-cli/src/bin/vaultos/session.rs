//! An interactive admin session or one bounded batch, entirely in this process.
//! The same clap grammar is used for each line. No subshell, history or replay.

#[path = "terminal.rs"]
mod terminal;
pub(super) use terminal::{input, secret};

use super::*;
use admin::{Mode, Plan};
use authorization::Authorized;
use clap::CommandFactory;

const HELP: &str = "\
Admin commands (use help COMMAND for options):
  projects, project show|create|rename|delete, keys, show
  add, edit, remove, import
  agents list|enroll|grant|revoke, connect, requests, approve, deny
  pending list|approve|deny, job list|status|logs|stop
Quote names with spaces. Enter values only at the hidden Value prompt.
No command history is saved. Type exit or press Ctrl-D to finish.";

#[derive(Debug, clap::Args)]
pub(super) struct Options {
    /// End a prompt after this many idle seconds, including during review or value input
    #[arg(long, alias = "idle-timeout-seconds", value_name = "SECONDS", default_value_t = 600,
        value_parser = clap::value_parser!(u64).range(1..=86400), conflicts_with = "batch")]
    idle_timeout: u64,
    /// Run a file of admin commands with --password-stdin. One command per line.
    /// Quote names with spaces. For add/edit specify --value-stdin and pipe one
    /// further line per value after the password. Results are JSON.
    #[arg(long, value_name = "PATH")]
    batch: Option<PathBuf>,
    /// Print the plan as JSON on stderr too
    #[arg(long, requires = "batch")]
    json: bool,
    /// Check batch syntax, inputs and review options without opening the vault
    #[arg(long, requires = "batch")]
    dry_run: bool,
}

pub(super) fn run(ctx: &Ctx, options: Options) -> Result<()> {
    if ctx.stop_backend {
        return Err(Fail::usage(
            "Omit --stop-backend. An admin session uses the current owner.",
        ));
    }
    if let Some(path) = options.batch.as_deref() {
        return Batch::default().run(ctx, path, &options);
    }
    if ctx.password_stdin {
        return Err(Fail::usage(
            "Use --password-stdin only with admin --batch PATH",
        ));
    }
    let mut auth = ctx.authorize(ctx.admin_owner()?, None)?;
    auth.begin_session()?;
    let timeout = Duration::from_secs(options.idle_timeout);
    eprintln!("VaultOS admin. Type help for commands or exit to finish. No history.");
    loop {
        let line = input(&auth, timeout, "vaultos> ", false)?;
        let result = interactive(ctx, &mut auth, line.expose(), timeout);
        match result {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) if !matches!(e.code, 1 | 2) => return Err(e),
            Err(e) => eprintln!("vaultos: {}", e.message),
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
    if cli.password_stdin || cli.secret_key_file.is_some() || cli.stop_backend {
        return Err(Fail::usage(
            "Do not put global flags on an admin command line",
        ));
    }
    Plan::prepare(ctx, cli.command, mode)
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

const MAX_COMMANDS: usize = 100;
const MAX_BATCH: u64 = 256 * 1024;
const MAX_IMPORTS: usize = 8 * 1024 * 1024;

#[derive(Default)]
struct Batch {
    plan: Vec<Value>,
    results: Vec<Value>,
    phase: &'static str,
    line: Option<usize>,
}

impl Batch {
    /// Exactly one stdout document even on errors. A partial execution always
    /// identifies the last attempted command, never claims a rollback.
    fn run(mut self, ctx: &Ctx, path: &Path, options: &Options) -> Result<()> {
        let outcome = self.execute(ctx, path, options);
        let mut report = json!({
            "ok": outcome.is_ok(), "dryRun": options.dry_run,
            "plan": self.plan, "results": self.results,
        });
        if let Err(e) = &outcome {
            report["phase"] = json!(self.phase);
            report["line"] = json!(self.line);
            report["error"] = json!(e.message);
        }
        emit(&report)?;
        outcome.map_err(|e| Fail::quiet(e.code))
    }

    fn execute(&mut self, ctx: &Ctx, path: &Path, options: &Options) -> Result<()> {
        self.phase = "validation";
        if !options.dry_run && (!ctx.password_stdin || std::io::stdin().is_terminal()) {
            return Err(Fail::usage(
                "Pipe the password to admin --batch PATH --password-stdin",
            ));
        }
        let mut plans = Vec::new();
        let mut inputs = 0;
        let mut imported = 0;
        let bytes = Zeroizing::new(fs_safe::read_regular(path, MAX_BATCH)?);
        let file =
            std::str::from_utf8(&bytes).map_err(|_| Fail::usage("Expected a UTF-8 batch file"))?;
        for (n, line) in file.lines().enumerate() {
            self.line = Some(n + 1);
            let words = split(line)?;
            if words.is_empty() {
                continue;
            }
            if plans.len() >= MAX_COMMANDS {
                return Err(Fail::usage("Use at most 100 commands per batch"));
            }
            let plan = parse(ctx, &words, Mode::Batch)?;
            match &plan {
                Plan::Set(..) => inputs += 1,
                Plan::Import { contents, .. } => {
                    imported += contents.len();
                    if imported > MAX_IMPORTS {
                        return Err(Fail::usage("Import at most 8 MiB per batch"));
                    }
                }
                _ => {}
            }
            self.plan.push(json!({"line": n + 1, "command": words}));
            plans.push((n + 1, plan));
        }
        self.line = None;
        if plans.is_empty() {
            return Err(Fail::usage("The batch has no commands"));
        }
        {
            let mut err = std::io::stderr().lock();
            let failed = |_| Fail::new("Cannot display the batch plan");
            if options.json {
                writeln!(err, "{}", json!({"plan": self.plan})).map_err(failed)?;
            } else {
                writeln!(err, "Admin plan ({} commands)", plans.len()).map_err(failed)?;
                for entry in &self.plan {
                    writeln!(err, "  {}  {}", entry["line"], entry["command"]).map_err(failed)?;
                }
            }
            err.flush().map_err(failed)?;
        }
        if options.dry_run {
            return Ok(());
        }

        self.phase = "input";
        let (password, values) = batch_input(inputs)?;
        self.phase = "authorization";
        let mut auth = ctx.authorize(ctx.admin_owner()?, Some(password))?;
        auth.begin_session()?;

        self.phase = "review";
        let mut tasks = Vec::new();
        let mut values = values.into_iter();
        for (line, plan) in plans {
            self.line = Some(line);
            let value = if matches!(plan, Plan::Set(..)) {
                values.next()
            } else {
                None
            };
            tasks.push((line, plan.review(ctx, &mut auth, Mode::Batch, value)?));
        }
        self.phase = "execution";
        for (line, task) in tasks {
            self.line = Some(line);
            match task.run(ctx, &mut auth) {
                Ok(out) => self
                    .results
                    .push(json!({"line":line, "ok":true, "result":out})),
                Err(e) => {
                    self.results
                        .push(json!({"line":line, "ok":false, "error":e.message}));
                    return Err(e);
                }
            }
        }
        Ok(())
    }
}

fn batch_input(count: usize) -> Result<(SecretString, Vec<SecretString>)> {
    let input = read_stdin(8194 + count * (MAX_VALUE + 2), "Batch input too long")?;
    let mut lines = input.lines();
    let password = lines
        .next()
        .filter(|s| !s.is_empty() && s.len() <= 8192)
        .ok_or_else(|| Fail::usage("Expected one password line on stdin"))?;
    let values: Vec<_> = lines.take(count + 1).map(SecretString::from).collect();
    if values.len() != count || values.iter().any(|v| v.is_empty() || v.len() > MAX_VALUE) {
        return Err(Fail::usage(format!("Expected the password and exactly {count} nonempty --value-stdin line(s) of at most 65536 bytes")));
    }
    Ok((SecretString::new(password), values))
}
