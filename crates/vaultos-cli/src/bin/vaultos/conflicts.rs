//! Interactive review and an exact, digest-bound form for scripts. Prompts,
//! answers and any explicitly revealed value stay on the controlling terminal.
use super::{emit, say, Fail, Result, Store};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use vaultos_sync::{
    Choice, Conflict, ConflictChoice, ConflictReview, ConflictSide, Resolution, Side, Sync,
};

#[derive(Debug, clap::Args)]
pub(super) struct Resolve {
    /// Digest from vaultos sync conflicts --json. Requires --choice for every item
    #[arg(long, requires = "choices")]
    digest: Option<String>,
    /// Explicit selection, repeated once per item. No additional prompt
    #[arg(long = "choice", value_name = "ID=local|remote|both", requires = "digest", value_parser = choice)]
    choices: Vec<ConflictChoice>,
    /// Require --digest and a complete set of --choice arguments
    #[arg(long)]
    non_interactive: bool,
}

fn choice(text: &str) -> std::result::Result<ConflictChoice, String> {
    let Some((id, action)) = text.split_once('=') else {
        return Err("Use ID=local, ID=remote or ID=both".into());
    };
    let choice = match action {
        "local" => Choice::Local,
        "remote" => Choice::Remote,
        "both" => Choice::Both,
        _ => return Err("Choose local, remote or both".into()),
    };
    Ok(ConflictChoice {
        id: id.to_owned(),
        choice,
    })
}

fn describe(side: &ConflictSide) -> String {
    let action = match side.state {
        "deleted" => "deleted permanently",
        "trashed" => "moved to Trash",
        _ => "edited",
    };
    format!(
        "{:?} / {:?} · {:?} ({}) · {action} {:?}",
        side.project, side.key, side.device, side.device_id, side.updated_at
    )
}

fn summary(c: &Conflict) -> String {
    let mut fields = c.differences.join(", ");
    if fields.is_empty() {
        fields.push_str("None");
    }
    for slot in &c.environments {
        fields.push_str(&format!(
            ", {} (here {}, other {})",
            slot["name"], slot["local"], slot["remote"]
        ));
    }
    for name in &c.changed_custom_fields {
        fields.push_str(&format!(", {name:?}"));
    }
    let note = if c.separate_items {
        " These are separate items with the same name. Keeping one moves the other to Trash under the new name."
    } else if c.copy_omits_attachments {
        " The copy will not include attachments."
    } else {
        ""
    };
    let copy = match (c.local.state, c.remote.state) {
        ("edited", "edited") => "saves the other version",
        ("edited", _) | (_, "edited") => "preserves the deletion and saves the edit",
        _ => "saves a copy in Trash",
    };
    format!("{}\n  This device    {}\n  Other device   {}\n  Fields changed    {fields}\n  Value {} · Password {} · Concealed fields {}\n  Keep both {copy} as {:?}.{note}",
        c.id, describe(&c.local), describe(&c.remote), c.value, c.password, c.concealed_fields, c.both_name)
}

pub(super) fn list(sync: &Sync, store: &mut Store, json: bool) -> Result<()> {
    let review = sync.conflicts(store)?;
    if json {
        return emit(&review);
    }
    if review.conflicts.is_empty() {
        return say("No conflicts to review.");
    }
    for c in review.conflicts {
        say(&summary(&c))?;
    }
    say(&format!(
        "Review digest  {}\nRun vaultos sync resolve to choose versions.",
        review.digest
    ))
}

fn finish(out: &Resolution) -> Result<()> {
    emit(out)?;
    match out {
        Resolution::Saved { delivered: true, .. } => Ok(()),
        Resolution::Saved { .. } => Err(Fail::new("Saved locally. Delivery is unconfirmed. Check sync status before retrying the push.")),
        Resolution::Changed { .. } => Err(Fail::new("The vault or remote changed. Nothing was saved. Review the returned conflicts and use their new digest.")),
    }
}

fn terminal_error(_: std::io::Error) -> Fail {
    Fail::new("Cannot read or write the review terminal")
}

fn ask(tty: &mut File, prompt: &str) -> Result<String> {
    write!(tty, "{prompt} ")
        .and_then(|()| tty.flush())
        .map_err(terminal_error)?;
    let mut answer = String::new();
    let n = BufReader::new(tty)
        .take(129)
        .read_line(&mut answer)
        .map_err(terminal_error)?;
    if n == 0 || n > 128 {
        return Err(Fail::new("Canceled. Nothing changed."));
    }
    Ok(answer.trim().to_ascii_lowercase())
}

fn retain_choices(
    tty: &mut File,
    review: &ConflictReview,
    chosen: &mut BTreeMap<String, Choice>,
) -> Result<()> {
    chosen.retain(|id, _| review.conflicts.iter().any(|c| c.id == *id));
    writeln!(
        tty,
        "The vault or remote changed. Nothing was saved. Kept choices for {} unchanged item(s).",
        chosen.len()
    )
    .map_err(terminal_error)
}

pub(super) fn resolve(
    sync: &Sync,
    store: &mut Store,
    args: Resolve,
    password_stdin: bool,
) -> Result<()> {
    if let Some(digest) = args.digest {
        return finish(&sync.resolve_conflicts(store, &digest, &args.choices)?);
    }
    if args.non_interactive || password_stdin {
        return Err(Fail::usage("Noninteractive resolution needs --digest and one --choice ID=local|remote|both per item from vaultos sync conflicts --json."));
    }

    let mut review = sync.conflicts(store)?;
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            Fail::new("Open a terminal, or supply --digest and --choice for every conflict.")
        })?;
    let mut chosen = BTreeMap::new();
    'review: loop {
        if review.conflicts.is_empty() {
            return say("No conflicts to review.");
        }
        'items: for c in &review.conflicts {
            if chosen.contains_key(&c.id) {
                continue;
            }
            writeln!(tty, "\n{}", summary(c)).map_err(terminal_error)?;
            let selection = loop {
                match ask(&mut tty, "Keep [l]ocal, [r]emote, [b]oth, use [n]ewer for all, 'show local', 'show remote', or [q]uit?")?.as_str() {
                    "l" | "local" => break Choice::Local,
                    "r" | "remote" => break Choice::Remote,
                    "b" | "both" => break Choice::Both,
                    "n" | "newer" => {
                        for item in &review.conflicts {
                            if c.id != item.id && !chosen.contains_key(&item.id) {
                                writeln!(tty, "\n{}", summary(item)).map_err(terminal_error)?;
                            }
                            chosen.insert(item.id.clone(), item.newer);
                        }
                        break 'items;
                    }
                    action @ ("show local" | "show remote") => {
                        let (side, version) = if action == "show local" {
                            (Side::Local, &c.local)
                        } else {
                            (Side::Remote, &c.remote)
                        };
                        if version.state == "deleted" {
                            writeln!(tty, "A permanent deletion has no value to show.").map_err(terminal_error)?;
                            continue;
                        }
                        let values = match sync.reveal_conflict(store, &c.id, side) {
                            Ok(values) => values,
                            Err(e) if e.code == "REVIEW_CHANGED" => {
                                review = sync.conflicts(store)?;
                                retain_choices(&mut tty, &review, &mut chosen)?;
                                continue 'review;
                            }
                            Err(e) => return Err(e.into()),
                        };
                        serde_json::to_writer(&mut tty, &*values.open()).map_err(|_| Fail::new("Cannot show this value"))?;
                        writeln!(tty).map_err(terminal_error)?;
                    }
                    "" | "q" | "quit" => return Err(Fail::new("Canceled. Nothing changed.")),
                    _ => writeln!(tty, "Choose one of the listed options.").map_err(terminal_error)?,
                }
            };
            chosen.insert(c.id.clone(), selection);
        }
        let mut choices = Vec::new();
        for c in &review.conflicts {
            let choice = chosen[&c.id];
            let mut plan = match choice {
                Choice::Local => format!("Keep this device's version · {}", describe(&c.local)),
                Choice::Remote => format!("Keep the other version · {}", describe(&c.remote)),
                Choice::Both => format!(
                    "Keep both · {} and {} · copy as {:?}",
                    describe(&c.local),
                    describe(&c.remote),
                    c.both_name
                ),
            };
            if c.separate_items && choice != Choice::Both {
                plan.push_str(&format!(
                    " · move the other item to Trash as {:?}",
                    c.both_name
                ));
            }
            writeln!(tty, "{plan}").map_err(terminal_error)?;
            choices.push(ConflictChoice {
                id: c.id.clone(),
                choice,
            });
        }
        if !matches!(
            ask(&mut tty, "Save these choices together and sync? [y/N]")?.as_str(),
            "y" | "yes"
        ) {
            return Err(Fail::new("Canceled. Nothing changed."));
        }
        match sync.resolve_conflicts(store, &review.digest, &choices)? {
            Resolution::Changed { review: next } => {
                review = next;
                retain_choices(&mut tty, &review, &mut chosen)?;
            }
            done => return finish(&done),
        }
    }
}
