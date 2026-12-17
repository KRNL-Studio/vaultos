# Environments, linked keys and watched files

A project's **Normal** values are the ones it had before you added environments.
Commands without an environment keep using them. Existing agent grants cover
Normal only. [Device sharing](SYNC.md#limit-a-server-to-one-project) always
covers the whole project, including every environment.

**Update the desktop, owner, CLI and bridge on all devices before first use.**
Ordinary vaults and sync records keep their existing format. Creating an
environment or link enables an extension that older clients refuse to open or
sync. See [sync compatibility](SYNC.md#environments-and-links).

## Choose a value

In a project, choose **New environment…**. Switch between **Normal** and a
named environment using **Environment**. In a named environment, use **Set
override…** to save a separate value. **Remove override** keeps the key and
its other values. **Compare…** shows keys, where each value would come from,
and which differ or are missing. It never displays either value or a hash.

For an existing project named `App`, you can do the same from the CLI.

```sh
vaultos env create App dev
vaultos env create App staging
vaultos env create App prod
vaultos env list App
vaultos add App API_KEY                  # hidden prompt for the normal value
vaultos edit App API_KEY --env dev       # set or replace just this override
vaultos edit App API_KEY --env prod
vaultos keys App --env staging
vaultos show App API_KEY --env prod
vaultos env diff App dev prod
vaultos env diff App normal staging
vaultos remove App API_KEY --env dev
```

Use up to 64 environments per project. Names start with a lowercase ASCII
letter and contain up to 48 lowercase letters, digits, underscores or hyphens.
`normal` is reserved for comparisons and grants. The environment must already
exist. `add --env NAME` can create a key that has only an override. Add its
normal value with `edit` when needed. Only the key's **value** varies. Edit its
note, provider and other fields in Normal. Use a nonempty value for an override.

| Selection | With an override | Without an override |
| --- | --- | --- |
| No environment | Normal | Normal |
| `--env dev` | dev value | Normal, reported as a fallback |
| `--env dev --strict` | dev value | Fails |
| `--env prod` when protected | prod value | Fails |

A missing normal value cannot supply a fallback. The CLI reports origins for
selected or linked values on stderr so scripts can use stdout. Metadata and
file-writing commands include the source in JSON. Listings can show a missing
value even when reading it would fail.

`prod` and `production` start protected. Use `vaultos env create App staging --protected`
when creating another protected environment, or `vaultos env protect App staging`
afterwards. Protection always requires an override. There is no per-read bypass.
**Settings…** beside the switcher or `vaultos env unprotect App staging` changes
the policy for everyone using that project. Review what could fall back before
turning it off.

### Restore one version

Open **Versions…** for a key in the selected environment. In Normal, use
**Edit** and then **Versions…**. Choose a version to review exactly which
value will change. A version without the selected override removes it. The
review shows whether the key would fall back or become unavailable. Restoring
a normal value lists environments that could inherit the change. All other
overrides stay current, including rotated production values. VaultOS checks
the review again when you confirm.

### Remove or recover an environment

Choose the environment, then **Settings… → Remove environment…**. Review the
overrides, affected linked keys and local agent grants before confirming.
The normal values and other environments stay in place. The CLI offers
the same review.

```sh
vaultos env remove App staging --dry-run
vaultos env remove App staging
vaultos env restore HISTORY_ID
```

For unattended removal with `--password-stdin`, pass `--expect DIGEST` from
the reviewed dry run. A changed selection requires a new review. The reply
includes `historyId` for recovery on the device that removed the environment.
You can also choose **Undo** in **Recent changes**. History has size and
entry limits. Recovery needs the original project and keys, and the name
must be free. A purged key's override is gone. Recovery keeps newer edits to
normal values, uses a fresh identity, and requires fresh grants and approvals
for matching linked environments. Agents that previously had access only to
the removed environment keep no access to the project's values.

## Import, export and run

```sh
vaultos import App "$PWD/staging.env" --env staging --dry-run
vaultos import App "$PWD/staging.env" --env staging
vaultos inject App "$PWD/config.json" json --env prod --keys API_KEY
vaultos run --project App --env prod --keys API_KEY -- ./start-service
```

[Import review](AGENTS.md#import-a-env-file) applies to the selected
environment only. A new override for an existing normal key counts as new.
A dry-run digest is bound to both the project and the selected environment.
The desktop's **Import .env…** and project export follow the switcher.
Human `inject` needs exclusive vault access and replaces its target. Use an
absolute path. Missing required values fail before any file write or launch.
A non-strict whole-project export lists unavailable items under `skipped`.
For example, a login without a value cannot supply a dev override or fallback.
The normal encrypted PDF still includes the login. The PDF and desktop also
list unavailable links by their local names. A named key, `--strict` or
protection on either side requires a value. Check `skipped` before relying
on the file. A merging agent export can leave an existing entry unchanged.
Review file permissions and keep plaintext exports out of source control.

### References

Use `vault://App/API_KEY?env=prod` or `vault://App/API_KEY?env=dev&strict=true`.
Quote references in a shell. Encode literal question marks as `%3F` and slashes
inside a name as `%2F`. A named environment selects the value field. A normal
item can still use `vault://App/Account/password` and other field references.

```sh
vaultos read 'vault://App/API_KEY?env=prod'    # prints a secret
vaultos render service.tmpl -o service.conf --env prod
vaultos run --env-file service.env --env staging -- ./start-service
```

In templates, write `{{ vault://App/API_KEY }}`. In env files, use a reference
as the whole value. A command's `--env` applies to every reference it resolves.
If a reference specifies a different environment, the command fails. Omit the
flag to choose per reference. `--strict` can also tighten an explicit reference.

## Share one value with another project

In the destination project's **Normal** view choose **Link key…**, enter the
local key name and choose one approved source key in another project. Check the
matching environments before saving. **Change link…** shows the current source
when available. An owner can also use the CLI.

```sh
vaultos link App BILLING_KEY Payments API_KEY
vaultos show App BILLING_KEY
vaultos rename Payments API_KEY BILLING_TOKEN
vaultos link App BILLING_KEY Payments BILLING_TOKEN --replace
```

The alias is marked **Linked**. Change the value in `Payments`. The alias
tracks the same key through key and project renames. The owner can explicitly
replace an existing link or reapprove its environment mappings with `--replace`.
An ordinary key cannot be replaced by a link. Links must cross projects and
point directly to an ordinary key. VaultOS rejects chains and cycles.

A link shares the source's normal value and the environments with the same
name in both projects at approval time. A requested environment without a
matching source uses normal fallback only if allowed. Protection on either
side, strict lookup or an agent grant without Normal blocks fallback. A newly
matching environment needs a fresh link approval. The source must remain
approved for injection and outside the archive and Trash.

Agents with permission to use `App/BILLING_KEY` can use that one value subject
to the same scopes, environment grants and folder rules as other keys. They
cannot repoint it, discover its source names or read other source fields
through the alias. Review the destination's existing grants before linking.

A device must have both projects to resolve a link. A device with only `App`
sees **Unavailable on this device**. Linking never changes recipients or copies
the value into `App`. Explicitly rendering, exporting or injecting a linked
value writes plaintext to the file you choose.

When you delete a source, VaultOS lists affected links known on that device
and counts approvals whose alias is unavailable locally. Review the list before repeating `vaultos remove Payments BILLING_TOKEN --yes`.
A source in the Trash leaves its aliases unavailable. Restoring the same item
restores the link. A new item with the same name has a different identity and
must be linked again. Removing just the alias leaves the source intact.
Deleting the destination project retires its approvals on known sources.
Undo can restore the original pair while both identities still match.
Simply omitting a project from a device does not revoke a link.

VaultOS blocks moving a linked key, a shared source or a key with overrides
between projects. If you remove overrides before moving a key, versions with
those overrides can only be restored in their original project.

## Grant environments to an agent

In **Settings → Agents → Environments…**, choose a granted project and tick
exactly the values the agent may use. The owner can also replace the selection
for one or more projects on the command line.

```sh
vaultos agents grant Builder --environments App=normal,dev
vaultos agents grant Deployer --environments App=prod
vaultos agents grant Builder --environments App=normal
```

An environment grant alone never grants its project's normal value. For
example, `App=dev` requires an override, even if dev is unprotected. Grant
`App=normal,dev` to allow fallback. All-projects and temporary access never
automatically include a named environment. Protected access requires an
explicit selection too. Removing project access discards that selection.
See the [agent guide](AGENTS.md#environment-access) for MCP and shell usage.

## Keep a rendered file up to date

Start and unlock the desktop or `vaultosd`. Keep the command running in the
foreground. Use an existing, trusted output directory and a dedicated file.

```sh
vaultos render service.tmpl -o service.conf --env prod --watch
vaultos render service.tmpl -o service.conf --env prod --watch \
  --ttl-seconds 1800 --debounce-ms 500 -- ./reload-service
vaultos watch list
vaultos watch stop WATCH_ID
```

- Confirm once at startup with Touch ID or your vault credentials. The owner
  authorizes only the original process and the original references for one
  hour by default (1 to 86,400 seconds). A watch requires 1 to 200 references.
  One-time codes cannot be watched. Restart to change a template or a reference.
- Local saves and applied sync changes trigger a refresh. Updates wait for
  250 ms of quiet by default (50 to 5,000 ms). Identical bytes keep the same
  file and skip the command. VaultOS tightens the file mode to 0600 if needed.
- Each changed render replaces the destination atomically with a flushed
  0600 file in the same directory. Use your own regular file, separate from
  the template, without symbolic or hard links. A failed render leaves the
  last good file in place and reports the reason. A value error is retried on
  the next vault change. A write error is retried after five seconds.
- If the owner is busy, a socket timeout leaves the file intact. Polls and
  fetches retry with increasing delays for up to 16 seconds within the same
  authorization. They never renew its expiry or switch to a new owner.
- The optional command after `--` runs once per changed write, including the
  first. It receives no extra secret variables. Its output goes to stderr with
  [value masking](AGENTS.md#shell-agents-vaultos-agent). Masking cannot catch
  every transformation. Use a trusted program. A failure or 60-second timeout
  is reported and leaves the rendered file in place.
- Stop with Ctrl-C or use `vaultos watch stop` in another terminal. Locking
  the vault or desktop window, losing the owner, revocation and expiry end
  the watch and stop an active reload. Polling does not keep the vault awake.
  Replacing the watched item's identity or repointing the link requires fresh
  authorization. **The last file stays on disk** after the watch ends.

Watches are for humans. A supervised agent job authorizes a single allowed
process with one snapshot of its environment. It does not authorize ongoing
file replacement or new reload commands. Agents can still inject once into
approved folders or run a supervised job.
