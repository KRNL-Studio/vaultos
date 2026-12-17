// Use --released with the main release and the candidate to exercise the
// explicit 3 -> 4 migration. Otherwise pass a pre-environments format-4
// vaultos binary, then the new one.
// Optionally pass the original 4.1 preview as a third binary to test its upgrade.
// No live home, remote, token or credential is used. All subprocess output stays
// in memory so failures cannot put synthetic vault material in build logs.
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import assert from "node:assert/strict";

const released = process.argv[2] === "--released";
const paths = process.argv.slice(released ? 3 : 2);
if (![2, 3].includes(paths.length)) throw new Error("Pass old, new and optionally the first project-values preview executables.");
const [old, current, preview] = paths.map(p => realpathSync(p));
const root = mkdtempSync(join(realpathSync(tmpdir()), "vaultos-compat-"));
function testUpgrade(feature) {
    const folder = join(root, feature);
    mkdirSync(folder, { mode: 0o700 });
    const remote = join(folder, "bare.git");
    const original = randomBytes(20).toString("hex"), override = randomBytes(20).toString("hex");
    const pass = randomBytes(30).toString("hex");

    function run(cwd, bin, args, input = "") {
        const result = spawnSync(bin, args, {
            cwd, input, encoding: "utf8", timeout: 90000,
            env: {
                PATH: process.env.PATH, HOME: cwd, TMPDIR: root,
                XDG_RUNTIME_DIR: cwd, XDG_STATE_HOME: cwd, XDG_CONFIG_HOME: cwd, XDG_DATA_HOME: cwd, XDG_CACHE_HOME: cwd,
                GIT_ALLOW_PROTOCOL: "file", GIT_CONFIG_NOSYSTEM: "1", GIT_TERMINAL_PROMPT: "0",
                VAULTOS_DATA_DIR: join(cwd, "data"), VAULTOS_SYNC_REPO: join(cwd, "repo"), VAULTOS_SYNC_NUDGE: "off"
            }
        });
        if (result.error) throw new Error("Could not run the compatibility check");
        return result;
    }

    function device(name) {
        const home = join(folder, name);
        mkdirSync(home, { mode: 0o700 });
        const invoke = (binary, args, value = "") => run(home, binary, [ "--password-stdin", ...args ], pass + "\n" + value);
        const ok = (binary, args, value) => {
            const result = invoke(binary, args, value);
            assert(result.status === 0, name + " failed " + args[0] + (args[0] === "sync" ? " " + args[1] : "") + " during the format check");
            return result.stdout;
        };
        const sync = (bin, ...args) => JSON.parse(ok(bin, [ "sync", ...args ]));
        const vault = () => readFileSync(join(home, "data", "vault.enc"));
        ok(old, [ "init" ]);
        const identity = sync(old, "setup", remote, name).identity;
        return { ...identity, invoke, ok, sync, vault };
    }

    assert(run(root, "git", [ "init", "--bare", "-q", "-b", "main", remote ]).status === 0);
    const a = device("First");
    a.ok(old, [ "add", "App", "HOST" ], original);
    a.sync(old, "push");
    const b = device("Second");
    if (released) {
        b.sync(old, "approve", a.id, a.code);
        b.sync(old, "push");
        a.sync(old, "pending");
        a.sync(old, "approve", b.id, b.code);
        a.sync(old, "push");
        b.sync(old, "pull");
        const read = [ "read", "-n", "vault://App/HOST" ];
        assert(b.ok(old, read) === original);
        // A new client can open the old vault before changing any format.
        // Until an explicit migration it must refuse both sync directions.
        assert(b.ok(current, read) === original);
        for (const action of ["pull", "push"]) {
            const result = b.invoke(current, ["sync", action]);
            assert(result.status !== 0 && (result.stderr + result.stdout).includes("migrate"), "expected an explicit format upgrade");
        }
        b.ok(old, ["add", "App", "OTHER"], override);
        b.sync(old, "push");
        a.sync(old, "pull");
        assert(a.ok(current, ["read", "-n", "vault://App/OTHER"]) === override);
        const migration = a.sync(current, "migrate");
        assert(migration.delivered === true && typeof migration.migrationCode === "string");
        const snapshot = b.vault();
        const head = () => run(remote, "git", ["rev-parse", "refs/heads/main"]).stdout;
        const upgraded = head();
        assert(upgraded.trim().length >= 40);
        for (const action of ["pull", "push"]) {
            const result = b.invoke(old, ["sync", action]);
            assert(result.status !== 0 && (result.stderr + result.stdout).includes("newer VaultOS"), "old client must refuse " + action);
            assert(snapshot.equals(b.vault()) && head() === upgraded, "old client changed upgraded state");
        }
        b.sync(current, "migrate", "--code", migration.migrationCode, "--owners", a.id);
        b.sync(current, "pull");
        b.sync(current, "push");
        a.sync(current, "pull");
        a.ok(current, ["env", "create", "App", "prod"]);
        a.ok(current, ["edit", "App", "HOST", "--env", "prod"], override);
        a.sync(current, "push");
        b.sync(current, "pull");
        assert(b.ok(current, read) === original);
        assert(b.ok(current, [...read, "--env", "prod"]) === override);
        const before = b.vault();
        const refused = b.invoke(old, ["edit", "App", "HOST"], override);
        assert(refused.status !== 0 && refused.stderr.includes("requiresProjectValuesV1"), "old writer must refuse the upgraded vault");
        assert(before.equals(b.vault()), "old client changed the vault");
        b.ok(current, ["edit", "App", "OTHER"], original);
        b.sync(current, "push");
        a.sync(current, "pull");
        assert(a.ok(current, ["read", "-n", "vault://App/OTHER"]) === original);
        assert(a.sync(current, "status").state === "IN_SYNC");
        assert(b.sync(current, "status").state === "IN_SYNC");
        console.log("Released vault and sync format 3 upgraded. Both clients refused incompatible writes. The two upgraded devices exchanged edits.");
        return;
    }
    b.sync(old, "pair", a.id, "--code", a.code, "--non-interactive");
    a.sync(old, "pair", b.id, "--code", b.code, "--role", "owner", "--non-interactive");
    b.sync(current, "pull");
    const read = [ "read", "-n", "vault://App/HOST" ];
    assert(b.ok(current, read) === original);
    const env = join(folder, "import.env");
    writeFileSync(env, "OTHER=" + original + "\n", { mode: 0o600 });
    const { digest } = JSON.parse(b.ok(old, [ "import", "App", env, "--dry-run" ]));
    b.ok(current, [ "import", "App", env, "--expect", digest ]);
    b.sync(current, "push");
    a.sync(old, "pull");
    assert(a.ok(old, [ "read", "-n", "vault://App/OTHER" ]) === original);
    assert(b.ok(old, read) === original);
    if (feature === "preview") {
        // A signed 4.1 snapshot with an approved linked override. Also leave
        // one orphaned source approval exactly as the original preview did.
        for (const project of ["Payments", "Deleted"]) {
            b.ok(preview, ["add", project, "SOURCE"], original);
        }
        for (const project of ["App", "Payments"]) b.ok(preview, ["env", "create", project, "prod"]);
        b.ok(preview, ["edit", "Payments", "SOURCE", "--env", "prod"], override);
        b.ok(preview, ["link", "App", "ALIAS", "Payments", "SOURCE"]);
        b.ok(preview, ["add", "Payments", "FREED"], original);
        b.ok(preview, ["link", "Deleted", "ORPHAN", "Payments", "FREED"]);
        b.ok(preview, ["project", "delete", "Deleted", "--yes"]);
        b.sync(preview, "push");
        a.sync(preview, "pull");
        const alias = ["read", "-n", "vault://App/ALIAS?env=prod"];
        assert(a.ok(preview, alias) === override);
        assert(b.invoke(preview, ["remove", "Payments", "FREED"]).status !== 0, "old orphan still blocks removal");
        assert(b.ok(current, alias) === override, "preview approval must survive upgrade");
        b.ok(current, ["remove", "Payments", "FREED"]);
        b.ok(current, ["env", "create", "App", "temporary"]);
        const removal = ["env", "remove", "App", "temporary"];
        const review = JSON.parse(b.ok(current, [...removal, "--dry-run"]));
        b.ok(current, [...removal, "--expect", review.digest]);
    } else if (feature === "link") {
        b.ok(current, [ "add", "Payments", "SOURCE" ], override);
        b.ok(current, [ "link", "App", "ALIAS", "Payments", "SOURCE" ]);
    } else {
        b.ok(current, [ "env", "create", "App", "prod" ]);
        b.ok(current, [ "edit", "App", "HOST", "--env", "prod" ], override);
    }
    b.sync(current, "push");
    const before = b.vault();
    const prior = feature === "preview" ? preview : old;
    const marker = feature === "preview" ? "requiresProjectValuesV2" : "requiresProjectValuesV1";
    const refused = b.invoke(prior, [ "edit", "App", "HOST" ], original);
    assert(refused.status !== 0 && refused.stderr.includes(marker), "old local writer must refuse the extension");
    assert(before.equals(b.vault()), "refusal must preserve the new vault");
    const snapshot = a.vault();
    for (const action of [ "pull", "push" ]) {
        const reply = a.invoke(prior, [ "sync", action ]);
        assert(reply.status !== 0 && (reply.stderr + reply.stdout).includes("Unsupported sync manifest version"),
            "old sync must refuse " + action + " before writing");
    }
    assert(a.vault().equals(snapshot), "old sync client changed the local vault");
    a.sync(current, "pull");
    assert(a.ok(current, read) === original);
    const selected = feature === "preview" ? [ "read", "-n", "vault://App/ALIAS?env=prod" ]
        : feature === "link" ? [ "read", "-n", "vault://App/ALIAS" ] : [ ...read, "--env", "prod" ];
    assert(a.ok(current, selected) === override);
    console.log("Both clients exchanged normal records. The older client refused local writes, pull and push after the first " + feature + ".");
}

try {
    if (released) {
        testUpgrade("released");
    } else {
        testUpgrade("environment");
        testUpgrade("link");
        if (preview) testUpgrade("preview");
    }
} finally {
    rmSync(root, { recursive: true, force: true });
}
