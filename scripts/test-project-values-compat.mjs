// Pass an unmodified pre-environments format-4 vaultos binary, then the new one.
// No live home, remote, token or credential is used. All subprocess output stays
// in memory so failures cannot put synthetic vault material in build logs.
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import assert from "node:assert/strict";

if (process.argv.length !== 4) throw new Error("Pass the old vaultos and new vaultos executables.");
const [old, current] = process.argv.slice(2).map(p => realpathSync(p));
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
            assert(result.status === 0, name + " failed " + args[0] + " during the format check");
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
    if (feature === "link") {
        b.ok(current, [ "add", "Payments", "SOURCE" ], override);
        b.ok(current, [ "link", "App", "ALIAS", "Payments", "SOURCE" ]);
    } else {
        b.ok(current, [ "env", "create", "App", "prod" ]);
        b.ok(current, [ "edit", "App", "HOST", "--env", "prod" ], override);
    }
    b.sync(current, "push");
    const before = b.vault();
    const refused = b.invoke(old, [ "edit", "App", "HOST" ], original);
    assert(refused.status !== 0 && refused.stderr.includes("requiresProjectValuesV1"), "old local writer must refuse the extension");
    assert(before.equals(b.vault()), "refusal must preserve the new vault");
    const snapshot = a.vault();
    for (const action of [ "pull", "push" ]) {
        const reply = a.invoke(old, [ "sync", action ]);
        assert(reply.status !== 0 && (reply.stderr + reply.stdout).includes("Unsupported sync manifest version"),
            "old sync must refuse " + action + " before writing");
    }
    assert(a.vault().equals(snapshot), "old sync client changed the local vault");
    a.sync(current, "pull");
    assert(a.ok(current, read) === original);
    const selected = feature === "link" ? [ "read", "-n", "vault://App/ALIAS" ] : [ ...read, "--env", "prod" ];
    assert(a.ok(current, selected) === override);
    console.log("Both clients exchanged normal records. The older client refused local writes, pull and push after the first " + feature + ".");
}

try {
    testUpgrade("environment");
    testUpgrade("link");
} finally {
    rmSync(root, { recursive: true, force: true });
}
