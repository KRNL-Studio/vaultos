// Run the whole-product multi-device and crash simulation across random seeds
// for a bounded wall-clock duration. On failure, record VAULTOS_SIM_SEED and
// the test output so CI can upload the seed as an artifact.
import { randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

const args = process.argv.slice(2);
let seconds = 60;
let outDir = null;
const filters = [];

for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--seconds" && i + 1 < args.length) {
        seconds = Number(args[++i]);
        if (!Number.isFinite(seconds) || seconds <= 0) {
            throw new Error("Expected a positive number for --seconds");
        }
    } else if (args[i] === "--out" && i + 1 < args.length) {
        outDir = args[++i];
    } else if (args[i] === "--filter" && i + 1 < args.length) {
        filters.push(args[++i]);
    } else {
        throw new Error("Unknown argument: " + args[i]);
    }
}

if (filters.length === 0) {
    filters.push("delivery_tests::product::");
}

function buildTestBinary() {
    const build = spawnSync(
        "cargo",
        [ "test", "-p", "vaultos-sync", "--lib", "--no-run", "--locked", "--message-format=json" ],
        {
            encoding: "utf8",
            maxBuffer: 64 * 1024 * 1024,
            stdio: [ "ignore", "pipe", "inherit" ]
        }
    );
    if (build.status !== 0) {
        throw new Error(`cargo test --no-run exited with ${build.status}`);
    }
    let exe = null;
    for (const line of build.stdout.split("\n")) {
        if (!line.trim().startsWith("{")) continue;
        let msg;
        try {
            msg = JSON.parse(line);
        } catch {
            continue;
        }
        if (
            msg.reason === "compiler-artifact" &&
            (msg.target?.name === "vaultos_sync" || msg.target?.name === "vaultos-sync") &&
            msg.profile?.test &&
            typeof msg.executable === "string"
        ) {
            exe = msg.executable;
        }
    }
    if (!exe) {
        throw new Error("Could not locate compiled vaultos-sync unit test executable");
    }
    return exe;
}

const executable = buildTestBinary();
const start = Date.now();
const deadline = start + seconds * 1000;
let runs = 0;

do {
    const seed = randomBytes(8).readBigUInt64BE().toString();
    runs += 1;
    console.log(`Simulation run ${runs} VAULTOS_SIM_SEED=${seed}`);
    const run = spawnSync(
        executable,
        [ ...filters, "--test-threads=2" ],
        {
            encoding: "utf8",
            maxBuffer: 64 * 1024 * 1024,
            timeout: 300_000,
            env: { ...process.env, VAULTOS_SIM_SEED: seed }
        }
    );
    if (run.error || run.status !== 0) {
        const reason = run.error ? String(run.error) : `exit ${run.status}`;
        console.error(`Simulation FAILED on run ${runs} (${reason}) VAULTOS_SIM_SEED=${seed}`);
        if (run.stdout) process.stderr.write(run.stdout);
        if (run.stderr) process.stderr.write(run.stderr);
        if (outDir) {
            mkdirSync(outDir, { recursive: true });
            writeFileSync(
                path.join(outDir, "failing-seed.txt"),
                `VAULTOS_SIM_SEED=${seed}\nfilters=${filters.join(" ")}\nreason=${reason}\n`
            );
            writeFileSync(
                path.join(outDir, "failure.log"),
                `${run.stdout || ""}\n--- stderr ---\n${run.stderr || ""}\n`
            );
        }
        process.exit(1);
    }
} while (Date.now() < deadline);

const elapsed = ((Date.now() - start) / 1000).toFixed(1);
console.log(`Simulation passed: ${runs} seed(s) in ${elapsed}s.`);
