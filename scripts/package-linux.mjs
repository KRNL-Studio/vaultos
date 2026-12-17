// Build natively. --headless omits the desktop crate, WebKitGTK and extension
// and includes its own per-user installer. Both archives are unsigned.
import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { budget, build, checksum, PACKAGES, sbom, TOOLS, version } from "./rust-dist.mjs";

if (process.platform !== "linux") throw new Error("Build Linux artifacts on Linux; use npm run dist:mac on macOS");
const arch = process.env.VAULTOS_ARCH || process.arch;
if (arch !== process.arch) throw new Error(`Build ${arch} on a ${arch} machine; this one is ${process.arch}`);
const triple = {
    arm64: "aarch64-unknown-linux-gnu",
    x64: "x86_64-unknown-linux-gnu"
}[arch];
if (!triple) throw new Error("Supported architectures: arm64, x64");

const v = version();
const headless = process.argv.includes("--headless");
const packages = headless ? PACKAGES.filter(p => p !== "vaultos-desktop") : PACKAGES;
const release = build(undefined, packages);
const server = `vaultos-headless-${v}-linux-${arch}`;
const executable = "vaultos-preview";
const folder = path.resolve("dist", headless ? server : `${executable}-linux-${arch}`);
rmSync(folder, {
    recursive: true,
    force: true
});
mkdirSync(folder, {
    recursive: true
});
for (const tool of TOOLS) {
    copyFileSync(path.join(release, tool), path.join(folder, tool));
    chmodSync(path.join(folder, tool), 0o755);
}
for (const notice of [ "LICENSE", "THIRD_PARTY_NOTICES.md" ]) copyFileSync(notice, path.join(folder, notice));
if (headless) {
    copyFileSync("scripts/install-linux-headless.sh", path.join(folder, "install.sh"));
    chmodSync(path.join(folder, "install.sh"), 0o755);
} else {
    copyFileSync(path.join(release, "vaultos-desktop"), path.join(folder, executable));
    chmodSync(path.join(folder, executable), 0o755);
    copyFileSync("build/icon_1024.png", path.join(folder, `${executable}.png`));
    cpSync("extension", path.join(folder, "extension"), { recursive: true });
}

// The same build gives the same archive: names sorted, owners, modes and times fixed (to
// SOURCE_DATE_EPOCH, else the last commit's time), and gzip without a timestamp.
const archive = path.resolve("dist", headless ? server + ".tar.gz" : `VaultOS-${v}-linux-${arch}-unsigned.tar.gz`);
let epoch = process.env.SOURCE_DATE_EPOCH;
if (!epoch) {
    try {
        epoch = execFileSync("git", [ "log", "-1", "--format=%ct" ], { encoding: "utf8", stdio: [ "ignore", "pipe", "ignore" ] }).trim();
    } catch {
        epoch = "0";
    }
}
const tar = execFileSync("tar", [ "--sort=name", "--format=gnu", "--owner=0", "--group=0", "--numeric-owner", "--mode=u+rwX,go+rX,go-w", `--mtime=@${epoch}`, "-cf", "-", "-C", path.dirname(folder), path.basename(folder) ], {
    maxBuffer: 512 * 1024 * 1024
});
writeFileSync(archive, gzipSync(tar, { level: 9 }));
// Combined desktop and CLI tools with all sync features measure 32.2 MiB unpacked and ~12.7 MiB compressed.
budget(path.basename(folder), folder, 34);
budget(path.basename(archive), archive, 13);
checksum(archive);
sbom(triple, archive.replace(/\.tar\.gz$/, ".cdx.json"), packages);
console.log("Built " + archive);
