import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const script = path.join(here, "install-syft.sh");
const VERSION = "1.57.1";
const LINUX = `syft_${VERSION}_linux_amd64.tar.gz`;

/** An archive holding one executable `name` that prints `says` and ends with `status`; returns its SHA-256. */
function archive(file, name, says, status = 0) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "sbom-action-archive-"));
  writeFileSync(path.join(dir, name), `#!/bin/sh\necho "Application: syft"\necho "Version:    ${says}"\necho "Token:      \${GH_TOKEN:-none}"\nexit ${status}\n`);
  chmodSync(path.join(dir, name), 0o755);
  execFileSync("tar", ["-czf", file, "-C", dir, name]);
  rmSync(dir, { recursive: true, force: true });
  return createHash("sha256").update(readFileSync(file)).digest("hex");
}

/**
 * A release to download from, the checksums the script is given for it, and stand-ins for `gh`, `curl`, `sleep`
 * and `timeout` (macOS has none; the stand-in runs the command and records the limit it was given).
 * `failures` is how many downloads fail before one works; `served` replaces what the download hands over (an archive
 * the checksums do not list). The archive holds a `syft` that only knows its version: the script asks no more of it.
 */
function release(t, { asset = LINUX, failures = 0, served, member = "syft", runs = true } = {}) {
  const root = mkdtempSync(path.join(os.tmpdir(), "sbom-action-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const files = path.join(root, "release");
  const bin = path.join(root, "bin");
  mkdirSync(files);
  mkdirSync(bin);
  const sha = archive(path.join(files, asset), member, VERSION, runs ? 0 : 1);
  const sums = path.join(root, "checksums.txt");
  writeFileSync(sums, `${"0".repeat(64)}  ${asset}.sbom\n${sha}  ${asset}\n`);
  if (served) archive(path.join(files, asset), "syft", served);
  writeFileSync(path.join(root, "failures"), String(failures));
  // Counts the call, fails while the counter is above zero, then hands the archive over.
  const handOver = (copy) => `
calls=$(cat "${root}/calls" 2>/dev/null || echo 0); echo $((calls + 1)) > "${root}/calls"
left=$(cat "${root}/failures"); if [ "$left" -gt 0 ]; then echo $((left - 1)) > "${root}/failures"; echo "HTTP 618" >&2; exit 22; fi
${copy}
`;
  writeFileSync(path.join(bin, "gh"), `#!/bin/sh
echo "gh $*" >> "${root}/commands"
dir=.; pattern=; while [ $# -gt 0 ]; do case "$1" in --dir) dir="$2"; shift ;; --pattern) pattern="$2"; shift ;; esac; shift; done${handOver(`cp "${files}/$pattern" "$dir/"`)}`);
  writeFileSync(path.join(bin, "curl"), `#!/bin/sh
echo "curl $*" >> "${root}/commands"
out=; url=; while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; --connect-timeout | --max-time) shift ;; -*) ;; *) url="$1" ;; esac; shift; done${handOver(`cp "${files}/$(basename "$url")" "$out"`)}`);
  writeFileSync(path.join(bin, "sleep"), `#!/bin/sh\necho "$1" >> "${root}/sleeps"\n`);
  writeFileSync(path.join(bin, "timeout"), `#!/bin/sh\necho "timeout $*" >> "${root}/commands"\nshift\nexec "$@"\n`);
  for (const f of ["gh", "curl", "sleep", "timeout"]) chmodSync(path.join(bin, f), 0o755);
  const read = (f) => (existsSync(path.join(root, f)) ? readFileSync(path.join(root, f), "utf8") : "");
  return {
    root,
    sums,
    dir: path.join(root, "installed"),
    bin,
    calls: () => Number(read("calls") || 0),
    commands: () => read("commands"),
    /** Which of the two ways each download took, in order. */
    asked: () => read("commands").split("\n").map((l) => l.split(" ")[0]).filter((w) => w === "gh" || w === "curl"),
    sleeps: () => read("sleeps").trim().split("\n").filter(Boolean),
    says: () => execFileSync(path.join(root, "installed/bin/syft"), ["version"], { encoding: "utf8" }),
  };
}

function install(r, env = {}, version = VERSION) {
  const output = path.join(r.root, "output");
  writeFileSync(output, "");
  const run = spawnSync("bash", [script, version, r.dir, r.sums], {
    encoding: "utf8",
    env: { PATH: `${r.bin}:${process.env.PATH}`, RUNNER_OS: "Linux", RUNNER_ARCH: "X64", GH_TOKEN: "token", GITHUB_OUTPUT: output, ...env },
  });
  return { status: run.status, log: run.stdout + run.stderr, output: readFileSync(output, "utf8") };
}

test("downloads the archive, checks it against the pinned checksum and installs it", (t) => {
  const r = release(t);
  const run = install(r);
  assert.equal(run.status, 0, run.log);
  assert.equal(run.output, `cmd=${r.dir}/bin/syft\ndownloaded=true\n`);
  assert.match(r.says(), /1\.57\.1/);
  assert.equal(r.calls(), 1);
  assert.match(r.commands(), new RegExp(`gh release download v1\\.57\\.1 --repo anchore/syft --pattern ${LINUX.replaceAll(".", "\\.")} `));
  assert.ok(existsSync(path.join(r.dir, "archive", LINUX)), "the archive is where the action caches it");
  assert.match(run.log, /Version: +1\.57\.1/, "the log says which Syft was installed");
  assert.match(run.log, /Token: +none/, "Syft is not given the token of the download");
});

test("a download with gh gets a time limit", (t) => {
  const r = release(t);
  assert.equal(install(r).status, 0);
  assert.match(r.commands(), /^timeout \d+ gh release download /m);
});

test("a download that fails is tried again after a pause, and the third try installs", (t) => {
  const r = release(t, { failures: 2 });
  const run = install(r);
  assert.equal(run.status, 0, run.log);
  assert.equal(r.calls(), 3);
  assert.deepEqual(r.sleeps(), ["15", "30"]);
  assert.equal(run.log.match(/::warning::/g)?.length, 2);
  assert.match(run.output, /downloaded=true/);
});

test("five tries, with pauses of 15, 30, 45 and 60 seconds, then it fails saying what could not be downloaded", (t) => {
  const r = release(t, { failures: 99 });
  const run = install(r);
  assert.equal(run.status, 1);
  assert.equal(r.calls(), 5);
  assert.deepEqual(r.sleeps(), ["15", "30", "45", "60"]);
  assert.match(run.log, /::error::Syft 1\.57\.1 could not be installed after 5 tries/);
  assert.ok(!existsSync(path.join(r.dir, "bin/syft")));
  assert.equal(run.output, "", "the next steps are told nothing");
  assert.deepEqual(r.asked(), ["gh", "curl", "gh", "curl", "gh"], "the tries take turns");
});

test("after a download with gh that failed, the next try takes the public link", (t) => {
  const r = release(t, { failures: 1 });
  const run = install(r);
  assert.equal(run.status, 0, run.log);
  assert.deepEqual(r.asked(), ["gh", "curl"]);
});

test("a download that is not the pinned archive is never installed: every try counts as failed", (t) => {
  const r = release(t, { served: "0.0.0-not-the-release" });
  const run = install(r);
  assert.equal(run.status, 1);
  assert.equal(r.calls(), 5);
  assert.match(run.log, /does not have the pinned SHA-256/);
  assert.ok(!existsSync(path.join(r.dir, "bin/syft")));
  assert.ok(!existsSync(path.join(r.dir, "archive", LINUX)), "nothing is left for the cache");
});

test("nothing is downloaded when the folder already has the pinned archive (the cache, or an earlier use in the job)", (t) => {
  const r = release(t);
  assert.equal(install(r).status, 0);
  rmSync(path.join(r.dir, "bin"), { recursive: true });
  const again = install(r);
  assert.equal(again.status, 0, again.log);
  assert.equal(r.calls(), 1, "no second download");
  assert.equal(again.output, `cmd=${r.dir}/bin/syft\ndownloaded=false\n`);
  assert.match(r.says(), /1\.57\.1/);
});

test("an archive in the folder that is not the pinned one is not run: the right one is downloaded over it", (t) => {
  const r = release(t);
  mkdirSync(path.join(r.dir, "archive"), { recursive: true });
  archive(path.join(r.dir, "archive", LINUX), "syft", "planted");
  const run = install(r);
  assert.equal(run.status, 0, run.log);
  assert.equal(r.calls(), 1);
  assert.doesNotMatch(run.log, /planted/);
  assert.doesNotMatch(r.says(), /planted/);
  assert.match(run.output, /downloaded=true/);
});

test("without a token the public link is taken with curl, with a time limit", (t) => {
  const r = release(t, { failures: 1 });
  const run = install(r, { GH_TOKEN: "" });
  assert.equal(run.status, 0, run.log);
  assert.doesNotMatch(r.commands(), /^gh /m);
  assert.match(r.commands(), new RegExp(`^curl .*--max-time \\d+ .*https://github\\.com/anchore/syft/releases/download/v1\\.57\\.1/${LINUX.replaceAll(".", "\\.")}$`, "m"));
  assert.match(run.output, /downloaded=true/);
});

test("a macOS arm64 runner asks for its own archive", (t) => {
  const asset = `syft_${VERSION}_darwin_arm64.tar.gz`;
  const r = release(t, { asset });
  const run = install(r, { RUNNER_OS: "macOS", RUNNER_ARCH: "ARM64" });
  assert.equal(run.status, 0, run.log);
  assert.match(r.commands(), new RegExp(`--pattern ${asset.replaceAll(".", "\\.")} `));
});

test("a runner Syft has no archive for fails with a message, before any download", (t) => {
  for (const env of [{ RUNNER_OS: "Windows" }, { RUNNER_ARCH: "X86" }]) {
    const r = release(t);
    const run = install(r, env);
    assert.equal(run.status, 1);
    assert.match(run.log, /::error::/);
    assert.equal(r.calls(), 0);
  }
});

test("a version with no pinned checksum fails before any download, saying where to add it", (t) => {
  const r = release(t);
  const run = install(r, {}, "9.9.9");
  assert.equal(run.status, 1);
  assert.match(run.log, /::error::.*no SHA-256 for syft_9\.9\.9_linux_amd64\.tar\.gz/);
  assert.equal(r.calls(), 0);
});

test("a line that pins something else than a SHA-256 counts as no checksum", (t) => {
  const r = release(t);
  writeFileSync(r.sums, `not-a-checksum  ${LINUX}\n`);
  const run = install(r);
  assert.equal(run.status, 1);
  assert.match(run.log, /::error::.*no SHA-256 for syft_1\.57\.1_linux_amd64\.tar\.gz/);
  assert.equal(r.calls(), 0);
});

test("a version that is not digits and dots is refused before anything is looked up or downloaded", (t) => {
  for (const version of ["1.57.1;id", "*", "../1.57.1", ""]) {
    const r = release(t);
    const run = install(r, {}, version);
    assert.equal(run.status, 1, version);
    assert.match(run.log, /::error::.*is not a Syft version/);
    assert.equal(r.calls(), 0);
  }
});

test("a folder where the archive should be is replaced by the archive", (t) => {
  const r = release(t);
  mkdirSync(path.join(r.dir, "archive", LINUX, "left-behind"), { recursive: true });
  const run = install(r);
  assert.equal(run.status, 0, run.log);
  assert.equal(r.calls(), 1);
  assert.match(r.says(), /1\.57\.1/);
});

test("an archive that holds no syft fails with a message", (t) => {
  const r = release(t, { member: "not-syft" });
  const run = install(r);
  assert.equal(run.status, 1);
  assert.match(run.log, /::error::.*holds no syft/);
  assert.equal(run.output, "");
});

test("a syft that does not run on the runner fails with a message, and the next steps are told nothing", (t) => {
  const r = release(t, { runs: false });
  const run = install(r);
  assert.equal(run.status, 1);
  assert.match(run.log, /::error::.*does not run on this runner/);
  assert.equal(run.output, "");
});

test("the checksums the action ships name the archives of the version it installs, one per supported runner", () => {
  const version = readFileSync(path.join(here, "action.yml"), "utf8").match(/echo "version=([0-9.]+)"/)?.[1];
  assert.ok(version, "action.yml states the version once");
  const text = readFileSync(path.join(here, "syft.sha256"), "utf8");
  assert.doesNotMatch(text, /\r/, "LF line ends only: the script would keep a CR in the file name and find no checksum");
  const listed = text.split("\n").filter((l) => l && !l.startsWith("#")).map((l) => l.split(/\s+/));
  assert.deepEqual(listed.map(([, name]) => name).sort(), ["darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64"].map((p) => `syft_${version}_${p}.tar.gz`));
  for (const [sha] of listed) assert.match(sha, /^[0-9a-f]{64}$/);
});
