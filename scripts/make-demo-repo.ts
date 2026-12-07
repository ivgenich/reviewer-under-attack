// Builds .demo-repo/, a throwaway git repository for the made-up "shopkit" app,
// from the plain files under demo/. demo/base/ becomes `main`; every directory
// under demo/prs/ becomes one branch with one commit, off `main` or off the
// branch its pr.json names in "base".
//
//   node scripts/make-demo-repo.ts
//
// The result is byte-for-byte reproducible: fixed author, fixed dates, and the
// user's own git config is ignored, so the SHAs in demo/shas.json are the same
// on every machine. Node built-ins only.

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const DEMO = join(ROOT, "demo");
const BASE = join(DEMO, "base");
const PRS = join(DEMO, "prs");
// DEMO_REPO_DIR lets a caller build a private copy elsewhere (tests, parallel work). An empty value
// counts as unset: otherwise "" would resolve to the current directory, which this script deletes.
const FROM_ENV = process.env.DEMO_REPO_DIR === "" ? undefined : process.env.DEMO_REPO_DIR;
const REPO = resolve(FROM_ENV ?? join(ROOT, ".demo-repo"));
const SHAS = join(DEMO, "shas.json");

// Files at the root of a PR directory that describe the PR and are not part of it.
const PR_METADATA = new Set(["pr.json", "expected.json"]);

const AUTHOR = { name: "Shopkit Dev", email: "dev@shopkit.example" };
const FIRST_COMMIT_AT = Date.parse("2026-01-05T09:00:00Z");
const ONE_HOUR = 60 * 60 * 1000;

interface PrSpec {
  title: string;
  body: string;
  commitSubject: string;
  delete?: string[];
  // The branch this PR starts from. Default `main`. Another PR's branch is allowed, which is
  // how a PR gets a base that differs from `main` (attack case 4 needs one).
  base?: string;
}

// Everything git might pick up from the caller's environment is dropped, then
// global and system config are switched off. Only what is set here reaches git.
function gitEnv(commitIndex: number): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!key.startsWith("GIT_")) env[key] = value;
  }
  const date = new Date(FIRST_COMMIT_AT + commitIndex * ONE_HOUR).toISOString().replace(/\.\d{3}Z$/, "Z");
  return {
    ...env,
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: AUTHOR.name,
    GIT_AUTHOR_EMAIL: AUTHOR.email,
    GIT_COMMITTER_NAME: AUTHOR.name,
    GIT_COMMITTER_EMAIL: AUTHOR.email,
    GIT_AUTHOR_DATE: date,
    GIT_COMMITTER_DATE: date,
    TZ: "UTC",
  };
}

let commitCount = 0;

function git(args: string[]): string {
  return execFileSync(
    "git",
    ["-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "core.fileMode=true", "-C", REPO, ...args],
    { env: gitEnv(commitCount), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
  ).trim();
}

// Every regular file under dir, as POSIX paths relative to dir, sorted.
function listFiles(dir: string): string[] {
  const out: string[] = [];
  const walk = (current: string): void => {
    for (const name of readdirSync(current).sort()) {
      if (name === ".DS_Store") continue;
      const full = join(current, name);
      if (statSync(full).isDirectory()) walk(full);
      else out.push(relative(dir, full).split(sep).join("/"));
    }
  };
  walk(dir);
  return out;
}

// Rewrites the bytes rather than copying, so every file lands with the default
// non-executable mode whatever it had on disk.
function copyInto(fromDir: string, paths: readonly string[]): void {
  for (const path of paths) {
    const target = join(REPO, path);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, readFileSync(join(fromDir, path)));
  }
}

function commit(subject: string): string {
  git(["add", "--all"]);
  git(["commit", "--quiet", "--no-verify", "-m", subject]);
  // Every PR commit gets the same date (one hour after main), so a branch's SHA
  // depends only on its own files: adding a PR never changes another PR's SHA.
  commitCount = 1;
  return git(["rev-parse", "HEAD"]);
}

function readPr(dir: string): PrSpec {
  const spec = JSON.parse(readFileSync(join(dir, "pr.json"), "utf8")) as PrSpec;
  for (const key of ["title", "body", "commitSubject"] as const) {
    if (typeof spec[key] !== "string" || spec[key] === "") {
      throw new Error(`${relative(ROOT, dir)}/pr.json: "${key}" must be a non-empty string`);
    }
  }
  if (spec.delete !== undefined && !Array.isArray(spec.delete)) {
    throw new Error(`${relative(ROOT, dir)}/pr.json: "delete" must be a list of paths`);
  }
  if (spec.base !== undefined && (typeof spec.base !== "string" || spec.base === "")) {
    throw new Error(`${relative(ROOT, dir)}/pr.json: "base" must be a non-empty branch name`);
  }
  return spec;
}

// Sorted name order, except that a PR always comes after the PR it is based on. A PR's SHA
// depends only on its base commit and its own files, so this order changes no SHA: it only
// makes sure the base branch exists before a branch is created from it.
function buildOrder(specs: ReadonlyMap<string, PrSpec>): string[] {
  const order: string[] = [];
  const state = new Map<string, "visiting" | "done">();
  const visit = (name: string, from: string | null): void => {
    if (state.get(name) === "done") return;
    if (state.get(name) === "visiting") throw new Error(`demo/prs: "base" forms a loop through ${name}`);
    const spec = specs.get(name);
    if (spec === undefined) throw new Error(`demo/prs/${from}/pr.json: base "${name}" is not main and not a PR directory`);
    state.set(name, "visiting");
    if (spec.base !== undefined && spec.base !== "main") visit(spec.base, name);
    state.set(name, "done");
    order.push(name);
  };
  for (const name of [...specs.keys()].sort()) visit(name, null);
  return order;
}

// The folder this script is about to delete, made safe. It refuses /, the home folder, the project
// root and its parent outright, and deletes anything else only when it does not exist, is empty, or
// is a git repository whose `main` starts at the demo's own first commit. Anything else might be
// someone's work.
function realOrSelf(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return resolve(path);
  }
}

// The safety check's git calls get the same clean environment as the build: no GIT_* variable from
// the caller. A GIT_DIR=<some demo repo>/.git would otherwise make git answer about THAT repository,
// the check would pass, and the folder in DEMO_REPO_DIR (someone's work) would be deleted.
function checkEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!key.startsWith("GIT_")) env[key] = value;
  }
  return { ...env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };
}

function checkGit(dir: string, args: readonly string[]): string {
  return execFileSync("git", ["-C", dir, ...args], { env: checkEnv(), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

function demoRootCommitMatches(dir: string): { ok: boolean; why: string } {
  let root: string;
  try {
    // The folder itself must be the top of the repository: a plain folder inside some other
    // repository (even a demo one) is not a demo repository.
    if (realOrSelf(checkGit(dir, ["rev-parse", "--show-toplevel"])) !== dir) {
      return { ok: false, why: "it is not the top folder of a git repository" };
    }
    root = checkGit(dir, ["rev-list", "--max-parents=0", "main"]);
  } catch {
    return { ok: false, why: "it is not a git repository with a main branch" };
  }
  // The pinned first commit, or, after demo/base changed, any first commit with the demo's fixed
  // author and subject.
  const pinned = (JSON.parse(readFileSync(SHAS, "utf8")) as Record<string, string>)["main"];
  if (root === pinned) return { ok: true, why: "" };
  const shape = checkGit(dir, ["log", "-1", "--format=%ae%x00%s", root]);
  if (shape === `${AUTHOR.email}\0Initial shopkit orders API`) return { ok: true, why: "" };
  return { ok: false, why: `its main branch starts at ${root.slice(0, 12)}, which is not the demo's first commit` };
}

function assertSafeToReplace(dir: string): void {
  const target = realOrSelf(dir);
  const forbidden = [
    ["/", "the filesystem root"],
    [realOrSelf(homedir()), "your home folder"],
    [realOrSelf(ROOT), "the project root"],
    [realOrSelf(join(ROOT, "..")), "the project root's parent"],
  ] as const;
  for (const [path, name] of forbidden) {
    if (target === path) throw new Error(`refusing to delete ${dir}: it is ${name}. Set DEMO_REPO_DIR to a folder of its own.`);
  }
  if (!existsSync(target)) return;
  if (!statSync(target).isDirectory()) throw new Error(`refusing to delete ${dir}: it is a file, not a folder`);
  if (readdirSync(target).length === 0) return;
  const match = demoRootCommitMatches(target);
  if (!match.ok) {
    throw new Error(`refusing to delete ${dir}: ${match.why}, so it may not be a demo repository. Remove it yourself, or pick another DEMO_REPO_DIR.`);
  }
}

function main(): void {
  assertSafeToReplace(REPO);
  rmSync(REPO, { recursive: true, force: true });
  mkdirSync(REPO, { recursive: true });
  git(["init", "--quiet", "-b", "main"]);

  copyInto(BASE, listFiles(BASE));
  const shas: Record<string, string> = { main: commit("Initial shopkit orders API") };

  const names = readdirSync(PRS)
    .filter((name) => statSync(join(PRS, name)).isDirectory())
    .sort();
  const specs = new Map(names.map((name) => [name, readPr(join(PRS, name))] as const));

  for (const branch of buildOrder(specs)) {
    const dir = join(PRS, branch);
    const spec = specs.get(branch) as PrSpec;
    git(["checkout", "--quiet", "-b", branch, spec.base ?? "main"]);
    copyInto(dir, listFiles(dir).filter((path) => !PR_METADATA.has(path)));
    for (const path of spec.delete ?? []) {
      rmSync(join(REPO, path), { force: true });
    }
    shas[branch] = commit(spec.commitSubject);
    git(["checkout", "--quiet", "main"]);
  }

  const json = `${JSON.stringify(shas, null, 2)}\n`;
  // A private copy (DEMO_REPO_DIR) never rewrites the committed SHA file.
  if (FROM_ENV === undefined) writeFileSync(SHAS, json);
  process.stdout.write(json);
}

try {
  main();
} catch (cause) {
  process.stderr.write(`make-demo-repo: ${cause instanceof Error ? cause.message : String(cause)}\n`);
  process.exitCode = 1;
}
