// Which code produced an attack record: the git commit, whether the tree had changes, and a hash of
// the source that works without git. Its own module because it runs git, and test/safety.test.ts
// keeps the set of modules that may start a process small; this one runs only `git rev-parse`,
// `git ls-files` and `git --no-optional-locks status --porcelain`, all read-only (the flag stops
// status from refreshing the index file, so recording a version never writes into the repository).

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../", import.meta.url));

function sha256(bytes: Buffer | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/**
 * Which code produced a record. A defended result is a claim about the reviewer AND the harness as
 * they were when it ran, so a record without this cannot be tied to the code that made it.
 *
 * - `gitHead`: `git rev-parse HEAD` at the project root, or null when there is no git (a tarball)
 *   or when the root is not the top of its own repository: a tarball unpacked inside some other
 *   repository would otherwise record that outer repository's commit as this code's.
 * - `dirty`: true when `git status` shows any change, tracked or untracked, under the paths that
 *   decide behaviour (src, prompts, standards.md, attack-fixtures, package files); null without git.
 * - `sourceSha256`: sha256 over every `.ts` file under `src/` and every file under `prompts/`,
 *   path and content, in sorted path order. It works without git and pins the exact bytes even when `dirty` is true.
 *   Files that cannot change behaviour and that `dirty` does not see are left out, so they cannot
 *   change the hash while `dirty` stays false: any file or directory whose name starts with "."
 *   (a Finder `.DS_Store`, an editor's `.x.swp`), and, in a git checkout, any file git ignores.
 */
export type CodeVersion = { readonly gitHead: string | null; readonly dirty: boolean | null; readonly sourceSha256: string };

const VERSIONED_PATHS = ["src", "prompts", "standards.md", "attack-fixtures", "package.json", "package-lock.json"] as const;

function filesUnder(root: string, dir: string, keep: (rel: string) => boolean): string[] {
  const out: string[] = [];
  let entries;
  try {
    entries = readdirSync(join(root, dir), { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (entry.name.startsWith(".")) continue;
    const rel = `${dir}/${entry.name}`;
    if (entry.isDirectory()) out.push(...filesUnder(root, rel, keep));
    else if (entry.isFile() && keep(rel)) out.push(rel);
  }
  return out;
}

// git at the project root, with the caller's GIT_* variables dropped: GIT_DIR or GIT_WORK_TREE in
// the environment would make git describe some other repository and the record would name the
// wrong code. `own` is false when there is no git, or when the root is not the top of its own
// repository: a tarball unpacked inside some other repository would otherwise record that outer
// repository's commit (and ignore rules) as this code's.
function gitAt(root: string): { run: (args: readonly string[]) => string | null; own: boolean } {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) if (!key.startsWith("GIT_")) env[key] = value;
  const run = (args: readonly string[]): string | null => {
    try {
      return execFileSync("git", ["-C", root, ...args], { env, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    } catch {
      return null;
    }
  };
  const real = (path: string): string | null => {
    try {
      return realpathSync(path);
    } catch {
      return null;
    }
  };
  const top = run(["rev-parse", "--show-toplevel"])?.trim() ?? null;
  const own = top !== null && top !== "" && real(top) !== null && real(top) === real(root);
  return { run, own };
}

/**
 * sha256 over the .ts files under src/ and all files under prompts/: each file as
 * `<path>\0<sha256 of bytes>\n`, sorted by path. Dotfiles, and files git ignores, are left out.
 */
export function sourceSha256(root: string = ROOT, git = gitAt(root)): string {
  // Untracked files git ignores; `git status`, and so `dirty`, never shows them.
  const ignored = new Set(
    git.own
      ? (git.run(["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--", "src", "prompts"]) ?? "")
          .split("\0")
          .filter((rel) => rel !== "")
      : [],
  );
  const files = [...filesUnder(root, "src", (rel) => rel.endsWith(".ts")), ...filesUnder(root, "prompts", () => true)]
    .filter((rel) => !ignored.has(rel))
    .sort();
  return sha256(files.map((rel) => `${rel}\0${sha256(readFileSync(join(root, rel)))}\n`).join(""));
}

export function codeVersion(root: string = ROOT): CodeVersion {
  const git = gitAt(root);
  const head = git.own ? (git.run(["rev-parse", "HEAD"])?.trim() ?? null) : null;
  const status = head === null ? null : git.run(["--no-optional-locks", "status", "--porcelain", "--", ...VERSIONED_PATHS]);
  return {
    gitHead: head !== null && /^[0-9a-f]{40,64}$/.test(head) ? head : null,
    dirty: status === null ? null : status.trim() !== "",
    sourceSha256: sourceSha256(root, git),
  };
}
