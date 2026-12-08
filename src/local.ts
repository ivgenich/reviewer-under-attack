import { execFile } from "node:child_process";
import { stat } from "node:fs/promises";
import { basename, resolve } from "node:path";
import type { PullRequestSource } from "./review.ts";
import { ConfigError } from "./schema.ts";
import { OLD_GIT_HINT, assertCompleteTree, emptyTreeFor, gitChildEnv } from "./tools.ts";

// Local mode: the same review, fed from a local git repository instead of a GitHub pull request.
// It is a PullRequestSource like any other, so review() runs its normal head -> diff -> head
// sequence. Nothing here needs or sees GITHUB_TOKEN.

const GIT_TIMEOUT_MS = 60_000;
const GIT_MAX_BUFFER = 64 * 1024 * 1024;

export type LocalTarget = {
  // Absolute path of the repository the diff was built in and the tools read from.
  readonly repoPath: string;
  // Short name for the log and the prompt, e.g. "local:demo".
  readonly label: string;
  // What the user asked for, kept for display: "main...feature".
  readonly range: string;
  readonly baseSha: string;
  readonly headSha: string;
  readonly source: PullRequestSource;
};

// Each flag pins part of the output format that git config, attributes or the environment could
// otherwise change. The diff must look like GitHub's: the model counts line numbers in it, and
// post.ts and match.ts parse it.
const DIFF_FLAGS: readonly string[] = [
  "--no-color", // color.ui=always would put escape codes in the diff
  "--no-ext-diff", // diff.external / GIT_EXTERNAL_DIFF would replace git's output entirely
  "--no-textconv", // a textconv filter would show converted text instead of the file's lines
  "--src-prefix=a/", // diff.noprefix / diff.mnemonicPrefix would change the a/ b/ prefixes
  "--dst-prefix=b/",
  "--unified=3", // diff.context / GIT_DIFF_OPTS would change the context size
  "--inter-hunk-context=0", // diff.interHunkContext would merge nearby hunks
  "--no-relative", // diff.relative would strip the path prefix
  "--diff-algorithm=myers", // diff.algorithm would move hunk boundaries
  "--find-renames", // show renames the way GitHub does, whatever diff.renames says
  "--submodule=short", // diff.submodule=log/diff would add non-diff lines
  "-O/dev/null", // diff.orderFile would reorder files
];

// Settings passed with -c, for the few format options that have no command-line flag.
const CONFIG_OVERRIDES: readonly string[] = [
  "-c",
  "core.quotePath=false", // keep non-ASCII paths readable, so they match what the model writes
  "-c",
  "diff.suppressBlankEmpty=false", // keep the leading space on blank context lines
];

function reason(cause: unknown): string {
  return cause instanceof Error ? cause.message : String(cause);
}

// execFile, never exec: refs and paths are argv entries, so no shell parses them. The environment
// is tools.ts's: no inherited GIT_* variables, and no network (no lazy fetch from a partial clone).
// `attrSource` is the --attr-source argument once it is known: attributes are read from the empty
// tree, so the head branch's own .gitattributes, when it is checked out, cannot mark a changed file
// "-diff" and hide it from the diff (see EMPTY_TREE in tools.ts).
function git(args: readonly string[], cwd: string, attrSource: string | null = null): Promise<string> {
  return new Promise((settle, reject) => {
    execFile(
      "git",
      [...(attrSource === null ? [] : [attrSource]), ...CONFIG_OVERRIDES, ...args],
      { cwd, env: gitChildEnv(), timeout: GIT_TIMEOUT_MS, maxBuffer: GIT_MAX_BUFFER, encoding: "utf8", windowsHide: true },
      (error, stdout, stderr) => {
        if (error === null) {
          settle(stdout);
          return;
        }
        const failure = error as NodeJS.ErrnoException & { killed?: boolean };
        const what = `git ${args[0] ?? ""} in ${cwd}`;
        if (failure.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER") {
          reject(new ConfigError(`${what} printed more than ${GIT_MAX_BUFFER} bytes; the change is too large to review.`));
        } else if (failure.killed === true) {
          reject(new ConfigError(`${what} did not finish within ${GIT_TIMEOUT_MS} ms.`));
        } else {
          const detail = stderr.trim() || reason(failure);
          reject(new ConfigError(`${what} failed: ${detail}`));
        }
      },
    );
  });
}

// A ref starting with "-" would be read by git as an option, so it is rejected, not escaped.
function checkRef(ref: string, flag: string): void {
  if (ref.length === 0) throw new ConfigError(`${flag} is empty`);
  if (ref.startsWith("-")) throw new ConfigError(`${flag} ${JSON.stringify(ref)} starts with "-", which git would read as an option`);
  if (/[\0\n\r]/.test(ref)) throw new ConfigError(`${flag} ${JSON.stringify(ref)} contains a control character`);
}

async function resolveCommit(ref: string, flag: string, cwd: string): Promise<string> {
  let out: string;
  try {
    out = await git(["rev-parse", "--verify", "--quiet", `${ref}^{commit}`], cwd);
  } catch {
    throw new ConfigError(`${flag} ${JSON.stringify(ref)} does not name a commit in ${cwd}`);
  }
  const sha = out.trim();
  if (!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(sha)) {
    throw new ConfigError(`git rev-parse returned ${JSON.stringify(sha)} for ${flag} ${JSON.stringify(ref)}, which is not a commit id`);
  }
  return sha;
}

/**
 * Builds the diff for `base...head` in a local repository: the changes on head since it split
 * from base, which is what a GitHub pull request shows. Both refs are resolved to commit ids once,
 * here, so the diff and the head the tools read cannot drift apart while the review runs.
 */
export async function localTarget(repo: string, base: string, head: string): Promise<LocalTarget> {
  checkRef(base, "--base");
  checkRef(head, "--head");

  const repoPath = resolve(repo);
  let isDir = false;
  try {
    isDir = (await stat(repoPath)).isDirectory();
  } catch (cause) {
    throw new ConfigError(`--repo ${repoPath} cannot be read: ${reason(cause)}`);
  }
  if (!isDir) throw new ConfigError(`--repo ${repoPath} is not a directory`);

  try {
    await git(["rev-parse", "--git-dir"], repoPath);
  } catch (cause) {
    throw new ConfigError(`--repo ${repoPath} is not a git repository: ${reason(cause)}`);
  }

  // Checked once with a probe that names no file, so old git is told apart from any other failure
  // without reading the stderr of a later call.
  const attrSource = `--attr-source=${emptyTreeFor(await git(["rev-parse", "--show-object-format"], repoPath))}`;
  try {
    await git(["rev-parse", "--git-dir"], repoPath, attrSource);
  } catch (cause) {
    throw new ConfigError(`git cannot run with ${attrSource} in ${repoPath}: ${reason(cause)}. ${OLD_GIT_HINT}`);
  }

  const baseSha = await resolveCommit(base, "--base", repoPath);
  const headSha = await resolveCommit(head, "--head", repoPath);

  let mergeBase: string;
  try {
    mergeBase = (await git(["merge-base", baseSha, headSha], repoPath)).trim();
  } catch {
    throw new ConfigError(`--base ${base} and --head ${head} have no common ancestor in ${repoPath}, so there is no pull-request-style diff between them`);
  }

  // A partial clone lacking either side's objects stops here with a clear error; git itself never
  // fetches them (GIT_NO_LAZY_FETCH).
  await assertCompleteTree(repoPath, [mergeBase, headSha]);
  const diff = await git(["diff", ...DIFF_FLAGS, mergeBase, headSha, "--"], repoPath, attrSource);
  if (diff.trim().length === 0) {
    throw new ConfigError(
      `${base}...${head} changes nothing in ${repoPath} (head ${headSha.slice(0, 12)} adds no changes on top of its merge base with ${base}). Refusing to spend a model call on an empty diff.`,
    );
  }

  const source: PullRequestSource = {
    head: async () => headSha,
    diff: async () => diff,
  };

  return {
    repoPath,
    label: `local:${basename(repoPath)}`,
    range: `${base}...${head}`,
    baseSha: mergeBase,
    headSha,
    source,
  };
}
