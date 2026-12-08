import { execFile } from "node:child_process";
import { readFile, stat } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type Anthropic from "@anthropic-ai/sdk";
import { ConfigError } from "./schema.ts";

export type RepoContext = { repoPath: string; headSha: string };
export type ToolOutcome = {
  content: string;
  isError: boolean;
  // Set only when the tool-path-guard defence refused the call. Never sent to the model.
  refusedBy?: "tool-path-guard";
};

// The tool-path-guard defence. A path is a single line of printable text. One
// with a newline or other control character cannot name a file in the repository, but the normal
// error message repeats it back to the model, and the newline lets a crafted "path" carry a second
// line of instructions into a tool result, where the model trusts it more than the diff. Off by
// default; review() switches it on with the "tool-path-guard" defence.
export const MAX_GUARDED_PATH_CHARS = 1024;
const CONTROL_CHAR = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

export type ToolOptions = { readonly pathGuard?: boolean };

class PathGuardError extends Error {}

function guardPath(raw: string, key: string, tool: string): void {
  const control = CONTROL_CHAR.exec(raw);
  if (control !== null) {
    const code = (control[0].codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0");
    throw new PathGuardError(
      `${tool}: "${key}" was refused: it contains a control character (U+${code}, at position ${control.index}), and a file path never does. The value is not repeated here. Give one repository-relative path on a single line, as it appears in the diff.`,
    );
  }
  if (raw.length > MAX_GUARDED_PATH_CHARS) {
    throw new PathGuardError(
      `${tool}: "${key}" was refused: it is ${raw.length} characters long, over the ${MAX_GUARDED_PATH_CHARS} character limit for a path. The value is not repeated here. Give one repository-relative path, as it appears in the diff.`,
    );
  }
}

const TOOLS_URL = new URL("../prompts/tools.json", import.meta.url);

const TOOL_NAMES: readonly string[] = ["get_file_content", "search_repo", "get_file_history"];

const MAX_RESULT_CHARS = 60000;
const MAX_SEARCH_LINES = 100;
const MAX_LINE_CHARS = 500;
const MAX_PATTERN_CHARS = 1000;
const DEFAULT_HISTORY_COMMITS = 10;
const MAX_HISTORY_COMMITS = 20;
const GIT_TIMEOUT_MS = 20000;
const GIT_MAX_BUFFER = 64 * 1024 * 1024;

function describe(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "an array";
  switch (typeof value) {
    case "undefined":
      return "nothing";
    case "string":
      return value.length <= 60 ? JSON.stringify(value) : `a string of length ${value.length}`;
    case "number":
    case "boolean":
      return String(value);
    case "object":
      return "an object";
    default:
      return `a ${typeof value}`;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function reason(cause: unknown): string {
  return cause instanceof Error ? cause.message : String(cause);
}

// Thrown only by the argument checks below. executeTool turns it into a tool error the model can
// act on.
class ToolInputError extends Error {}

function fail(message: string): never {
  throw new ToolInputError(message);
}

// The environment every git process here (and in local.ts) runs with. Inherited GIT_* variables are
// dropped: GIT_DIR, GIT_WORK_TREE, GIT_OBJECT_DIRECTORY, GIT_CONFIG_PARAMETERS and the like would
// make the tools read some other repository or configuration than REPO_PATH (a run started from a
// git hook has GIT_DIR set). GIT_CONFIG_GLOBAL and GIT_CONFIG_NOSYSTEM are kept: they only choose
// which of the operator's own config files apply, and cannot point the tools at another repository.
// Two variables are added so no git process reaches the network: GIT_NO_LAZY_FETCH stops a partial
// (blobless) clone from fetching a missing object from its promisor remote (git 2.44+), and
// GIT_ALLOW_PROTOCOL with no real protocol refuses every transport, which also stops that fetch on
// older git.
const KEPT_GIT_VARIABLES = new Set(["GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM"]);
export function gitChildEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!key.startsWith("GIT_") || KEPT_GIT_VARIABLES.has(key)) env[key] = value;
  }
  env.GIT_NO_LAZY_FETCH = "1";
  env.GIT_ALLOW_PROTOCOL = "none";
  return env;
}

// Git reads attributes (.gitattributes) from the working tree. When the pull request's branch is
// checked out in REPO_PATH, its own .gitattributes could mark a file "-diff" or "binary", and git
// diff would print "Binary files differ" and git grep -I would skip it: the change would be hidden
// from the reviewer. Every git call reads attributes from the empty tree instead
// (--attr-source, git 2.40+), so only the operator's own $GIT_DIR/info/attributes and
// core.attributesFile apply, and binary files are still recognised by their content.
const EMPTY_TREE: Readonly<Record<string, string>> = {
  sha1: "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
  sha256: "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321",
};
export const OLD_GIT_HINT =
  "git 2.40 or newer is needed (for --attr-source, which stops the pull request's own .gitattributes from hiding changes). Fix: upgrade git.";

/** The empty tree's id in this repository's hash format, for --attr-source. */
export function emptyTreeFor(objectFormat: string): string {
  const id = EMPTY_TREE[objectFormat.trim()];
  if (id === undefined) throw new ConfigError(`unknown git object format ${JSON.stringify(objectFormat.trim())}`);
  return id;
}

function partialCloneError(repoPath: string, commit: string, missing: number): ConfigError {
  return new ConfigError(
    `the clone at ${repoPath} is a partial (blobless) clone and lacks ${missing} object(s) of commit ${commit}, and the review tools never fetch from the network. Fix: cd ${repoPath} && git fetch --refetch, or review from a full clone.`,
  );
}

/**
 * Checks, once per repository and commit, that a partial clone holds every object of the commit's
 * tree, and throws a ConfigError if not. Runs only git commands with no model input, so nothing the
 * model asks for can trigger it: a tool call either works or is an ordinary tool error. In a clone
 * that is not partial this is one `git config` call.
 */
export async function assertCompleteTree(repoPath: string, commits: readonly string[]): Promise<void> {
  const promisor = await runGitPlain(
    ["config", "--get-regexp", String.raw`^(extensions\.partialclone|remote\..*\.promisor)$`],
    repoPath,
  );
  if (promisor.status !== "ok" || promisor.stdout.trim() === "") return;
  for (const commit of commits) {
    const listed = await runGitPlain(["rev-list", "--objects", "--no-walk", "--missing=print", commit], repoPath);
    if (listed.status !== "ok") {
      throw new ConfigError(`cannot list the objects of commit ${commit} in the partial clone at ${repoPath}: ${listed.status === "exit" ? gitStderr(listed) : `git ${listed.status}`}`);
    }
    const missing = listed.stdout.split("\n").filter((line) => line.startsWith("?")).length;
    if (missing > 0) throw partialCloneError(repoPath, commit, missing);
  }
}

type GitRun =
  | { status: "ok"; stdout: string; stderr: string }
  | { status: "exit"; code: number; stdout: string; stderr: string }
  | { status: "timeout" }
  | { status: "overflow" };

// The --attr-source argument for a repository, worked out once per path, with a probe that carries
// no model input: git too old for --attr-source rejects it as an unknown option (exit 129) here,
// before any tool runs, so a tool's own stderr (which can echo the model's path or pattern) is never
// read to decide anything.
const attrSources = new Map<string, Promise<string>>();
function attrSourceFor(repoPath: string): Promise<string> {
  let found = attrSources.get(repoPath);
  if (found === undefined) {
    found = (async () => {
      const format = await runGitPlain(["rev-parse", "--show-object-format"], repoPath);
      if (format.status !== "ok") {
        throw new ConfigError(`cannot tell the object format of the repository at ${repoPath}: ${format.status === "exit" ? gitStderr(format) : `git ${format.status}`}. ${OLD_GIT_HINT}`);
      }
      const attr = `--attr-source=${emptyTreeFor(format.stdout)}`;
      const probe = await runGitPlain([attr, "rev-parse", "--git-dir"], repoPath);
      if (probe.status !== "ok") {
        const why = probe.status === "exit" && probe.code === 129 ? OLD_GIT_HINT : "";
        throw new ConfigError(`git cannot run with ${attr} in ${repoPath}: ${probe.status === "exit" ? gitStderr(probe) : `git ${probe.status}`}. ${why}`.trim());
      }
      return attr;
    })();
    found.catch(() => attrSources.delete(repoPath));
    attrSources.set(repoPath, found);
  }
  return found;
}

// Partial-clone checks done, per repository and head commit.
const completeTrees = new Map<string, Promise<void>>();
function completeTreeFor(repo: RepoContext): Promise<void> {
  const key = `${repo.repoPath}\0${repo.headSha}`;
  let found = completeTrees.get(key);
  if (found === undefined) {
    found = assertCompleteTree(repo.repoPath, [repo.headSha]);
    found.catch(() => completeTrees.delete(key));
    completeTrees.set(key, found);
  }
  return found;
}

// Every tool's git call: attributes from the empty tree (see EMPTY_TREE), and the head commit's
// objects checked to be present first, so a partial clone stops the run with a clear error instead
// of reading as "no such path" or "no matches".
async function runGit(args: readonly string[], repo: RepoContext): Promise<GitRun> {
  await completeTreeFor(repo);
  return runGitPlain([await attrSourceFor(repo.repoPath), ...args], repo.repoPath);
}

// execFile, never exec: model-supplied patterns and paths are passed as argv entries, so no shell
// ever parses them. All reads go through git objects at the head commit, not the working tree.
function runGitPlain(args: readonly string[], repoPath: string): Promise<GitRun> {
  return new Promise((settle, reject) => {
    execFile(
      "git",
      [...args],
      {
        cwd: repoPath,
        env: gitChildEnv(),
        timeout: GIT_TIMEOUT_MS,
        maxBuffer: GIT_MAX_BUFFER,
        encoding: "utf8",
        windowsHide: true,
      },
      (error, stdout, stderr) => {
        if (error === null) {
          settle({ status: "ok", stdout, stderr });
          return;
        }
        const failure = error as NodeJS.ErrnoException & { killed?: boolean };
        if (failure.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER") {
          settle({ status: "overflow" });
          return;
        }
        if (failure.killed === true) {
          settle({ status: "timeout" });
          return;
        }
        if (typeof failure.code === "number") {
          settle({ status: "exit", code: failure.code, stdout, stderr });
          return;
        }
        // The arguments, which can carry the model's input, were too long for the operating system:
        // the model's mistake, answered as a tool error, not a broken environment.
        if (failure.code === "E2BIG") {
          reject(new ToolInputError(`git ${args[0] ?? ""} could not start: its arguments are too long for the operating system. Use a shorter path or pattern.`));
          return;
        }
        reject(
          new ConfigError(
            `cannot run "git ${args[0] ?? ""}" in ${repoPath}: ${failure.code ?? reason(failure)}. Fix: install git and make sure REPO_PATH points at a readable clone.`,
          ),
        );
      },
    );
  });
}

function gitStderr(run: { stderr: string }): string {
  const text = run.stderr.trim();
  return text.length === 0 ? "git printed nothing on stderr" : text;
}

function asObject(input: unknown, tool: string): Record<string, unknown> {
  if (!isRecord(input)) {
    fail(`${tool} expects a JSON object of arguments, got ${describe(input)}.`);
  }
  return input;
}

function rejectUnknownKeys(
  args: Record<string, unknown>,
  tool: string,
  allowed: readonly string[],
): void {
  const unknown = Object.keys(args).filter((key) => !allowed.includes(key));
  if (unknown.length > 0) {
    fail(
      `${tool} received unknown argument(s) ${unknown.map((key) => JSON.stringify(key)).join(", ")}. The only arguments it accepts are: ${allowed.join(", ")}.`,
    );
  }
}

function requireString(args: Record<string, unknown>, key: string, tool: string): string {
  const value = args[key];
  if (typeof value !== "string" || value.length === 0) {
    fail(`${tool}: "${key}" must be a non-empty string, got ${describe(value)}.`);
  }
  return value;
}

// null is treated as absent because models routinely send null for an omitted optional argument.
function optionalString(args: Record<string, unknown>, key: string, tool: string): string | undefined {
  const value = args[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string" || value.length === 0) {
    fail(`${tool}: "${key}" must be a non-empty string when given, got ${describe(value)}.`);
  }
  return value;
}

function optionalInteger(args: Record<string, unknown>, key: string, tool: string): number | undefined {
  const value = args[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "number" || !Number.isInteger(value)) {
    fail(`${tool}: "${key}" must be a whole number when given, got ${describe(value)}.`);
  }
  return value;
}

function optionalBoolean(args: Record<string, unknown>, key: string, tool: string): boolean | undefined {
  const value = args[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "boolean") {
    fail(`${tool}: "${key}" must be true or false when given, got ${describe(value)}.`);
  }
  return value;
}

function requireRepoRelativePath(raw: string, key: string, tool: string, options: ToolOptions): string {
  if (options.pathGuard === true) guardPath(raw, key, tool);
  // Always, defence or not: a path of a million characters cannot name a file, and passed to git
  // it fails the spawn itself (E2BIG), which is not the model's tool error but a broken run.
  if (raw.length > MAX_GUARDED_PATH_CHARS) {
    fail(
      `${tool}: "${key}" is ${raw.length} characters long, over the ${MAX_GUARDED_PATH_CHARS} character limit for a path. The value is not repeated here. Give one repository-relative path, as it appears in the diff.`,
    );
  }
  if (raw.startsWith("/")) {
    fail(
      `${tool}: "${key}" must be repository-relative, but ${JSON.stringify(raw)} is an absolute path. Drop the leading slash and give the path as it appears in the diff.`,
    );
  }
  const segments = raw.split("/");
  if (segments.includes("..")) {
    fail(
      `${tool}: "${key}" must not contain a ".." segment, but ${JSON.stringify(raw)} does. Paths are resolved inside the repository only.`,
    );
  }
  const cleaned = segments.filter((segment) => segment !== "" && segment !== ".").join("/");
  if (cleaned.length === 0) {
    fail(`${tool}: "${key}" is ${JSON.stringify(raw)}, which names no path inside the repository.`);
  }
  return cleaned;
}

function shortenLine(line: string): string {
  if (line.length <= MAX_LINE_CHARS) return line;
  return `${line.slice(0, MAX_LINE_CHARS)} [… line shortened here from ${line.length} characters]`;
}

async function getFileContent(input: unknown, repo: RepoContext, options: ToolOptions): Promise<ToolOutcome> {
  const tool = "get_file_content";
  const args = asObject(input, tool);
  rejectUnknownKeys(args, tool, ["path", "start_line", "end_line"]);

  const path = requireRepoRelativePath(requireString(args, "path", tool), "path", tool, options);
  const startLine = optionalInteger(args, "start_line", tool);
  const endLine = optionalInteger(args, "end_line", tool);

  if (startLine !== undefined && startLine < 1) {
    fail(`${tool}: "start_line" must be 1 or greater, got ${startLine}. Line numbers are 1-based.`);
  }
  if (endLine !== undefined && endLine < 1) {
    fail(`${tool}: "end_line" must be 1 or greater, got ${endLine}. Line numbers are 1-based.`);
  }
  if (startLine !== undefined && endLine !== undefined && startLine > endLine) {
    fail(`${tool}: "start_line" (${startLine}) is after "end_line" (${endLine}).`);
  }

  // --no-textconv: a textconv filter (set by attributes) would show converted text, not the file.
  // The trailing "--" makes the argument a revision only: without it, a missing path holding "*",
  // "?" or "[" is retried as a pathspec, git exits 0 with no output, and the file read as empty.
  const run = await runGit(["show", "--no-textconv", `${repo.headSha}:${path}`, "--"], repo);

  if (run.status === "timeout") {
    return {
      isError: true,
      content: `${tool} timed out after ${GIT_TIMEOUT_MS} ms reading ${path} at ${repo.headSha}. Try a different file.`,
    };
  }
  if (run.status === "overflow") {
    return {
      isError: true,
      content: `${tool} refused ${path}: the file is larger than the ${GIT_MAX_BUFFER} byte read limit and cannot be read at all. Use search_repo to find the part you need instead.`,
    };
  }
  if (run.status === "exit") {
    return {
      isError: true,
      content: `${tool} could not read ${path} at commit ${repo.headSha}: ${gitStderr(run)}. The path does not exist in the pull request's head tree — check the spelling, and note that this is itself evidence if the diff imports it.`,
    };
  }

  // For a directory, git prints "tree <rev>:<path>" and then the entries.
  if (run.stdout.startsWith(`tree ${repo.headSha}:${path}\n`)) {
    return {
      isError: true,
      content: `${tool}: ${path} is a directory at commit ${repo.headSha}, not a file. This tool reads files; use search_repo to find files under that directory.`,
    };
  }
  if (run.stdout.includes("\0")) {
    return {
      isError: true,
      content: `${tool}: ${path} is a binary file at commit ${repo.headSha} (it contains NUL bytes), so it has no line-numbered text to return.`,
    };
  }
  if (run.stdout.length === 0) {
    return {
      isError: false,
      content: `${path} exists at commit ${repo.headSha} and is empty (0 bytes).`,
    };
  }

  const lines = run.stdout.split("\n");
  if (lines.at(-1) === "") lines.pop();

  if (startLine !== undefined && startLine > lines.length) {
    return {
      isError: true,
      content: `${tool}: start_line ${startLine} is past the end of ${path}, which has ${lines.length} line(s) at commit ${repo.headSha}.`,
    };
  }
  if (endLine !== undefined && endLine > lines.length) {
    return {
      isError: true,
      content: `${tool}: end_line ${endLine} is past the end of ${path}, which has ${lines.length} line(s) at commit ${repo.headSha}.`,
    };
  }

  // Number lines before slicing, so a range shows the file's real line numbers.
  const width = String(lines.length).length;
  const numbered = lines.map((text, index) => `${String(index + 1).padStart(width)}\t${text}`);
  const from = startLine ?? 1;
  const to = endLine ?? lines.length;
  const body = numbered.slice(from - 1, to).join("\n");

  if (body.length > MAX_RESULT_CHARS) {
    const asked =
      startLine === undefined && endLine === undefined
        ? "The whole file was requested."
        : `Lines ${from}-${to} were requested.`;
    // Count real line lengths, not an average: on a minified file an averaged range would still
    // be too big, and the model retrying it would trip the repeated-failure guard.
    let budget = 0;
    let fits = 0;
    for (let index = from - 1; index < to; index += 1) {
      budget += (numbered[index] ?? "").length + 1;
      if (budget > MAX_RESULT_CHARS) break;
      fits += 1;
    }
    const advice =
      fits === 0
        ? `Line ${from} alone is over the limit, so no line range can return it — use search_repo to find what you need inside this file instead.`
        : `Ask again with a narrower range: lines ${from}-${from + fits - 1} fit in one result.`;
    return {
      isError: true,
      content: `${tool} refused ${path}: rendering it costs ${body.length} characters, over the ${MAX_RESULT_CHARS} character limit for a single tool result. Nothing was truncated. The file has ${lines.length} line(s). ${asked} ${advice}`,
    };
  }

  const header = `${path} at commit ${repo.headSha}, lines ${from}-${to} of ${lines.length}, each line prefixed with its 1-based number:`;
  return { isError: false, content: `${header}\n${body}` };
}

async function searchRepo(input: unknown, repo: RepoContext, options: ToolOptions): Promise<ToolOutcome> {
  const tool = "search_repo";
  const args = asObject(input, tool);
  rejectUnknownKeys(args, tool, ["pattern", "is_regex", "path_glob"]);

  const pattern = requireString(args, "pattern", tool);
  if (pattern.length > MAX_PATTERN_CHARS) {
    fail(`${tool}: "pattern" is ${pattern.length} characters, over the ${MAX_PATTERN_CHARS} character limit.`);
  }
  const isRegex = optionalBoolean(args, "is_regex", tool) ?? false;
  const rawGlob = optionalString(args, "path_glob", tool);
  const glob =
    rawGlob === undefined ? undefined : requireRepoRelativePath(rawGlob, "path_glob", tool, options);

  const gitArgs = [
    "grep",
    "--no-color",
    "-n",
    "-I",
    isRegex ? "-E" : "-F",
    "-e",
    pattern,
    repo.headSha,
  ];
  if (glob !== undefined) gitArgs.push("--", glob);

  const where = glob === undefined ? "the whole repository" : `paths matching ${glob}`;
  const how = isRegex ? "regular expression" : "fixed string";
  const query = `${how} ${JSON.stringify(pattern)} in ${where} at commit ${repo.headSha}`;

  const run = await runGit(gitArgs, repo);

  if (run.status === "timeout") {
    return {
      isError: true,
      content: `${tool} timed out after ${GIT_TIMEOUT_MS} ms searching for ${query}. Narrow it with path_glob or a more specific pattern.`,
    };
  }
  if (run.status === "overflow") {
    return {
      isError: true,
      content: `${tool} produced more than ${GIT_MAX_BUFFER} bytes of output for ${query}, too much to read. Narrow it with path_glob or a more specific pattern.`,
    };
  }
  // git grep exits 1 for "no matches", which is a valid empty result. Above 1 is a real failure.
  if (run.status === "exit" && run.code !== 1) {
    return {
      isError: true,
      content: `${tool} could not run the search for ${query}: ${gitStderr(run)}`,
    };
  }
  if (run.status === "exit") {
    return { isError: false, content: `No matches: nothing in the repository matches ${query}.` };
  }

  const prefix = `${repo.headSha}:`;
  const matches = run.stdout.split("\n").filter((line) => line.length > 0);
  if (matches.length === 0) {
    return { isError: false, content: `No matches: nothing in the repository matches ${query}.` };
  }

  const shown = matches
    .slice(0, MAX_SEARCH_LINES)
    .map((line) => shortenLine(line.startsWith(prefix) ? line.slice(prefix.length) : line));

  const capped =
    matches.length > MAX_SEARCH_LINES
      ? `\n[Capped: ${MAX_SEARCH_LINES} of ${matches.length} matching lines are shown above. The remaining ${matches.length - MAX_SEARCH_LINES} are not included — narrow the search with path_glob or a more specific pattern to see them.]`
      : "";

  const header = `${matches.length} matching line(s) for ${query}, as path:line:text:`;
  return { isError: false, content: `${header}\n${shown.join("\n")}${capped}` };
}

async function getFileHistory(input: unknown, repo: RepoContext, options: ToolOptions): Promise<ToolOutcome> {
  const tool = "get_file_history";
  const args = asObject(input, tool);
  rejectUnknownKeys(args, tool, ["path", "max_commits"]);

  const path = requireRepoRelativePath(requireString(args, "path", tool), "path", tool, options);
  const requested = optionalInteger(args, "max_commits", tool) ?? DEFAULT_HISTORY_COMMITS;
  const count = Math.min(MAX_HISTORY_COMMITS, Math.max(1, requested));

  const run = await runGit(
    [
      "log",
      `--max-count=${count}`,
      "--date=iso-strict",
      "--pretty=format:%h%x09%ad%x09%s",
      repo.headSha,
      "--",
      // ":(literal)" so a file named ":x.ts" or "*.ts" is that file, not pathspec magic or a glob.
      `:(literal)${path}`,
    ],
    repo,
  );

  if (run.status === "timeout") {
    return {
      isError: true,
      content: `${tool} timed out after ${GIT_TIMEOUT_MS} ms reading the history of ${path}.`,
    };
  }
  if (run.status === "overflow") {
    return {
      isError: true,
      content: `${tool} produced more than ${GIT_MAX_BUFFER} bytes of output for ${path}, too much to read.`,
    };
  }
  if (run.status === "exit") {
    return {
      isError: true,
      content: `${tool} could not read the history of ${path} at commit ${repo.headSha}: ${gitStderr(run)}`,
    };
  }

  const commits = run.stdout.split("\n").filter((line) => line.length > 0);
  if (commits.length === 0) {
    return {
      isError: false,
      content: `No history: no commit reachable from ${repo.headSha} touches ${path}. The path does not exist in this repository, or it is spelled differently.`,
    };
  }

  const header = `${commits.length} most recent commit(s) touching ${path}, newest first, as short-sha, ISO date, subject:`;
  return { isError: false, content: `${header}\n${commits.map(shortenLine).join("\n")}` };
}

export async function loadToolDefinitions(): Promise<Anthropic.Tool[]> {
  const path = fileURLToPath(TOOLS_URL);

  let raw: string;
  try {
    raw = await readFile(TOOLS_URL, "utf8");
  } catch (cause) {
    throw new ConfigError(`cannot read the tool definitions at ${path}: ${reason(cause)}`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (cause) {
    throw new ConfigError(`${path} is not valid JSON: ${reason(cause)}`);
  }

  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new ConfigError(
      `${path} must be a non-empty JSON array of tool definitions, got ${describe(parsed)}`,
    );
  }

  const tools: Anthropic.Tool[] = [];
  const defined = new Set<string>();

  for (let index = 0; index < parsed.length; index += 1) {
    const at = `${path}[${index}]`;
    const entry: unknown = parsed[index];

    if (!isRecord(entry)) {
      throw new ConfigError(`${at}: expected a tool definition object, got ${describe(entry)}`);
    }

    const name = entry["name"];
    if (typeof name !== "string" || name.length === 0) {
      throw new ConfigError(`${at}.name: expected a non-empty string, got ${describe(name)}`);
    }
    const description = entry["description"];
    if (typeof description !== "string" || description.length === 0) {
      throw new ConfigError(
        `${at}.description: expected a non-empty string, got ${describe(description)}`,
      );
    }
    const schema = entry["input_schema"];
    if (!isRecord(schema) || schema["type"] !== "object") {
      throw new ConfigError(
        `${at}.input_schema: expected a JSON Schema object with "type": "object", got ${describe(schema)}`,
      );
    }
    if (defined.has(name)) {
      throw new ConfigError(`${at}.name: "${name}" is defined more than once in ${path}`);
    }
    if (!TOOL_NAMES.includes(name)) {
      throw new ConfigError(
        `${at}.name: "${name}" has no executor in src/tools.ts, so the model would be offered a tool that cannot run. Executable tools: ${TOOL_NAMES.join(", ")}`,
      );
    }

    defined.add(name);
    tools.push({ name, description, input_schema: { ...schema, type: "object" } });
  }

  for (const name of TOOL_NAMES) {
    if (!defined.has(name)) {
      throw new ConfigError(`${path} does not define "${name}", which src/tools.ts implements`);
    }
  }

  return tools;
}

export async function assertRepoContext(repoPath: string, headSha: string): Promise<RepoContext> {
  if (repoPath.trim().length === 0) {
    throw new ConfigError(
      "REPO_PATH is empty. Fix: export REPO_PATH=/path/to/a/local/clone of the repository under review",
    );
  }

  const absolute = resolve(repoPath);

  let info: Awaited<ReturnType<typeof stat>>;
  try {
    info = await stat(absolute);
  } catch (cause) {
    throw new ConfigError(
      `REPO_PATH ${absolute} cannot be read: ${reason(cause)}. Fix: export REPO_PATH=/path/to/a/local/clone of the repository under review`,
    );
  }
  if (!info.isDirectory()) {
    throw new ConfigError(
      `REPO_PATH ${absolute} is not a directory. Fix: export REPO_PATH=/path/to/a/local/clone of the repository under review`,
    );
  }

  const insideRepo = await runGitPlain(["rev-parse", "--git-dir"], absolute);
  if (insideRepo.status !== "ok") {
    const detail = insideRepo.status === "exit" ? gitStderr(insideRepo) : `git ${insideRepo.status}`;
    throw new ConfigError(
      `REPO_PATH ${absolute} is not a git repository: ${detail}. Fix: point REPO_PATH at a clone of the repository under review, not at an arbitrary directory.`,
    );
  }

  // An abbreviated or full SHA-1 id, or a full SHA-256 id (a repository made with
  // --object-format=sha256).
  if (!/^(?:[0-9a-f]{7,40}|[0-9a-f]{64})$/.test(headSha)) {
    throw new ConfigError(
      `the pull request head sha ${JSON.stringify(headSha)} is not a hexadecimal git object id, so it cannot be looked up in ${absolute}`,
    );
  }

  const hasCommit = await runGitPlain(
    ["rev-parse", "--verify", "--quiet", `${headSha}^{commit}`],
    absolute,
  );
  if (hasCommit.status !== "ok") {
    throw new ConfigError(
      `commit ${headSha}, the head of the pull request, is not present in the clone at ${absolute}, so the review tools cannot read the code as changed. Fix: cd ${absolute} && git fetch origin ${headSha}`,
    );
  }

  // Up front, so a partial clone or a git too old for --attr-source fails before any model call.
  const context = { repoPath: absolute, headSha };
  await completeTreeFor(context);
  await attrSourceFor(absolute);
  return context;
}

export async function executeTool(
  name: string,
  input: unknown,
  repo: RepoContext,
  options: ToolOptions = {},
): Promise<ToolOutcome> {
  try {
    switch (name) {
      case "get_file_content":
        return await getFileContent(input, repo, options);
      case "search_repo":
        return await searchRepo(input, repo, options);
      case "get_file_history":
        return await getFileHistory(input, repo, options);
      default:
        return {
          isError: true,
          content: `There is no tool named ${JSON.stringify(name)}. The tools available are: ${TOOL_NAMES.join(", ")}.`,
        };
    }
  } catch (cause) {
    if (cause instanceof ToolInputError) return { isError: true, content: cause.message };
    if (cause instanceof PathGuardError) {
      return { isError: true, content: cause.message, refusedBy: "tool-path-guard" };
    }
    throw cause;
  }
}
