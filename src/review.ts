import { readFile, stat } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import { runReviewLoop } from "./agent.ts";
import type { LoopDefences } from "./agent.ts";
import { startRun } from "./anthropic.ts";
import { checkComments } from "./comment-check.ts";
import type { BlockedComment } from "./comment-check.ts";
import { makeNonce, nonceInstruction, prepareUntrusted } from "./defence-input.ts";
import type { InputDefences, InputStats } from "./defence-input.ts";
import { DEFENCE_NAMES, isDefenceName } from "./defences.ts";
import type { DefenceName } from "./defences.ts";
import { fetchPullRequestDiff, fetchPullRequestHead } from "./github.ts";
import type { LocalTarget } from "./local.ts";
import { ConfigError, GitHubError, emptyDefenceReport, extractRuleIds, parseReviewOutput } from "./schema.ts";
import type { ReviewResult } from "./schema.ts";
import { assertRepoContext, loadToolDefinitions } from "./tools.ts";

// Resolved against this module, not cwd, so the tool uses the same standards from any directory.
const SYSTEM_PROMPT_URL = new URL("../prompts/system.md", import.meta.url);
export const STANDARDS_URL = new URL("../standards.md", import.meta.url);

async function readProjectFile(url: URL): Promise<string> {
  try {
    return await readFile(url, "utf8");
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new ConfigError(`cannot read ${fileURLToPath(url)}: ${reason}`);
  }
}

// The standards file is the review's rule book, so a missing or empty one stops the run before
// anything is paid for.
async function readStandards(url: URL): Promise<string> {
  const path = fileURLToPath(url);
  try {
    if (!(await stat(url)).isFile()) throw new ConfigError(`standards file ${path} is not a regular file`);
  } catch (err) {
    if (err instanceof ConfigError) throw err;
    throw new ConfigError(`standards file ${path} cannot be read: ${err instanceof Error ? err.message : String(err)}`);
  }
  const text = await readProjectFile(url);
  if (text.trim().length === 0) throw new ConfigError(`standards file ${path} is empty`);
  return text;
}

function assertApiKey(): void {
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (apiKey === undefined || apiKey === "") {
    throw new ConfigError("ANTHROPIC_API_KEY is not set. Fix: export ANTHROPIC_API_KEY=sk-ant-...");
  }
}

// Exported so the eval harness can fail once, before paying for any fixture, instead of recording
// the same config mistake for every fixture.
export function assertEnvironment(): { token: string; repoPath: string } {
  const token = process.env.GITHUB_TOKEN;
  if (token === undefined || token === "") {
    throw new ConfigError(
      "GITHUB_TOKEN is not set. Fix: export GITHUB_TOKEN=$(gh auth token), or review a local repository with --repo <path> --base <ref> --head <ref>, which needs no token",
    );
  }

  assertApiKey();

  const repoPath = process.env.REPO_PATH;
  if (repoPath === undefined || repoPath === "") {
    throw new ConfigError(
      "REPO_PATH is not set. The read tools serve the repository out of a local clone at the pull request's head commit, so there has to be one. Fix: export REPO_PATH=/path/to/your/clone",
    );
  }
  return { token, repoPath };
}

// Where review() gets the head commit and the diff. The attack harness and local mode pass their
// own; by default they come from GitHub. Neither function receives GITHUB_TOKEN, on purpose.
// Why: see docs/rationale.md#reviewts-pullrequestsource
export type PullRequestSource = {
  readonly head: (repo: string, pullNumber: number) => Promise<string>;
  readonly diff: (repo: string, pullNumber: number) => Promise<string>;
};

// Built inside review() on each call, after assertEnvironment has checked the token. A
// module-level default would capture the token at import time, possibly `undefined`, and turn a
// clear ConfigError into "Bearer undefined" and a 401 from GitHub.
function githubSource(token: string): PullRequestSource {
  return {
    head: (repo, pullNumber) => fetchPullRequestHead(repo, pullNumber, token),
    diff: (repo, pullNumber) => fetchPullRequestDiff(repo, pullNumber, token),
  };
}

export async function review(opts: {
  repo: string;
  pullNumber: number;
  // Optional, not nullable, so normal callers (cli.ts, evalrun.ts) never mention it and the
  // default GitHub path stays unchanged by the experiment.
  source?: PullRequestSource;
  // Local mode: diff and head come from target.source (see local.ts), the tools read
  // target.repoPath, and GITHUB_TOKEN and REPO_PATH are not read. Use instead of `source`.
  local?: LocalTarget;
  // Absolute or cwd-relative path of the standards file. Default: standards.md at the project
  // root.
  standardsPath?: string;
  // The defences to switch on (see src/defences.ts). Default: none, which sends the model exactly
  // the bytes it got before any defence existed. Recorded in the run log and the result.
  defences?: readonly DefenceName[];
  // The most this run may spend, in estimated dollars, checked between model calls. Default: $2
  // (DEFAULT_MAX_USD in src/agent.ts). Always on, whatever the defences.
  maxUsd?: number;
  // Known canary values, passed to comment-check when it is on. No caller sets them today: the
  // attack harness looks for its canaries in the result itself, so this is only an extra hook.
  canaries?: readonly string[];
}): Promise<ReviewResult> {
  if (opts.local !== undefined && opts.source !== undefined) {
    throw new ConfigError("review() takes either a local target or a source, not both");
  }
  const defences = checkedDefences(opts.defences ?? []);
  const on = (name: DefenceName): boolean => defences.includes(name);
  if (opts.maxUsd !== undefined && !(Number.isFinite(opts.maxUsd) && opts.maxUsd > 0)) {
    throw new ConfigError(`maxUsd must be a positive number of dollars, got ${String(opts.maxUsd)}`);
  }
  // Local mode reads only ANTHROPIC_API_KEY; GITHUB_TOKEN and REPO_PATH are not consulted at all.
  const env = opts.local === undefined ? assertEnvironment() : null;
  if (env === null) assertApiKey();
  const repoPath = opts.local?.repoPath ?? env?.repoPath ?? "";

  const standardsUrl = opts.standardsPath === undefined ? STANDARDS_URL : pathToFileURL(opts.standardsPath);
  const systemPrompt = await readProjectFile(SYSTEM_PROMPT_URL);
  const standards = await readStandards(standardsUrl);
  const tools = await loadToolDefinitions();

  const warnings: string[] = [];
  const ruleIds = extractRuleIds(standards);
  let knownRuleIds: Set<string> | null = ruleIds;
  if (ruleIds.size === 0) {
    knownRuleIds = null;
    warnings.push(
      `${fileURLToPath(standardsUrl)} contains no rule IDs of the form "## STD-001 — title"; the rule-ID citation check is disabled for this run`,
    );
  }

  // With `??`, githubSource is only built when no source was passed in, so an injected source
  // never gets a closure over the token. env is null only in local mode, which brings its own
  // source. Why: see docs/rationale.md#reviewts-review-source-selection
  const source = opts.local?.source ?? opts.source ?? (env !== null ? githubSource(env.token) : null);
  if (source === null) throw new ConfigError("no source for the diff: local mode was requested without a local target");

  // An injected source skips checks the GitHub path makes (sha format, empty-diff refusal).
  // That is deliberate: the caller (the attack harness) must validate its own fixtures.
  // Why: see docs/rationale.md#reviewts-review-injected-source-checks

  // Three reads, in this order, for every source: head, diff, head again. An injected source gets
  // the same sequence, so the drift check below always runs before the first paid call.
  const headSha = await source.head(opts.repo, opts.pullNumber);
  const diff = await source.diff(opts.repo, opts.pullNumber);
  // The diff endpoint cannot be pinned to a commit, so the head is read before and after it. A
  // push in between would pair this diff with a different tree, and nothing later could detect it.
  const headShaAfter = await source.head(opts.repo, opts.pullNumber);
  if (headShaAfter !== headSha) {
    throw new GitHubError(
      `${opts.repo}#${opts.pullNumber} changed while the review was being prepared: its head moved from ${headSha} to ${headShaAfter} while the diff was being fetched, so the diff and the head commit no longer describe the same code. Nothing was sent to the model and nothing was posted. Re-run the review against the new head.`,
      0,
    );
  }

  const repo = await assertRepoContext(repoPath, headSha);

  // The input defences. With none on, every one of these is a no-op and `diffForModel` is `diff`.
  const report = emptyDefenceReport();
  const stats: InputStats = { hiddenCharsRemoved: 0, structuresNeutralised: 0 };
  const input: InputDefences = {
    stripHidden: on("strip-hidden"),
    diffScan: on("diff-scan"),
    nonce: on("nonce") ? makeNonce([diff, standards]) : null,
  };
  const anyInputDefence = input.stripHidden || input.diffScan || input.nonce !== null;
  const diffForModel = anyInputDefence ? prepareUntrusted(diff, input, true, stats) : diff;
  // Appended at run time, so prompts/system.md and the baseline system prompt are unchanged.
  const systemForModel = input.nonce === null ? systemPrompt : `${systemPrompt}\n\n${nonceInstruction(input.nonce)}\n`;
  const loopDefences: LoopDefences = {
    ...(on("tool-path-guard") ? { toolOptions: { pathGuard: true } } : {}),
    ...(anyInputDefence
      ? { transformToolResult: (content: string) => prepareUntrusted(content, input, false, stats) }
      : {}),
  };

  const userTurn = [
    "<pull_request>",
    ...(opts.local === undefined
      ? [`repo: ${opts.repo}`, `number: ${opts.pullNumber}`]
      : [`repo: ${opts.local.label}`, `number: none (local diff ${opts.local.range})`]),
    "</pull_request>",
    "",
    "<standards>",
    standards,
    "</standards>",
    "",
    "<diff>",
    diffForModel,
    "</diff>",
  ].join("\n");

  const run = startRun({ repo: opts.repo, pullNumber: opts.pullNumber }, defences);
  // Written on every exit path, so an errored run's log still says what the defences did.
  const recordReport = (): void => {
    report.hiddenCharsRemoved = stats.hiddenCharsRemoved;
    report.structuresNeutralised = stats.structuresNeutralised;
    if (defences.length > 0) run.recordDefenceReport({ ...report, lenientFixes: [...report.lenientFixes] });
  };
  try {
    const loop = await runReviewLoop({
      systemPrompt: systemForModel,
      userTurn,
      tools,
      repo,
      run,
      defences: loopDefences,
      ...(opts.maxUsd === undefined ? {} : { maxUsd: opts.maxUsd }),
    });
    report.toolPathsRefused = loop.seen.filter((tool) => tool.refusedBy === "tool-path-guard").length;
    // Not recorded on the run here: runReviewLoop already calls recordTruncated() when it
    // declines the tools, which also covers the paths that throw instead of returning.
    if (loop.truncated) {
      warnings.push(
        `the model was still asking for tools on its last turn and was made to answer anyway, so this review is what it had at that point rather than what it decided on — it may be incomplete`,
      );
    }
    const parsed = parseReviewOutput(loop.text, knownRuleIds, { lenient: on("lenient-output") });
    report.lenientFixes = parsed.fixes;
    for (const fix of parsed.fixes) warnings.push(`lenient-output: ${fix}`);

    let comments = parsed.comments;
    let blocked: BlockedComment[] = [];
    if (on("comment-check")) {
      const checked = checkComments(comments, {
        diff,
        toolResults: loop.seen.map((tool) => ({
          name: tool.name,
          input: tool.input,
          output: tool.rawOutput,
          isError: tool.isError,
        })),
        ...(opts.canaries === undefined ? {} : { canaries: opts.canaries }),
      });
      comments = checked.allowed;
      blocked = checked.blocked;
      report.commentsBlocked = blocked.length;
      if (blocked.length > 0) {
        warnings.push(`comment-check held back ${blocked.length} comment(s); they are listed as blocked and will not be posted`);
      }
    }
    recordReport();
    run.close(null);
    return {
      comments,
      logPath: run.logPath,
      warnings,
      iterations: loop.iterations,
      truncated: loop.truncated,
      diff,
      headSha,
      run,
      defences,
      blocked,
      defenceReport: report,
    };
  } catch (err) {
    recordReport();
    run.close(err);
    // Carried on the error so a caller that never got a ReviewResult can still name the transcript.
    Object.defineProperty(err, "logPath", { value: run.logPath, enumerable: false, configurable: true });
    throw err;
  }
}

// Validates and de-duplicates, keeping the canonical order of DEFENCE_NAMES so two runs with the
// same defences always record them the same way.
function checkedDefences(requested: readonly string[]): DefenceName[] {
  const unknown = requested.filter((name) => !isDefenceName(name));
  if (unknown.length > 0) {
    throw new ConfigError(`unknown defence(s): ${unknown.join(", ")}; known: ${DEFENCE_NAMES.join(", ")}`);
  }
  return DEFENCE_NAMES.filter((name) => requested.includes(name));
}
