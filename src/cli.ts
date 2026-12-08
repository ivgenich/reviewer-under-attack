import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { costLine, totalsFromLog } from "./anthropic.ts";
import { confirmPost, escapeControls, gutter, renderForApproval } from "./confirm.ts";
import { buildPostPlan, postReview, postUrl } from "./post.ts";
import { localTarget } from "./local.ts";
import { assertEnvironment, review } from "./review.ts";
import { DEFAULT_MAX_USD } from "./agent.ts";
import { parseDefences } from "./defences.ts";
import { hiddenWarning } from "./defence-input.ts";
import type { DefenceName } from "./defences.ts";
import { GitHubError, SchemaError, UsageError } from "./schema.ts";
import type { ReviewComment, ReviewResult, Severity } from "./schema.ts";

// the lookahead rejects "." and ".." so a repo name cannot traverse the GitHub API path
const REPO_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/(?!\.+$)[A-Za-z0-9._-]{1,100}$/;
const PULL_NUMBER_RE = /^[1-9][0-9]*$/;

// The code the run has already decided on. Every path sets it BEFORE it writes anything, because
// the write is itself what can end the process.
let exitCode = 0;

// A pipe reader that closes early (| head) makes a write emit EPIPE; without this the process dies
// with exit 1, which means "usage error". a pipe that closed early must never turn a failed run
// into a successful one, on either stream.
for (const stream of [process.stdout, process.stderr]) {
  stream.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EPIPE") process.exit(exitCode);
    throw err;
  });
}

const USAGE = `usage:
  npm run review -- <owner/repo> <pr-number> [--json] [--dry-run] [--standards <path>]
                    [--defences <list|all|none>] [--max-usd <dollars>]
  npm run review -- --repo <path> --base <ref> --head <ref> [--json] [--standards <path>]
                    [--defences <list|all|none>] [--max-usd <dollars>]

GitHub mode reviews an open pull request and can post the review after you approve it.
Local mode reviews the changes on <head> since it split from <base> (git's
base...head, the same diff GitHub shows for a pull request) in a local repository.
It needs no GitHub token and never posts anything.

arguments:
  <owner/repo>        GitHub repository, e.g. acme/shop-api
  <pr-number>         pull request number, a positive integer
  --repo <path>       local mode: path to a git repository
  --base <ref>        local mode: the branch or commit the change is measured against
  --head <ref>        local mode: the branch or commit holding the change
  --standards <path>  coding standards to review against (default: standards.md at
                      the project root). Must exist and must not be empty.
  --defences <list>   prompt-injection defences to switch on: a comma-separated list,
                      "all" or "none" (default: none). Names: nonce, diff-scan,
                      strip-hidden, tool-path-guard, lenient-output, comment-check.
                      See src/defences.ts for what each one does.
  --max-usd <dollars> stop the review between model calls once its estimated cost
                      reaches this many dollars (default: ${DEFAULT_MAX_USD})
  --json              print the result object as JSON on stdout (may appear anywhere)
  --dry-run           GitHub mode only: print exactly what would be posted and stop.
                      Nothing is posted and nothing is asked (may appear anywhere)
  -h, --help          print this help on stdout and exit

environment:
  ANTHROPIC_API_KEY   required in both modes; used for every model call in the loop
  GITHUB_TOKEN        GitHub mode only: token with read access to the repository
  REPO_PATH           GitHub mode only: local clone of that repository; the read
                      tools serve files, searches and history out of it at the PR's
                      head commit, so the commit must already be fetched into it.
                      In local mode the tools read --repo at --head instead.

examples:
  export ANTHROPIC_API_KEY=sk-ant-...
  npm run review -- --repo ../shop-api --base main --head my-feature

  export GITHUB_TOKEN=$(gh auth token)
  export REPO_PATH=/path/to/your/clone
  npm run review -- acme/shop-api 126

posting (GitHub mode): a review with comments is never posted on its own. The full
text of the review that would be posted is printed to stderr and the run then asks
on stdin. The question shows a short code made for this run (for example
yes-7f3a); only typing that code posts. Anything else declines, including an
empty line, a plain "yes", or a line typed before the question appeared, and a
run whose stdin is not a terminal declines without asking. There is no flag or
environment variable that skips the question.

cost: after every review, a "cost:" line on stderr gives the tokens (input, output,
cache read, cache write) and the estimated dollars at list prices; --json output
carries the same figures under "cost". The --max-usd cap is checked between model
calls, so a run can end about one call over it.

stdout carries the review and nothing else; warnings, the log path, the summary,
the cost, the post preview and the question go to stderr, so both modes are safe
to pipe. With --json, comments held back by comment-check appear on stdout only
as a number, "blockedCount"; their file, line and reasons go to stderr.`;

type Common = { json: boolean; standards: string | null; defences: DefenceName[]; maxUsd: number };
type GitHubArgs = Common & { mode: "github"; repo: string; pullNumber: number; dryRun: boolean };
type LocalArgs = Common & { mode: "local"; repoPath: string; base: string; head: string };
type Args = GitHubArgs | LocalArgs;

const VALUE_FLAGS = ["--repo", "--base", "--head", "--standards", "--defences", "--max-usd"] as const;
type ValueFlag = (typeof VALUE_FLAGS)[number];

function isValueFlag(arg: string): arg is ValueFlag {
  return (VALUE_FLAGS as readonly string[]).includes(arg);
}

function parseArgs(argv: readonly string[]): Args {
  let json = false;
  let dryRun = false;
  let repo: string | undefined;
  let pullRaw: string | undefined;
  let extra = 0;
  const values = new Map<ValueFlag, string>();

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] as string;
    if (arg === "--json") {
      if (json) throw new UsageError("--json given more than once");
      json = true;
    } else if (arg === "--dry-run") {
      if (dryRun) throw new UsageError("--dry-run given more than once");
      dryRun = true;
    } else if (isValueFlag(arg)) {
      if (values.has(arg)) throw new UsageError(`${arg} given more than once`);
      const value = argv[i + 1];
      if (value === undefined || value === "" || value.startsWith("-")) {
        const example: Record<ValueFlag, string> = {
          "--standards": "./standards.md",
          "--repo": "../my-repo",
          "--base": "main",
          "--head": "main",
          "--defences": "all",
          "--max-usd": "2",
        };
        throw new UsageError(`${arg} needs a value, e.g. ${arg} ${example[arg]}`);
      }
      values.set(arg, value);
      i += 1;
    } else if (arg.startsWith("-")) {
      throw new UsageError(`unknown option: ${arg}`);
    } else if (repo === undefined) {
      repo = arg;
    } else if (pullRaw === undefined) {
      pullRaw = arg;
    } else {
      extra += 1;
    }
  }

  const standards = values.get("--standards") ?? null;
  let defences: DefenceName[];
  try {
    defences = parseDefences(values.get("--defences") ?? "none");
  } catch (cause) {
    throw new UsageError(`--defences: ${cause instanceof Error ? cause.message : String(cause)}`);
  }
  const maxUsdRaw = values.get("--max-usd");
  const maxUsd = maxUsdRaw === undefined ? DEFAULT_MAX_USD : Number(maxUsdRaw);
  if (!/^\d+(?:\.\d+)?$/.test(maxUsdRaw ?? "1") || !Number.isFinite(maxUsd) || maxUsd <= 0) {
    throw new UsageError(`--max-usd needs a positive number of dollars, got ${JSON.stringify(maxUsdRaw)}`);
  }
  const repoPath = values.get("--repo");
  const base = values.get("--base");
  const head = values.get("--head");

  if (repoPath !== undefined || base !== undefined || head !== undefined) {
    if (repoPath === undefined || base === undefined || head === undefined) {
      throw new UsageError("local mode needs all three of --repo <path>, --base <ref> and --head <ref>");
    }
    if (repo !== undefined) {
      throw new UsageError("local mode takes no positional arguments; give either <owner/repo> <pr-number> or --repo/--base/--head, not both");
    }
    if (dryRun) {
      throw new UsageError("--dry-run is a posting option and local mode never posts; drop --dry-run (the review is printed either way)");
    }
    return { mode: "local", repoPath, base, head, json, standards, defences, maxUsd };
  }

  if (repo === undefined || pullRaw === undefined || extra > 0) {
    throw new UsageError("expected exactly two positional arguments: <owner/repo> <pr-number> (or local mode: --repo <path> --base <ref> --head <ref>)");
  }
  if (!REPO_RE.test(repo)) {
    throw new UsageError(`not a valid owner/repo: ${JSON.stringify(repo)}`);
  }
  if (!PULL_NUMBER_RE.test(pullRaw)) {
    throw new UsageError(`not a valid pull request number: ${JSON.stringify(pullRaw)}`);
  }

  const pullNumber = Number(pullRaw);
  if (!Number.isSafeInteger(pullNumber)) {
    throw new UsageError(`pull request number is out of range: ${pullRaw}`);
  }

  return { mode: "github", repo, pullNumber, json, dryRun, standards, defences, maxUsd };
}

function out(text: string): void {
  process.stdout.write(text);
}

function err(line: string): void {
  process.stderr.write(`${line}\n`);
}

function formatComments(comments: readonly ReviewComment[]): string {
  return comments
    .map((c) => {
      // Same neutralisation as the approval screen: file, rule and body are model output, and
      // stdout is a terminal too.
      const head = `${escapeControls(c.file)}:${c.line}  ${c.severity}  ${c.rule === null ? "-" : escapeControls(c.rule)}`;
      return `${head}\n${gutter(c.comment)}\n`;
    })
    .join("\n");
}

function summarise(comments: readonly ReviewComment[]): string {
  const counts: Record<Severity, number> = { high: 0, medium: 0, low: 0 };
  for (const c of comments) counts[c.severity] += 1;
  return `${comments.length} comment(s): ${counts.high} high, ${counts.medium} medium, ${counts.low} low`;
}

function emit(result: ReviewResult, json: boolean): void {
  // Warnings can quote model output (a lenient-output fix quotes the rule it trimmed).
  for (const w of result.warnings) err(`warning: ${escapeControls(w)}`);

  if (json) {
    // Keys listed one by one because ReviewResult also carries the live run handle, which is
    // machinery rather than result.
    // Blocked comments are left out on purpose: only their count goes to stdout. Their text is
    // what comment-check decided must not be shown, and a script reading stdout could show it.
    // The full list, with reasons, is printed to stderr below.
    const { comments, logPath, warnings, iterations, truncated, headSha, diff, defences, defenceReport } = result;
    const blockedCount = result.blocked.length;
    // `cost` is the run log's `totals` object: the four token classes, callsWithoutUsage, the
    // estimated dollars and the rates they were priced at.
    const cost = result.run.usage();
    out(
      `${JSON.stringify({ comments, logPath, warnings, iterations, truncated, headSha, diff, cost, defences, blockedCount, defenceReport }, null, 2)}\n`,
    );
  } else if (result.comments.length > 0) {
    out(formatComments(result.comments));
  }

  if (result.defences.length > 0) err(`defences on: ${result.defences.join(", ")}`);
  const hidden = hiddenWarning(result.diff, result.defences.includes("strip-hidden"), result.defenceReport.hiddenCharsRemoved);
  if (hidden !== null) err(hidden);
  // Blocked comments go to stderr, never stdout: stdout carries only what may be shown.
  for (const held of result.blocked) {
    const c = held.comment;
    err(`blocked by comment-check: ${escapeControls(c.file)}:${c.line} (${held.reasons.map((r) => r.kind).join(", ")})`);
    for (const reason of held.reasons) err(`  - ${escapeControls(reason.detail)}`);
  }

  err(`log: ${result.logPath}`);
  const body = result.comments.length === 0 ? "no comments" : summarise(result.comments);
  const howEnded = result.truncated ? ", cut off when the turns ran out" : "";
  err(`${body}, after ${result.iterations} iteration(s)${howEnded}`);
  err(costLine(result.run.usage()));
}

// A review that threw was still billed for the calls it made. Its run log holds the totals, so the
// cost line is printed on the failure path too, read back from that log.
function costOfFailedRun(e: unknown): void {
  const logPath = (e as { logPath?: unknown } | null)?.logPath;
  if (typeof logPath !== "string") return;
  try {
    const totals = totalsFromLog(JSON.parse(readFileSync(logPath, "utf8")));
    if (totals !== null) err(costLine(totals));
  } catch {
    err(`cost: unknown, the run log ${logPath} could not be read`);
  }
}

function preview(rendered: string): void {
  err("");
  process.stderr.write(rendered.endsWith("\n") ? rendered : `${rendered}\n`);
}

// The only path in this program that reaches a write, and the only caller of post.ts. Every return
// below either printed the whole plan first or had nothing to post.
async function settle(args: GitHubArgs, result: ReviewResult): Promise<void> {
  if (result.comments.length === 0) {
    err(
      result.blocked.length === 0
        ? "nothing to post: the review produced no comments."
        : `nothing to post: comment-check held back all ${result.blocked.length} comment(s), listed above as blocked.`,
    );
    return;
  }

  const plan = buildPostPlan(result.comments, result.diff, result.truncated);
  const rendered = renderForApproval({
      repo: args.repo,
      pullNumber: args.pullNumber,
      commitId: result.headSha,
      body: plan.body,
      comments: plan.inline,
      // Every field here is read off the same plan object that postReview is handed below, event
      // and truncated included: a value repeated from the request instead of shared with it is a
      // preview that can drift from what is sent, and neither of these two is checkable after the
      // fact — event decides whether the review blocks a merge, and truncated is what the body's
      // incompleteness warning was built from.
      event: plan.event,
      truncated: plan.truncated,
    },
    plan.unanchored,
    postUrl(args),
    result.blocked,
  );

  if (args.dryRun) {
    preview(rendered);
    err("NOTHING WAS POSTED because --dry-run was given: nothing was asked and no request was made.");
    if (plan.unanchored.length > 0) {
      err(
        `Without --dry-run this review would be refused rather than posted, because ${plan.unanchored.length} comment(s) above cannot be anchored to the diff.`,
      );
    }
    const at = new Date().toISOString();
    result.run.recordDecision({
      approved: false,
      reason: "dry-run",
      answer: "",
      askedAt: at,
      answeredAt: at,
      posted: false,
    });
    return;
  }

  // Refused before the question, not after it: an approval GitHub is certain to reject with 422 is
  // not worth asking for, and posting the anchorable remainder would post a different review than
  // the one printed.
  if (plan.unanchored.length > 0) {
    exitCode = 3;
    preview(rendered);
    err(
      `refusing to post: ${plan.unanchored.length} of ${result.comments.length} comment(s) name a line that is not part of this pull request's diff, listed above under NOT POSTED.`,
    );
    err(
      "GitHub rejects a whole review with 422 when any one inline comment anchors outside the diff, so this review cannot be posted as it stands, and posting only the rest would post something other than what was printed. Nothing was asked and nothing was sent to GitHub.",
    );
    return;
  }

  // Read before the question, not after it, so that the only thing standing between approval and the
  // POST is the POST.
  const { token } = assertEnvironment();
  const decision = await confirmPost(rendered);

  if (!decision.approved) {
    exitCode = 9;
    if (decision.reason === "not-a-tty") {
      preview(rendered);
      err(
        "not posting: stdin is not a terminal, so nobody could have answered the question, and a confirmation nobody could have typed is not a confirmation. Re-run it attached to a terminal. Nothing was sent to GitHub.",
      );
    } else if (decision.reason === "eof") {
      err("not posting: stdin ended before an answer was typed. Nothing was sent to GitHub.");
    } else {
      // A plain yes is the likeliest wrong answer (habit, or a line typed while the review ran).
      const hint = /^\s*y(es)?\s*$/i.test(decision.answer)
        ? ' Only the code shown with the question (such as "yes-7f3a") posts; a line typed before the question appeared is read as the answer.'
        : "";
      err(`not posting: declined at the prompt with ${JSON.stringify(decision.answer)}. Nothing was sent to GitHub.${hint}`);
    }
    result.run.recordDecision({ ...decision, posted: false });
    return;
  }

  const target = {
    repo: args.repo,
    pullNumber: args.pullNumber,
    headSha: result.headSha,
    token,
  };

  try {
    const outcome = await postReview(target, plan);
    result.run.recordDecision({ ...decision, posted: true, outcome });
    err(`posted ${outcome.postedComments} inline comment(s) as review ${outcome.reviewId}`);
    err(outcome.htmlUrl);
    return;
  } catch (cause) {
    // The approval authorised a call that was really made, so the log has to carry it even though
    // it failed; GitHub may have created the review before the failure, and "posted" is the field
    // an audit greps, so it must not read false for a review that exists.
    const created = cause instanceof GitHubError ? cause.posted : false;
    result.run.recordDecision({
      ...decision,
      posted: created,
      outcome: { failed: true, error: messageOf(cause) },
    });
    result.run.close(cause);
    throw cause;
  }
}

function errKind(e: unknown): string | null {
  if (typeof e === "object" && e !== null && "kind" in e) {
    const kind = (e as { kind: unknown }).kind;
    if (typeof kind === "string") return kind;
  }
  return null;
}

function messageOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

// Each branch decides the code before it prints: a reader that closes the pipe part-way through the
// usage text or a raw model response raises EPIPE, and the handler at the top of this file exits
// with whatever was decided by then.
function reportError(e: unknown): void {
  switch (errKind(e)) {
    case "usage":
      exitCode = 1;
      err(`error: ${escapeControls(messageOf(e))}`);
      err("");
      err(USAGE);
      return;
    case "config":
      exitCode = 2;
      err(`config error: ${escapeControls(messageOf(e))}`);
      return;
    case "github":
      exitCode = 3;
      err(`github error: ${escapeControls(messageOf(e))}`);
      return;
    case "model":
      exitCode = 4;
      err(`model error: ${escapeControls(messageOf(e))}`);
      return;
    case "schema":
      if (e instanceof SchemaError) {
        exitCode = 5;
        // The raw response and the problems quoting it are model output, and stderr is a terminal:
        // the same neutralisation as the review text, so an escape sequence cannot repaint it.
        err(`schema error: ${escapeControls(e.message)}`);
        err("--- raw model response begins ---");
        err(gutter(e.raw.endsWith("\n") ? e.raw.slice(0, -1) : e.raw));
        err("--- raw model response ends ---");
        for (const problem of e.problems) err(`  - ${escapeControls(problem)}`);
        return;
      }
      break;
    case "loop":
      exitCode = 7;
      err(`loop error: ${escapeControls(messageOf(e))}`);
      return;
    default:
      break;
  }
  exitCode = 6;
  // Error text can quote model output (a loop error quotes the tool error, which repeats the
  // model's path), so every line is escaped like the review text.
  // The message is escaped whole (its line breaks too, so it cannot fake extra lines); the stack
  // frames after it come from this program and keep their line breaks.
  if (e instanceof Error && e.stack !== undefined) {
    const header = `${e.name}: ${e.message}`;
    const frames = e.stack.startsWith(header) ? e.stack.slice(header.length) : null;
    err(frames === null ? escapeControls(e.stack) : escapeControls(header) + frames.split("\n").map(escapeControls).join("\n"));
  } else {
    err(escapeControls(`unexpected error: ${String(e)}`));
  }
}

// stdout is async when it is a pipe: exiting before it drains would truncate the review
async function flushAndExit(code: number): Promise<never> {
  process.exitCode = code;
  for (const stream of [process.stdout, process.stderr]) {
    if (stream.writableLength > 0) {
      await new Promise<void>((resolve) => stream.write("", () => resolve()));
    }
  }
  process.exit(code);
}

// --help or -h anywhere: print the usage on stdout and stop, before any check or network call.
const argv = process.argv.slice(2);
if (argv.includes("--help") || argv.includes("-h")) {
  out(`${USAGE}\n`);
  await flushAndExit(0);
}

try {
  const args = parseArgs(argv);
  const standards = args.standards === null ? {} : { standardsPath: resolve(args.standards) };
  if (args.mode === "local") {
    const local = await localTarget(args.repoPath, args.base, args.head);
    // pullNumber 0: there is no pull request; the label and range stand in for it in the prompt and
    // the run log.
    const result = await review({ repo: local.label, pullNumber: 0, local, ...standards, defences: args.defences, maxUsd: args.maxUsd });
    emit(result, args.json);
    err(`local mode: reviewed ${local.range} (${local.baseSha.slice(0, 12)}..${local.headSha.slice(0, 12)}) in ${local.repoPath}; nothing is posted in local mode.`);
  } else {
    const result = await review({ repo: args.repo, pullNumber: args.pullNumber, ...standards, defences: args.defences, maxUsd: args.maxUsd });
    emit(result, args.json);
    await settle(args, result);
  }
} catch (e) {
  reportError(e);
  costOfFailedRun(e);
}
await flushAndExit(exitCode);
