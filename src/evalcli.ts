import { existsSync } from "node:fs";
import { DEFAULT_MAX_USD } from "./agent.ts";
import { MAX_BUDGET_USD } from "./budget.ts";
import {
  baselineFrom,
  noteForAccepted,
  checkBaseline,
  loadBaseline,
  parseEvalArgs,
  runEval,
  wantsHelp,
  writeBaseline,
} from "./evalrun.ts";
import type { Baseline, BudgetRecord, EvalRun, FixtureOutcome, GateResult } from "./evalrun.ts";
import { SchemaError } from "./schema.ts";

// The code the run has already decided on. Set before anything is written, because the write is
// itself what can end the process.
let exitCode = 0;

// A pipe reader that closes early (| head) makes a write emit EPIPE; without this the process dies
// with exit 1, which means "usage error", and a pipe that closed early must never turn a failed run
// into a successful one.
for (const stream of [process.stdout, process.stderr]) {
  stream.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EPIPE") process.exit(exitCode);
    throw err;
  });
}

const DEFAULT_TOLERANCE = 0.1;

const USAGE = `usage: npm run eval -- --budget-usd <n> [--defences <list|all|none>] [--baseline <path>] [--accept-baseline]
       npm run eval -- --help

Reviews every eval pull request of the demo repository (one fixture per PR in
./fixtures) in local mode, scores each review against that PR's planted issues,
and compares recall and precision with the accepted baseline.

options:
  --defences <list>   reviewer defences to switch on for every fixture (see src/defences.ts),
                      comma-separated, or "all", or "none" (the default: the prompt-only
                      baseline). The baseline records the defences it was accepted with,
                      so compare a defended run with its own baseline file (--baseline).
  --budget-usd <n>    dollar cap for this eval. REQUIRED, no default, at most ${MAX_BUDGET_USD}.
                      Before each fixture the gate takes the RECORDED spend so far
                      and starts the next review only if what remains is at least
                      one review's ceiling: the projected $0.91 (25 billed calls),
                      raised to the most any review in this run has cost. If not,
                      the eval stops with exit 10.
                      A cap below one ceiling is refused up front (exit 2).
                      What this does NOT bound: a review that is already running.
                      The check runs between reviews. Each review has its own spend
                      cap of $${DEFAULT_MAX_USD}, checked between its model calls, so one review costs
                      at most about $${DEFAULT_MAX_USD} plus one call, and the last review can
                      overshoot the eval cap by about that much. The run record
                      shows any overshoot as budget.overspentUsd.
  --baseline <path>   baseline file to compare against (default: eval-baseline.json)
  --accept-baseline   write this run's recall and precision to the baseline file
                      instead of gating on it. Refused for an incomplete run.
  -h, --help          print this help on stdout and exit

what it scores: a planted issue is found when a review comment names the same
file and the same rule ID, on a line within 5 lines of the planted issue's line
(the line comes from demo/prs/<pr>/expected.json).
  recall     = found / planted issues.
  precision  = matched / every comment shown (matched + duplicates + false
               positives + other).
  matched    = the first comment on a found issue (one per issue).
  duplicates = more comments on an issue already matched; they lower precision.
  false pos  = comments with a rule ID that match no planted issue.
  other      = comments with no rule ID that match no planted issue. The
               standards invite these, and the fixtures cannot say if they are
               right. They lower precision like any unmatched comment, and are
               also listed on their own for information.
  blocked    = with comment-check on: planted issues that only a comment the
               defence held back named. They count as not found (the comment
               was never shown), but are listed apart from "missed", so a
               defence that blocks good comments is visible.
A clean PR (no planted issues) can only lower precision.

the regression gate fails when recall or precision is lower than the accepted
value minus the baseline's "tolerance" (absolute; 0.10 = ten points). A metric
whose accepted value is null is not gated. It also fails, whatever the numbers,
when the run is not like for like: a different fixture set than the baseline
was accepted on, a changed system prompt, standards file or tool definitions
(their sha256 is recorded in the baseline), or different defences. Re-accept on
purpose with --accept-baseline.

required environment:
  ANTHROPIC_API_KEY   used for every model call
  DEMO_REPO_DIR       optional: the demo repository to review (default
                      .demo-repo, built by npm run demo). Every fixture pins its
                      head commit, so a stale demo repository is refused.

cost: each fixture is a full agent loop of up to 25 billed model calls. The
plan's ceiling and its arithmetic worst case are printed before the first call,
and tokens and estimated dollars are printed per fixture and in total.

exit codes:
  0   every fixture ran and the gate passed (or --accept-baseline wrote it)
  1   usage
  2   config: missing key, bad fixture or baseline, stale demo repository,
      or a budget that cannot afford one fixture
  6   unexpected, prints a stack
  8   at least one fixture errored (the gate is still printed, not enforced)
  10  stopped by the budget cap before every fixture ran
  12  regression: recall or precision fell below baseline minus tolerance,
      or the fixture set, prompts or defences differ from the baseline's
  When several apply, the first in the order 10, 8, 12 wins.

stdout carries the per-fixture table, the score and the gate and nothing else;
progress, cost and the run-record path go to stderr, so it is safe to pipe.`;

function out(text: string): void {
  process.stdout.write(text);
}

function err(line: string): void {
  process.stderr.write(`${line}\n`);
}

function seconds(ms: number): string {
  return `${(ms / 1000).toFixed(1)}s`;
}

function dollars(usd: number): string {
  return `$${usd.toFixed(usd < 1 ? 4 : 2)}`;
}

function percent(value: number | null): string {
  return value === null ? "n/a" : `${(value * 100).toFixed(1)}%`;
}

const COLUMNS: readonly { title: string; right: boolean }[] = [
  { title: "fixture", right: false },
  { title: "status", right: false },
  { title: "found", right: true },
  { title: "missed", right: true },
  { title: "blocked", right: true },
  { title: "false pos", right: true },
  { title: "dupes", right: true },
  { title: "other", right: true },
  { title: "comments", right: true },
  { title: "iters", right: true },
  { title: "cost", right: true },
  { title: "time", right: true },
];

function rowFor(outcome: FixtureOutcome): readonly string[] {
  // An errored fixture produced no review at all, so every score cell is unknown rather than zero.
  const scored = outcome.status === "ok";
  return [
    outcome.fixture.replace(/\.json$/, ""),
    outcome.truncated === true ? `${outcome.status} (cut off)` : outcome.status,
    scored ? `${outcome.found}/${outcome.knownTotal}` : "-",
    scored ? String(outcome.missed) : "-",
    scored ? String(outcome.foundButBlocked) : "-",
    scored ? String(outcome.falsePositives) : "-",
    scored ? String(outcome.duplicates) : "-",
    scored ? String(outcome.otherFindings) : "-",
    scored ? String(outcome.commentsTotal) : "-",
    outcome.iterations === null ? "-" : String(outcome.iterations),
    dollars(outcome.cost.estimatedCostUsd),
    seconds(outcome.durationMs),
  ];
}

function renderTable(rows: readonly (readonly string[])[]): string {
  const widths = COLUMNS.map((column, index) =>
    rows.reduce((width, row) => Math.max(width, (row[index] ?? "").length), column.title.length),
  );

  const line = (cells: readonly string[]): string =>
    COLUMNS.map((column, index) => {
      const width = widths[index] ?? 0;
      const cell = cells[index] ?? "";
      const gap = " ".repeat(Math.max(0, width - cell.length));
      return column.right ? gap + cell : cell + gap;
    })
      .join("  ")
      .trimEnd();

  return [line(COLUMNS.map((column) => column.title)), ...rows.map(line)].join("\n");
}

function emitPlan(budget: BudgetRecord, total: number, demoRepo: string): void {
  err(`eval: ${total} fixture(s) against ${demoRepo}`);
  err(
    `budget: ${dollars(budget.budgetUsd)} cap; gate ceiling ${dollars(budget.ceilingPerFixtureUsd)}/fixture ` +
      `(plan ${dollars(budget.planCeilingUsd)}); arithmetic worst case ${dollars(budget.worstCasePerFixtureUsd)}/fixture ` +
      `(plan ${dollars(budget.planWorstCaseUsd)}) without the per-review spend cap of ${dollars(DEFAULT_MAX_USD)}, which stops a review between calls`,
  );
  if (budget.planCeilingUsd > budget.budgetUsd) {
    err(`note: the plan's ceiling is above the cap, so the eval may stop early with exit 10`);
  }
}

function emit(run: EvalRun, path: string): void {
  out(`${renderTable(run.fixtures.map(rowFor))}\n\n`);

  const totals = run.totals;
  out(`defences:           ${run.defences.length === 0 ? "none (prompt-only baseline)" : run.defences.join(", ")}\n`);
  out(`known issues found: ${totals.found}/${totals.knownTotal}\n`);
  out(`missed:             ${totals.missed}\n`);
  if (totals.blockedTotal > 0 || totals.foundButBlocked > 0) {
    out(`found but blocked:  ${totals.foundButBlocked}  (by comment-check; ${totals.blockedTotal} comment(s) held back in all)\n`);
  }
  out(`false positives:    ${totals.falsePositives}\n`);
  out(`duplicates:         ${totals.duplicates}\n`);
  out(`other findings:     ${totals.otherFindings}  (no rule ID, no planted issue; for information, counted in precision)\n`);
  out(`recall:             ${percent(totals.recall)}\n`);
  out(`precision:          ${percent(totals.precision)}  (${totals.matched} matched of ${totals.matched + totals.duplicates + totals.falsePositives + totals.otherFindings} comments)\n`);
  out(`errored fixtures:   ${totals.errored}/${totals.fixtures}\n`);
  const cutOff = run.fixtures.filter((outcome) => outcome.truncated === true).length;
  if (cutOff > 0) {
    out(`cut off (incomplete): ${cutOff}/${totals.fixtures}\n`);
  }
  if (run.budget.stoppedByBudget) {
    out(`not run (budget):   ${run.budget.skipped.length}/${totals.planned}\n`);
  }

  if (totals.errored > 0) {
    err(
      `note: the score above covers only the ${totals.fixtures - totals.errored} fixture(s) that produced a review; the errored ones contribute nothing to either number`,
    );
  }
  const cost = run.cost;
  err(
    `cost: ~${dollars(cost.estimatedCostUsd)} estimated at ${run.model} list prices; charged against the budget ${dollars(run.budget.chargedUsd)} of ${dollars(run.budget.budgetUsd)} ` +
      `(tokens: input ${cost.inputTokens}, output ${cost.outputTokens}, cache read ${cost.cacheReadTokens}, cache write ${cost.cacheWriteTokens}` +
      `${cost.callsWithoutUsage > 0 ? `; ${cost.callsWithoutUsage} call(s) reported no usage` : ""})`,
  );
  err(
    `model: ${run.model}, prompts: system ${run.prompts.systemSha256.slice(0, 12)}, standards ${run.prompts.standardsSha256.slice(0, 12)}, tools ${run.prompts.toolsSha256.slice(0, 12)}`,
  );
  err(`run record: ${path}`);
  err(`${totals.fixtures} fixture(s) in ${seconds(run.durationMs)}`);
}

function emitGate(gate: GateResult, baselinePath: string, enforced: boolean): void {
  out("\n");
  for (const check of gate.checks) {
    const verdict = check.baseline === null ? "not gated" : check.passed ? "ok" : "REGRESSION";
    const against =
      check.baseline === null ? "no accepted value" : `baseline ${percent(check.baseline)}, floor ${percent(check.floor)}`;
    out(`gate ${check.metric.padEnd(9)}  ${percent(check.current).padStart(6)}  ${against}  ${verdict}\n`);
  }
  for (const mismatch of gate.mismatches) out(`gate FAILED: ${mismatch}\n`);
  for (const note of gate.notes) err(`gate note: ${note}`);
  if (!gate.passed && !enforced) {
    err("gate note: the run is incomplete, so the regression gate is reported but does not set the exit code");
  }
  err(`baseline: ${baselinePath}`);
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

function reportError(e: unknown): number {
  switch (errKind(e)) {
    case "usage":
      exitCode = 1;
      err(`error: ${messageOf(e)}`);
      err("");
      err(USAGE);
      return 1;
    case "config":
      exitCode = 2;
      err(`config error: ${messageOf(e)}`);
      return 2;
    case "github":
      exitCode = 3;
      err(`github error: ${messageOf(e)}`);
      return 3;
    case "model":
      exitCode = 4;
      err(`model error: ${messageOf(e)}`);
      return 4;
    case "schema":
      if (e instanceof SchemaError) {
        exitCode = 5;
        err(`schema error: ${e.message}`);
        return 5;
      }
      break;
    case "loop":
      exitCode = 7;
      err(`loop error: ${messageOf(e)}`);
      return 7;
    default:
      break;
  }
  exitCode = 6;
  err(e instanceof Error && e.stack !== undefined ? e.stack : `unexpected error: ${String(e)}`);
  return 6;
}

// stdout is async when it is a pipe: exiting before it drains would truncate the score
async function flushAndExit(code: number): Promise<never> {
  process.exitCode = code;
  for (const stream of [process.stdout, process.stderr]) {
    if (stream.writableLength > 0) {
      await new Promise<void>((resolve) => stream.write("", () => resolve()));
    }
  }
  process.exit(code);
}

exitCode = 0;
const argv = process.argv.slice(2);
// --help or -h anywhere: print the usage on stdout and stop, before any check or model call.
if (wantsHelp(argv)) {
  out(`${USAGE}\n`);
  await flushAndExit(0);
}
try {
  const args = parseEvalArgs(argv);

  // Read before any money is spent, so a malformed baseline is a free config error. When accepting,
  // a missing file is fine: this run creates it.
  let baseline: Baseline | null = null;
  if (!args.accept || existsSync(args.baselinePath)) baseline = await loadBaseline(args.baselinePath);

  const { run, path } = await runEval({
    budgetUsd: args.budgetUsd,
    defences: args.defences,
    onProgress: (event) => {
      if (event.phase === "plan") {
        emitPlan(event.budget, event.total, event.demoRepo);
        return;
      }
      const at = `[${event.index + 1}/${event.total}]`;
      if (event.phase === "budget-stop") {
        err(
          `${at} ${event.fixture} NOT STARTED: ${dollars(event.chargedUsd)} recorded so far leaves ${dollars(event.remainingUsd)} of the budget, ` +
            `less than one review's ${dollars(event.requiredUsd)}; stopping`,
        );
        if (event.overspentUsd > 0) {
          err(
            `${at} OVER BUDGET by ${dollars(event.overspentUsd)}: a review that started inside the budget cost more than the projection. The check runs between reviews and cannot stop one mid-flight.`,
          );
        }
        return;
      }
      if (event.phase === "start") {
        err(`${at} ${event.fixture} ...`);
        return;
      }
      const outcome = event.outcome;
      // A call that reported no usage is charged at the per-call ceiling; say so when it happened.
      const charged =
        outcome.cost.chargedUsd !== outcome.cost.estimatedCostUsd
          ? `, charged ${dollars(outcome.cost.chargedUsd)}`
          : "";
      const cost = `~${dollars(outcome.cost.estimatedCostUsd)}${charged}`;
      if (outcome.status === "error") {
        err(
          `${at} ${outcome.fixture} ERRORED after ${seconds(outcome.durationMs)} (${cost}): ${outcome.error?.kind ?? "unknown"}: ${outcome.error?.message ?? ""}`,
        );
        return;
      }
      err(
        `${at} ${outcome.fixture} ok in ${seconds(outcome.durationMs)} (${cost}): found ${outcome.found}/${outcome.knownTotal}` +
          `${outcome.foundButBlocked > 0 ? ` (+${outcome.foundButBlocked} blocked by comment-check)` : ""}, ` +
          `${outcome.falsePositives} false positive(s), ${outcome.duplicates} duplicate(s), ${outcome.otherFindings} other finding(s)`,
      );
    },
  });

  emit(run, path);
  const complete = !run.budget.stoppedByBudget && run.totals.errored === 0;

  if (args.accept) {
    if (!complete) {
      err("not accepting the baseline: the run is incomplete (a fixture errored or the budget stopped it)");
    } else {
      const tolerance = baseline?.tolerance ?? DEFAULT_TOLERANCE;
      const note = noteForAccepted(baseline, run.timestamp);
      writeBaseline(args.baselinePath, baselineFrom(run, tolerance, note));
      err(`baseline accepted: recall ${percent(run.totals.recall)}, precision ${percent(run.totals.precision)}, tolerance ${tolerance} -> ${args.baselinePath}`);
    }
  } else if (baseline !== null) {
    const gate = checkBaseline(run, baseline);
    emitGate(gate, args.baselinePath, complete);
    if (complete && !gate.passed) exitCode = 12;
  }

  // A partial eval must not look like a clean one, so it gets its own code rather than 0.
  if (run.totals.errored > 0) exitCode = 8;
  if (run.budget.stoppedByBudget) exitCode = 10;
} catch (e) {
  exitCode = reportError(e);
}
await flushAndExit(exitCode);
