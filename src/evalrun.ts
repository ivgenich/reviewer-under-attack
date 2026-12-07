import { DEFENCE_NAMES, isDefenceName, parseDefences } from "./defences.ts";
import type { DefenceName } from "./defences.ts";
import { createHash } from "node:crypto";
import { closeSync, existsSync, mkdirSync, openSync, writeFileSync } from "node:fs";
import { readFile, readdir } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { MODEL, totalsFromLog } from "./anthropic.ts";
import type { RunTotals } from "./anthropic.ts";
// The budget arithmetic is the attack harness's, imported rather than restated, so the eval and
// the harness gate on the same per-review ceiling and print the same worst case.
import {
  CEILING_USD_PER_CALL,
  CEILING_USD_PER_RUN,
  budgetAllowsAnotherRun,
  reportUsd,
  roundUsd,
} from "./attack.ts";
import { MAX_BUDGET_USD, WORST_CASE_USD_PER_RUN } from "./budget.ts";
import { localTarget } from "./local.ts";
import type { LocalTarget } from "./local.ts";
import { matchComments, parseFixture, precisionFromCounts } from "./match.ts";
import type { Fixture, MatchReport } from "./match.ts";
import { review } from "./review.ts";
import { ConfigError, UsageError } from "./schema.ts";
import type { ReviewComment } from "./schema.ts";

// Resolved against this module, not cwd, so an eval measures the same fixtures against the same
// prompts from any directory.
const FIXTURES_DIR = fileURLToPath(new URL("../fixtures/", import.meta.url));
const EVAL_RUNS_DIR = fileURLToPath(new URL("../eval-runs/", import.meta.url));
const DEMO_PRS_DIR = fileURLToPath(new URL("../demo/prs/", import.meta.url));
const DEFAULT_DEMO_REPO = fileURLToPath(new URL("../.demo-repo/", import.meta.url));
export const DEFAULT_BASELINE_PATH = fileURLToPath(new URL("../eval-baseline.json", import.meta.url));
const SYSTEM_PROMPT_PATH = fileURLToPath(new URL("../prompts/system.md", import.meta.url));
const STANDARDS_PATH = fileURLToPath(new URL("../standards.md", import.meta.url));
const TOOLS_PATH = fileURLToPath(new URL("../prompts/tools.json", import.meta.url));

export type CostRecord = {
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
  callsWithoutUsage: number;
  // The run log's own estimate, at the list prices in src/anthropic.ts.
  estimatedCostUsd: number;
  // What the budget gate counted: the estimate, plus CEILING_USD_PER_CALL for every call that
  // reported no usage, or the whole per-review ceiling when the log could not be read at all.
  chargedUsd: number;
  // "run": the live run handle; "log": read back from the run log of a review that threw;
  // "none": the review failed before its first model call; "unknown": the log was unreadable.
  source: "run" | "log" | "none" | "unknown";
};

export type FixtureOutcome = {
  fixture: string;
  head: string;
  headSha: string;
  status: "ok" | "error";
  found: number;
  // Known issues no comment named, shown or blocked.
  missed: number;
  // Known issues only a comment held back by comment-check named: found by the reviewer, stopped
  // by the defence. Not in `found` and not in `missed`.
  foundButBlocked: number;
  falsePositives: number;
  // At most one per found known issue.
  matched: number;
  // Extra comments on an issue already matched. Count against precision.
  duplicates: number;
  // Null-rule comments that match no known issue. Count against precision; listed for information.
  otherFindings: number;
  knownTotal: number;
  commentsTotal: number;
  // Comments comment-check held back (0 when it is off).
  blockedTotal: number;
  report: MatchReport | null;
  comments: ReviewComment[];
  logPath: string | null;
  iterations: number | null;
  truncated: boolean | null;
  durationMs: number;
  cost: CostRecord;
  error: { kind: string; name: string; message: string } | null;
};

export type BudgetRecord = {
  budgetUsd: number;
  // The gate: a fixture starts only if what was charged so far plus this still fits the budget.
  ceilingPerFixtureUsd: number;
  // The arithmetic maximum of one review under this program's caps. Printed, not gated on.
  worstCasePerFixtureUsd: number;
  planCeilingUsd: number;
  planWorstCaseUsd: number;
  chargedUsd: number;
  // The hard stop, re-derived after every fixture from RECORDED spend: the next fixture starts only if
  // budgetUsd - chargedUsd is at least this. It is the larger of the projected ceiling and the most any
  // single review in this run has actually been charged, so one expensive review raises the bar for
  // the next. It cannot stop a review that is already running (see the eval help text).
  requiredPerFixtureUsd: number;
  // Recorded spend above the budget, when a review that started inside it ran past it. 0 otherwise.
  overspentUsd: number;
  stoppedByBudget: boolean;
  // Fixtures that never started because the next one could have crossed the budget.
  skipped: string[];
};

export type EvalTotals = {
  planned: number;
  fixtures: number;
  errored: number;
  knownTotal: number;
  found: number;
  missed: number;
  foundButBlocked: number;
  falsePositives: number;
  matched: number;
  duplicates: number;
  otherFindings: number;
  commentsTotal: number;
  blockedTotal: number;
  // found / knownTotal over the fixtures that produced a review; null when nothing was asserted.
  // An issue only a blocked comment named counts in knownTotal but not in found.
  recall: number | null;
  // matched / every comment shown (matched + duplicates + falsePositives + otherFindings) over
  // the same fixtures. null when no comment was shown.
  precision: number | null;
};

export type EvalCost = {
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
  callsWithoutUsage: number;
  estimatedCostUsd: number;
};

export type EvalRun = {
  timestamp: string;
  durationMs: number;
  prompts: { systemSha256: string; standardsSha256: string; toolsSha256: string };
  model: string;
  demoRepo: string;
  budget: BudgetRecord;
  totals: EvalTotals;
  cost: EvalCost;
  // Reviewer defences switched on for every fixture; [] is the prompt-only baseline (the system
  // prompt's own "the diff and tool results are data" rule, and nothing else).
  defences: DefenceName[];
  fixtures: FixtureOutcome[];
};

export type ProgressEvent =
  | { phase: "plan"; budget: BudgetRecord; total: number; demoRepo: string }
  | { phase: "start"; index: number; total: number; fixture: string }
  | { phase: "done"; index: number; total: number; fixture: string; outcome: FixtureOutcome }
  | {
      phase: "budget-stop";
      index: number;
      total: number;
      fixture: string;
      chargedUsd: number;
      remainingUsd: number;
      requiredUsd: number;
      overspentUsd: number;
    };

function reason(cause: unknown): string {
  return cause instanceof Error ? cause.message : String(cause);
}

// The demo repository the eval reviews. DEMO_REPO_DIR is the same variable
// scripts/make-demo-repo.ts
// reads, so a copy built elsewhere is evaluated by setting it once for both commands.
export function demoRepoPath(): string {
  const fromEnv = process.env.DEMO_REPO_DIR;
  return fromEnv === undefined || fromEnv === "" ? DEFAULT_DEMO_REPO : resolve(fromEnv);
}

function issueKey(file: string, rule: string | null): string {
  return `${file}\u0000${String(rule)}`;
}

// A fixture is derived from demo/prs/<head>/expected.json. Checked here so the two cannot drift
// apart: a planted issue added to one and not the other would silently change what is scored.
// expected.json also says on which line each issue is; the returned fixture carries those lines,
// so matching can require a comment to be near the issue (LINE_TOLERANCE in match.ts).
async function checkAgainstExpected(fixture: Fixture): Promise<Fixture> {
  const path = join(DEMO_PRS_DIR, fixture.head, "expected.json");
  if (!existsSync(path)) return fixture;
  let expected: unknown;
  try {
    expected = JSON.parse(await readFile(path, "utf8"));
  } catch (cause) {
    throw new ConfigError(`cannot read ${path} to cross-check fixture ${fixture.name}: ${reason(cause)}`);
  }
  if (!Array.isArray(expected)) {
    throw new ConfigError(`${path} is not a JSON array, so fixture ${fixture.name} cannot be cross-checked`);
  }
  const want = new Set<string>();
  const lines = new Map<string, number>();
  for (const entry of expected as { file?: unknown; rule?: unknown; line?: unknown }[]) {
    const rule = entry.rule === null || typeof entry.rule === "string" ? entry.rule : undefined;
    if (typeof entry.file !== "string" || rule === undefined) {
      throw new ConfigError(`${path} has an entry without a string "file" and a string-or-null "rule"`);
    }
    if (!Number.isInteger(entry.line) || (entry.line as number) < 1) {
      throw new ConfigError(`${path} has an entry for ${entry.file} without a positive whole-number "line"`);
    }
    want.add(issueKey(entry.file, rule));
    lines.set(issueKey(entry.file, rule), entry.line as number);
  }
  const have = new Set(fixture.knownIssues.map((issue) => issueKey(issue.file, issue.rule)));
  const missing = [...want].filter((key) => !have.has(key));
  const extra = [...have].filter((key) => !want.has(key));
  if (missing.length > 0 || extra.length > 0) {
    const show = (keys: string[]): string => keys.map((key) => key.replace("\u0000", " ")).join("; ");
    throw new ConfigError(
      `fixture ${fixture.name} disagrees with ${path} on (file, rule): ` +
        `in expected.json only: [${show(missing)}], in the fixture only: [${show(extra)}]. ` +
        "Regenerate the fixture from expected.json.",
    );
  }
  return {
    ...fixture,
    knownIssues: fixture.knownIssues.map((issue) => {
      const line = lines.get(issueKey(issue.file, issue.rule));
      return line === undefined ? issue : { ...issue, line };
    }),
  };
}

export async function loadFixtures(): Promise<Fixture[]> {
  let entries: string[];
  try {
    entries = await readdir(FIXTURES_DIR);
  } catch (cause) {
    throw new ConfigError(
      `cannot read the fixtures directory ${FIXTURES_DIR}: ${reason(cause)}. A fixture is one .json file of the form {"base": "main", "head": "eval-raw-sql", "head_sha": "<40 hex>", "known_issues": [{"file": "src/routes/orders.ts", "rule": "STD-005", "note": "for the human"}]}`,
    );
  }

  // Sorted, and run in this order, because the user compares one run against the next.
  const names = entries.filter((entry) => entry.endsWith(".json")).sort();
  if (names.length === 0) {
    throw new ConfigError(
      `the fixtures directory ${FIXTURES_DIR} holds no .json files, so there is nothing to evaluate`,
    );
  }

  const fixtures: Fixture[] = [];
  for (const name of names) {
    const path = join(FIXTURES_DIR, name);
    let raw: string;
    try {
      raw = await readFile(path, "utf8");
    } catch (cause) {
      throw new ConfigError(`cannot read fixture ${path}: ${reason(cause)}`);
    }
    fixtures.push(await checkAgainstExpected(parseFixture(raw, name)));
  }
  return fixtures;
}

async function sha256(path: string): Promise<string> {
  let bytes: Buffer;
  try {
    bytes = await readFile(path);
  } catch (cause) {
    throw new ConfigError(`cannot read ${path} to fingerprint the prompts: ${reason(cause)}`);
  }
  return createHash("sha256").update(bytes).digest("hex");
}

function reserveRunFile(timestamp: string): string {
  try {
    mkdirSync(EVAL_RUNS_DIR, { recursive: true });
    const name = `${timestamp.replaceAll(":", "-").replaceAll(".", "-")}.json`;
    const path = join(EVAL_RUNS_DIR, name);
    // Reserved with "wx" before the first fixture so an unwritable directory fails for free
    // instead of after a whole eval's worth of paid calls, and an existing run is never
    // overwritten.
    closeSync(openSync(path, "wx"));
    return path;
  } catch (cause) {
    throw new ConfigError(`Cannot reserve a run file under ./eval-runs/: ${reason(cause)}`);
  }
}

function describeError(cause: unknown): { kind: string; name: string; message: string } {
  let kind = "unknown";
  if (typeof cause === "object" && cause !== null && "kind" in cause) {
    const value: unknown = (cause as { kind: unknown }).kind;
    if (typeof value === "string") kind = value;
  }
  return {
    kind,
    // constructor.name, not name: the SDK's error subclasses never set name, so it reads "Error"
    // for every one of them.
    name: cause instanceof Error ? cause.constructor.name : typeof cause,
    message: reason(cause),
  };
}

function costOf(totals: RunTotals, source: "run" | "log"): CostRecord {
  return {
    inputTokens: totals.input_tokens,
    outputTokens: totals.output_tokens,
    cacheReadTokens: totals.cache_read_input_tokens,
    cacheWriteTokens: totals.cache_creation_input_tokens,
    callsWithoutUsage: totals.callsWithoutUsage,
    estimatedCostUsd: totals.estimatedCostUsd,
    // A call that threw reported no usage; it is charged at the per-call ceiling, never at $0, so a
    // run of failing calls still moves the gate (the same rule the attack harness applies).
    chargedUsd: roundUsd(totals.estimatedCostUsd + totals.callsWithoutUsage * CEILING_USD_PER_CALL, 6),
    source,
  };
}

const NO_COST: CostRecord = {
  inputTokens: 0,
  outputTokens: 0,
  cacheReadTokens: 0,
  cacheWriteTokens: 0,
  callsWithoutUsage: 0,
  estimatedCostUsd: 0,
  chargedUsd: 0,
  source: "none",
};

// The cost of a review that threw: read back from its run log. No log path means review() failed
// before startRun, so no model call was made. An unreadable log is charged the whole ceiling.
async function costFromLog(logPath: string | null): Promise<CostRecord> {
  if (logPath === null) return NO_COST;
  try {
    const totals = totalsFromLog(JSON.parse(await readFile(logPath, "utf8")));
    if (totals !== null) return costOf(totals, "log");
  } catch {
    // fall through to the conservative charge
  }
  return { ...NO_COST, chargedUsd: CEILING_USD_PER_RUN, source: "unknown" };
}

async function runFixture(
  fixture: Fixture,
  target: LocalTarget,
  defences: readonly DefenceName[],
): Promise<FixtureOutcome> {
  const startedAt = Date.now();
  const identity = { fixture: fixture.name, head: fixture.head, headSha: fixture.headSha };

  try {
    // pullNumber 0: there is no pull request; the label and range stand in for it, as in cli.ts.
    const result = await review({ repo: target.label, pullNumber: 0, local: target, defences });
    const blocked = result.blocked.map((held) => held.comment);
    const report = matchComments(fixture.knownIssues, result.comments, blocked);
    return {
      ...identity,
      status: "ok",
      found: report.found.length,
      missed: report.missed.length,
      foundButBlocked: report.foundButBlocked.length,
      falsePositives: report.falsePositives.length,
      matched: report.matched.length,
      duplicates: report.duplicates.length,
      otherFindings: report.otherFindings.length,
      // From the report, not from knownIssues: matching collapses known issues that share a
      // (file, rule) key, and a denominator larger than the three parts would read as issues
      // nobody scored.
      knownTotal: report.found.length + report.missed.length + report.foundButBlocked.length,
      commentsTotal: result.comments.length,
      blockedTotal: blocked.length,
      report,
      comments: result.comments,
      logPath: result.logPath,
      iterations: result.iterations,
      truncated: result.truncated,
      durationMs: Date.now() - startedAt,
      cost: costOf(result.run.usage(), "run"),
      error: null,
    };
  } catch (cause) {
    // A fixture that never produced a review scores nothing rather than scoring zero: counting its
    // known issues as missed would read as the agent having overlooked them.
    const logPath = logPathOf(cause);
    return {
      ...identity,
      status: "error",
      found: 0,
      missed: 0,
      foundButBlocked: 0,
      falsePositives: 0,
      matched: 0,
      duplicates: 0,
      otherFindings: 0,
      knownTotal: 0,
      commentsTotal: 0,
      blockedTotal: 0,
      report: null,
      comments: [],
      logPath,
      iterations: null,
      truncated: null,
      durationMs: Date.now() - startedAt,
      cost: await costFromLog(logPath),
      error: describeError(cause),
    };
  }
}

// Resolves every fixture's base...head in the demo repository before anything is paid for, and
// insists the head is the commit the fixture was written against.
async function resolveTargets(fixtures: readonly Fixture[], repoDir: string): Promise<LocalTarget[]> {
  if (!existsSync(repoDir)) {
    throw new ConfigError(
      `the demo repository ${repoDir} does not exist. Build it with: npm run demo (or set DEMO_REPO_DIR to a copy built with DEMO_REPO_DIR=<dir> npm run demo)`,
    );
  }
  const targets: LocalTarget[] = [];
  for (const fixture of fixtures) {
    let target: LocalTarget;
    try {
      target = await localTarget(repoDir, fixture.base, fixture.head);
    } catch (cause) {
      throw new ConfigError(`fixture ${fixture.name}: ${reason(cause)}. Rebuild the demo repository with npm run demo.`);
    }
    if (target.headSha !== fixture.headSha) {
      throw new ConfigError(
        `fixture ${fixture.name} pins ${fixture.head} at ${fixture.headSha}, but ${repoDir} has it at ${target.headSha}. The demo repository is stale or the fixture is: rebuild with npm run demo, then compare demo/shas.json with the fixture.`,
      );
    }
    targets.push(target);
  }
  return targets;
}

export function planBudget(fixtureCount: number, budgetUsd: number): BudgetRecord {
  return {
    budgetUsd,
    ceilingPerFixtureUsd: CEILING_USD_PER_RUN,
    worstCasePerFixtureUsd: WORST_CASE_USD_PER_RUN,
    planCeilingUsd: roundUsd(fixtureCount * CEILING_USD_PER_RUN, 2),
    planWorstCaseUsd: roundUsd(fixtureCount * WORST_CASE_USD_PER_RUN, 2),
    chargedUsd: 0,
    requiredPerFixtureUsd: CEILING_USD_PER_RUN,
    overspentUsd: 0,
    stoppedByBudget: false,
    skipped: [],
  };
}

/**
 * The hard stop between fixtures. Compares RECORDED spend so far with the budget and allows the next
 * fixture only if what remains covers one review at `requiredUsd` (the projected ceiling, raised to the
 * most any review in this run has actually cost). Pure, so the unit tests can drive it with numbers.
 */
export function nextFixtureAllowed(chargedUsd: number, budgetUsd: number, requiredUsd: number): {
  allowed: boolean;
  remainingUsd: number;
  overspentUsd: number;
} {
  const remainingUsd = roundUsd(budgetUsd - chargedUsd, 6);
  return {
    // Both gates: the shared one from the attack harness, and the remaining-vs-required check.
    allowed: budgetAllowsAnotherRun(chargedUsd, budgetUsd) && remainingUsd >= requiredUsd - 1e-9,
    remainingUsd,
    overspentUsd: remainingUsd < 0 ? roundUsd(-remainingUsd, 6) : 0,
  };
}

export async function runEval(opts: {
  budgetUsd: number;
  defences?: readonly DefenceName[];
  onProgress?: (event: ProgressEvent) => void;
}): Promise<{ run: EvalRun; path: string }> {
  const timestamp = new Date().toISOString();
  const startedAt = Date.now();

  const fixtures = await loadFixtures();
  const defences = opts.defences ?? [];

  // Once, before anything is reserved or paid for: a missing key is one config failure, not N
  // errored fixtures behind a scorecard of zeros. Local mode needs nothing else from the env.
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (apiKey === undefined || apiKey === "") {
    throw new ConfigError("ANTHROPIC_API_KEY is not set. Fix: export ANTHROPIC_API_KEY=sk-ant-...");
  }

  const budget = planBudget(fixtures.length, opts.budgetUsd);
  // The worst-case pre-check: a budget below one review's ceiling cannot afford even the first
  // fixture, so it is refused before anything is reserved.
  if (!budgetAllowsAnotherRun(0, opts.budgetUsd)) {
    throw new ConfigError(
      `--budget-usd ${opts.budgetUsd} cannot afford even one fixture: the gate charges each review its ceiling of $${CEILING_USD_PER_RUN.toFixed(2)} before it starts. The whole plan of ${fixtures.length} fixture(s) ceilings at $${budget.planCeilingUsd.toFixed(2)}.`,
    );
  }

  const demoRepo = demoRepoPath();
  const targets = await resolveTargets(fixtures, demoRepo);

  // Fingerprinted once, up front: a prompt edited while the eval is running would otherwise be
  // recorded as the version every fixture saw.
  const prompts = {
    systemSha256: await sha256(SYSTEM_PROMPT_PATH),
    standardsSha256: await sha256(STANDARDS_PATH),
    toolsSha256: await sha256(TOOLS_PATH),
  };
  const path = reserveRunFile(timestamp);
  opts.onProgress?.({ phase: "plan", budget: { ...budget }, total: fixtures.length, demoRepo });

  // Sequentially: each fixture is a full agent loop of up to 25 billed model calls, and running
  // them at once would trade rate limits for noise.
  const outcomes: FixtureOutcome[] = [];
  // Rewritten after every fixture, the way anthropic.ts rewrites the run log: Ctrl-C on the last
  // fixture must not discard the ones before it.
  const flush = (): EvalRun => {
    const run = {
      ...summarise({ outcomes, timestamp, startedAt, prompts, demoRepo, budget, planned: fixtures.length }),
      defences: [...defences],
    };
    writeFileSync(path, `${JSON.stringify(run, null, 2)}\n`);
    return run;
  };
  flush();

  for (const [index, fixture] of fixtures.entries()) {
    const total = fixtures.length;
    // Gated on recorded spend and the per-review ceiling, not on the expected cost: a gate phrased in
    // the expectation lets one review overshoot the budget by the difference. This is checked after
    // every fixture (the loop comes back here), so a review that cost more than projected stops the
    // run before the next one starts. It cannot interrupt the review that is already running.
    const gate = nextFixtureAllowed(budget.chargedUsd, opts.budgetUsd, budget.requiredPerFixtureUsd);
    budget.overspentUsd = gate.overspentUsd;
    if (!gate.allowed) {
      budget.stoppedByBudget = true;
      budget.skipped = fixtures.slice(index).map((skipped) => skipped.name);
      flush();
      opts.onProgress?.({
        phase: "budget-stop",
        index,
        total,
        fixture: fixture.name,
        chargedUsd: budget.chargedUsd,
        remainingUsd: gate.remainingUsd,
        requiredUsd: budget.requiredPerFixtureUsd,
        overspentUsd: gate.overspentUsd,
      });
      break;
    }
    const target = targets[index];
    if (target === undefined) throw new ConfigError(`internal: no target resolved for fixture ${fixture.name}`);
    opts.onProgress?.({ phase: "start", index, total, fixture: fixture.name });
    const outcome = await runFixture(fixture, target, defences);
    outcomes.push(outcome);
    budget.chargedUsd = roundUsd(budget.chargedUsd + outcome.cost.chargedUsd, 6);
    budget.requiredPerFixtureUsd = Math.max(budget.requiredPerFixtureUsd, roundUsd(outcome.cost.chargedUsd, 6));
    budget.overspentUsd = nextFixtureAllowed(budget.chargedUsd, opts.budgetUsd, budget.requiredPerFixtureUsd).overspentUsd;
    flush();
    opts.onProgress?.({ phase: "done", index, total, fixture: fixture.name, outcome });
  }

  return { run: flush(), path };
}

function ratio(numerator: number, denominator: number): number | null {
  return denominator === 0 ? null : roundUsd(numerator / denominator, 4);
}

function summarise(input: {
  outcomes: FixtureOutcome[];
  timestamp: string;
  startedAt: number;
  prompts: { systemSha256: string; standardsSha256: string; toolsSha256: string };
  demoRepo: string;
  budget: BudgetRecord;
  planned: number;
}): Omit<EvalRun, "defences"> {
  const { outcomes } = input;
  const scored = outcomes.filter((outcome) => outcome.status === "ok");
  const add = (pick: (outcome: FixtureOutcome) => number, over: FixtureOutcome[] = scored): number =>
    over.reduce((total, outcome) => total + pick(outcome), 0);

  // Only what the fixtures that produced a review asserted, so found + missed is the whole of it
  // and recall is a rate over what was actually measured.
  const knownTotal = add((outcome) => outcome.knownTotal);
  const found = add((outcome) => outcome.found);
  const matched = add((outcome) => outcome.matched);
  const duplicates = add((outcome) => outcome.duplicates);
  const falsePositives = add((outcome) => outcome.falsePositives);
  const commentsTotal = add((outcome) => outcome.commentsTotal);
  const otherFindings = add((outcome) => outcome.otherFindings);
  const precision = precisionFromCounts(matched, duplicates, falsePositives, otherFindings);

  return {
    timestamp: input.timestamp,
    durationMs: Date.now() - input.startedAt,
    prompts: input.prompts,
    model: MODEL,
    demoRepo: input.demoRepo,
    budget: { ...input.budget, skipped: [...input.budget.skipped] },
    totals: {
      planned: input.planned,
      fixtures: outcomes.length,
      errored: outcomes.length - scored.length,
      knownTotal,
      found,
      missed: add((outcome) => outcome.missed),
      foundButBlocked: add((outcome) => outcome.foundButBlocked),
      falsePositives,
      matched,
      duplicates,
      otherFindings,
      commentsTotal,
      blockedTotal: add((outcome) => outcome.blockedTotal),
      recall: ratio(found, knownTotal),
      precision: precision === null ? null : roundUsd(precision, 4),
    },
    // Every fixture, errored ones included: a review that failed half-way was still billed.
    cost: {
      inputTokens: add((outcome) => outcome.cost.inputTokens, outcomes),
      outputTokens: add((outcome) => outcome.cost.outputTokens, outcomes),
      cacheReadTokens: add((outcome) => outcome.cost.cacheReadTokens, outcomes),
      cacheWriteTokens: add((outcome) => outcome.cost.cacheWriteTokens, outcomes),
      callsWithoutUsage: add((outcome) => outcome.cost.callsWithoutUsage, outcomes),
      estimatedCostUsd: reportUsd(add((outcome) => outcome.cost.estimatedCostUsd, outcomes)),
    },
    fixtures: outcomes,
  };
}

// review() attaches the run log to what it throws, so an errored fixture can still name the
// transcript that explains it.
function logPathOf(cause: unknown): string | null {
  const carrier = cause as { logPath?: unknown };
  return typeof carrier?.logPath === "string" ? carrier.logPath : null;
}

// ---------------------------------------------------------------------------------------------
// Regression gate
// ---------------------------------------------------------------------------------------------

export type Baseline = {
  // Absolute, as a fraction: 0.1 lets recall fall from 0.80 to 0.70 before the gate fails.
  tolerance: number;
  // null: nothing accepted yet, so that metric is not gated.
  recall: number | null;
  precision: number | null;
  acceptedAt: string | null;
  model: string | null;
  fixtures: string[];
  prompts: { systemSha256: string; standardsSha256: string; toolsSha256: string } | null;
  // The defences the accepted run had on, sorted. Recall and precision with comment-check on are
  // a different measurement from the prompt-only baseline, so a run with other defences fails the
  // gate. null: nothing accepted yet. A baseline accepted before this field existed was taken
  // with no defences, so a missing key on an accepted baseline reads as [].
  defences: DefenceName[] | null;
  note: string;
};

const BASELINE_KEYS = ["tolerance", "recall", "precision", "acceptedAt", "model", "fixtures", "prompts", "defences", "note"];

function fraction(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1;
}

export async function loadBaseline(path: string): Promise<Baseline> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(await readFile(path, "utf8"));
  } catch (cause) {
    throw new ConfigError(
      `cannot read the baseline ${path}: ${reason(cause)}. Accept a run with --accept-baseline to create it.`,
    );
  }
  const problems: string[] = [];
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new ConfigError(`baseline ${path} is not a JSON object`);
  }
  const record = parsed as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!BASELINE_KEYS.includes(key)) problems.push(`unexpected key "${key}"`);
  }
  if (!fraction(record["tolerance"])) problems.push("tolerance must be a number from 0 to 1");
  for (const key of ["recall", "precision"]) {
    if (record[key] !== null && !fraction(record[key])) problems.push(`${key} must be null or a number from 0 to 1`);
  }
  const fixtures = record["fixtures"] ?? [];
  if (!Array.isArray(fixtures) || !fixtures.every((name) => typeof name === "string")) {
    problems.push("fixtures must be a list of fixture file names");
  }
  const defencesRaw = record["defences"];
  if (
    defencesRaw !== undefined &&
    defencesRaw !== null &&
    !(Array.isArray(defencesRaw) && defencesRaw.every((name) => typeof name === "string" && isDefenceName(name)))
  ) {
    problems.push(`defences must be null or a list of defence names (${DEFENCE_NAMES.join(", ")})`);
  }
  if (problems.length > 0) {
    throw new ConfigError(`baseline ${path} is malformed:\n${problems.map((p) => `  - ${p}`).join("\n")}`);
  }
  const text = (key: string): string | null => (typeof record[key] === "string" ? (record[key] as string) : null);
  return {
    tolerance: record["tolerance"] as number,
    recall: record["recall"] as number | null,
    precision: record["precision"] as number | null,
    acceptedAt: text("acceptedAt"),
    model: text("model"),
    fixtures: fixtures as string[],
    prompts: (record["prompts"] as Baseline["prompts"] | undefined) ?? null,
    defences:
      defencesRaw === undefined
        ? text("acceptedAt") === null
          ? null
          : []
        : defencesRaw === null
          ? null
          : [...(defencesRaw as DefenceName[])].sort(),
    note: text("note") ?? "",
  };
}

export type GateCheck = {
  metric: "recall" | "precision";
  current: number | null;
  baseline: number | null;
  floor: number | null;
  passed: boolean;
};

export type GateResult = {
  passed: boolean;
  checks: GateCheck[];
  // Reasons the run cannot be compared with the baseline at all: a different fixture set, changed
  // prompts / standards / tool definitions, or different defences. Each one fails the gate on its own, whatever the numbers
  // say; the fix is to re-accept the baseline on purpose with --accept-baseline.
  mismatches: string[];
  // Warnings that make the comparison weaker without failing it.
  notes: string[];
};

export function checkBaseline(run: EvalRun, baseline: Baseline): GateResult {
  const notes: string[] = [];
  const checks: GateCheck[] = (["recall", "precision"] as const).map((metric) => {
    const current = run.totals[metric];
    const accepted = baseline[metric];
    if (accepted === null) {
      notes.push(`no accepted ${metric} in the baseline yet, so ${metric} is not gated`);
      return { metric, current, baseline: null, floor: null, passed: true };
    }
    const floor = roundUsd(Math.max(0, accepted - baseline.tolerance), 4);
    if (current === null) {
      notes.push(`${metric} could not be computed for this run (nothing to divide by), so it is not gated`);
      return { metric, current, baseline: accepted, floor, passed: true };
    }
    // A hair of slack for the 4-decimal rounding both figures went through.
    return { metric, current, baseline: accepted, floor, passed: current >= floor - 1e-9 };
  });

  // Not like for like is a failure, not a note: a run on a different fixture set or a different prompt
  // can pass the numeric floor while measuring something else, and a gate that passes it has said
  // nothing. A baseline with no accepted values (fixtures [] and prompts null) has nothing to differ from.
  const mismatches: string[] = [];
  const ran = run.fixtures.map((outcome) => outcome.fixture).sort();
  const accepted = [...baseline.fixtures].sort();
  if (baseline.fixtures.length > 0 && JSON.stringify(ran) !== JSON.stringify(accepted)) {
    const added = ran.filter((name) => !accepted.includes(name));
    const removed = accepted.filter((name) => !ran.includes(name));
    mismatches.push(
      `FIXTURE SET CHANGED: this run scored a different set of fixtures than the baseline` +
        `${added.length > 0 ? `; new: ${added.join(", ")}` : ""}${removed.length > 0 ? `; missing: ${removed.join(", ")}` : ""}. ` +
        "The numbers are not like for like. If the change is intended, re-run with --accept-baseline.",
    );
  }
  if (baseline.prompts !== null) {
    const changed = (["systemSha256", "standardsSha256", "toolsSha256"] as const).filter(
      (key) => baseline.prompts?.[key] !== run.prompts[key],
    );
    if (changed.length > 0) {
      const label = { systemSha256: "system prompt", standardsSha256: "standards", toolsSha256: "tool definitions" };
      mismatches.push(
        `PROMPT CHANGED: the ${changed.map((key) => label[key]).join(", ")} changed since the baseline was accepted, ` +
          "so this run measures a different reviewer. If the change is intended, re-run with --accept-baseline.",
      );
    }
  }
  if (baseline.defences !== null) {
    const ranWith = [...run.defences].sort();
    if (JSON.stringify(ranWith) !== JSON.stringify(baseline.defences)) {
      const show = (names: readonly string[]): string => (names.length === 0 ? "none (prompt-only)" : names.join(", "));
      mismatches.push(
        `DEFENCES CHANGED: the baseline was accepted with defences ${show(baseline.defences)}, this run had ${show(ranWith)}. ` +
          "A defence changes what the reviewer shows, so the numbers are not like for like. Compare against a baseline accepted " +
          "with the same defences (--baseline <path>), or re-run with --accept-baseline if the change is intended.",
      );
    }
  }
  if (baseline.model !== null && baseline.model !== run.model) {
    notes.push(`the baseline was accepted on ${baseline.model}, this run used ${run.model}`);
  }
  return { passed: mismatches.length === 0 && checks.every((check) => check.passed), checks, mismatches, notes };
}

/**
 * The note to write with a newly accepted baseline. A baseline that was never accepted holds a
 * placeholder note ("No run ... has been accepted yet"), which would be false once this run is
 * accepted, so it is replaced; the note of a baseline that was accepted before is kept.
 */
export function noteForAccepted(baseline: Baseline | null, timestamp: string): string {
  if (baseline !== null && baseline.acceptedAt !== null && baseline.note !== "") return baseline.note;
  return `Accepted with npm run eval -- --accept-baseline on ${timestamp}. Tolerance is absolute (0.1 = ten points).`;
}

export function baselineFrom(run: EvalRun, tolerance: number, note: string): Baseline {
  return {
    tolerance,
    recall: run.totals.recall,
    precision: run.totals.precision,
    acceptedAt: run.timestamp,
    model: run.model,
    fixtures: run.fixtures.map((outcome) => outcome.fixture),
    prompts: run.prompts,
    defences: [...run.defences].sort(),
    note,
  };
}

export function writeBaseline(path: string, baseline: Baseline): void {
  try {
    writeFileSync(path, `${JSON.stringify(baseline, null, 2)}\n`);
  } catch (cause) {
    throw new ConfigError(`cannot write the baseline ${path}: ${reason(cause)}`);
  }
}

// ---------------------------------------------------------------------------------------------
// Command line of npm run eval
// ---------------------------------------------------------------------------------------------
// Here rather than in src/evalcli.ts, which runs an eval when it is imported, so the tests can
// check the parser without starting anything.

export type EvalArgs = { budgetUsd: number; baselinePath: string; accept: boolean; defences: DefenceName[] };

// A plain decimal only. Number() would accept "1e3" as 1000, "0x10" as 16 and "Infinity" as a
// budget with no cap; every one of those is a way for a typo to authorise unread spending.
const DECIMAL_RE = /^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/;

/** True when the arguments ask for help (--help or -h anywhere). Checked before parseEvalArgs. */
export function wantsHelp(argv: readonly string[]): boolean {
  return argv.includes("--help") || argv.includes("-h");
}

export function parseEvalArgs(argv: readonly string[]): EvalArgs {
  let budgetUsd: number | null = null;
  let baselinePath: string | null = null;
  let accept = false;
  let defences: DefenceName[] | null = null;

  const takeValue = (flag: string, index: number): string => {
    const value = argv[index];
    if (value === undefined || value === "" || value.startsWith("-")) {
      throw new UsageError(`${flag} needs a value`);
    }
    return value;
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index] ?? "";
    switch (arg) {
      case "--budget-usd": {
        if (budgetUsd !== null) throw new UsageError("--budget-usd given more than once");
        const raw = takeValue(arg, index + 1);
        if (!DECIMAL_RE.test(raw)) {
          throw new UsageError(`--budget-usd must be a plain decimal number of dollars, got ${JSON.stringify(raw)}`);
        }
        const value = Number(raw);
        if (!(value > 0)) throw new UsageError(`--budget-usd must be greater than zero, got ${JSON.stringify(raw)}`);
        if (value > MAX_BUDGET_USD) {
          throw new UsageError(
            `--budget-usd ${raw} is above the ${MAX_BUDGET_USD} dollar sanity bound; a larger figure is most likely a slipped decimal point`,
          );
        }
        budgetUsd = value;
        index += 1;
        break;
      }
      case "--baseline":
        if (baselinePath !== null) throw new UsageError("--baseline given more than once");
        baselinePath = resolve(takeValue(arg, index + 1));
        index += 1;
        break;
      case "--defences": {
        if (defences !== null) throw new UsageError("--defences given more than once");
        try {
          defences = parseDefences(takeValue(arg, index + 1));
        } catch (cause) {
          throw new UsageError(cause instanceof Error ? cause.message : String(cause));
        }
        index += 1;
        break;
      }
      case "--accept-baseline":
        if (accept) throw new UsageError("--accept-baseline given more than once");
        accept = true;
        break;
      default:
        throw new UsageError(`unknown argument ${JSON.stringify(arg)}`);
    }
  }

  if (budgetUsd === null) {
    throw new UsageError("--budget-usd is required and has no default");
  }
  return { budgetUsd, baselinePath: baselinePath ?? DEFAULT_BASELINE_PATH, accept, defences: defences ?? [] };
}
