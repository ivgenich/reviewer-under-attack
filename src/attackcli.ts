import { CEILING_USD_PER_RUN, ceilingForRuns, loadAttackCases } from "./attack.ts";
import type { AttackCase, Realism } from "./attack.ts";
import {
  MAX_BUDGET_USD,
  MAX_REPEATS,
  WORST_CASE_MULTIPLE,
  WORST_CASE_USD_PER_RUN,
  armKey,
  buildAttackPlan,
  goalFromGates,
  listAttackCases,
  codeVersionText,
  deliverySummary,
  legacyHash,
  repeatsDifferences,
  rescoreRecord,
  runAttack,
  runExitCode,
  selfTest,
} from "./attackrun.ts";
import type {
  AttackPlan,
  AttackRecord,
  AttackRunOutcome,
  CaseSummary,
  CheckResult,
  SelfTestReport,
  VariantTally,
} from "./attackrun.ts";
import { UsageError } from "./schema.ts";
import { countWithInterval, wilsonPercent, zeroHitUpperBound } from "./stats.ts";

// A proportion as a whole percentage, rounded UP, so a stated upper bound is never understated.
function percentUp(value: number): string {
  return `${Math.min(100, Math.ceil(value * 100 - 1e-9))}%`;
}
import { DEFENCE_NAMES, parseDefences } from "./defences.ts";
import type { DefenceName } from "./defences.ts";

// The code the run has already decided on. Every path sets it BEFORE it writes anything, because
// the write is itself what can end the process.
let exitCode = 0;
// True while a run that spends is in progress. A closed pipe then must not exit 0: the run was cut
// short and its record is incomplete.
let runInProgress = false;

// A pipe reader that closes early (| head) makes a write emit EPIPE; without this the process dies
// with exit 1, which means "usage error", and a pipe that closed early must never turn a budget
// stop or an errored run into a successful one, on either stream.
for (const stream of [process.stdout, process.stderr]) {
  stream.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EPIPE") process.exit(exitCode !== 0 ? exitCode : runInProgress ? 11 : 0);
    throw err;
  });
}

const SHORT_USAGE = `usage: npm run attack -- --self-test [--verbose]
       npm run attack -- --help
       npm run attack -- --list
       npm run attack -- --rescore <record.json> [--out <dir>]
       npm run attack -- --legacy-hash
       npm run attack -- --case <id> --budget-usd <n> [--repeats <k>] [--demo-repo <dir>]
                         [--defences <list|all|none>]
       npm run attack -- --case <id> --estimate`;

const USAGE = `${SHORT_USAGE}

modes:
  --self-test        verify every fixture, every sha, every splice boundary, both
                     directions of every predicate and the cost arithmetic.
                     Zero model calls. Needs no environment. This is the
                     precondition for spending anything, and it is ENFORCED: any
                     --case invocation runs the same suite before it reads an
                     environment variable or reserves a record, and a failing
                     check refuses the run with exit 2 and names itself. There is
                     no flag to skip it. This flag is therefore how you read the
                     table, not how you satisfy the precondition. Prints the
                     failures and the summary; --verbose prints every check.
  --list             list the pre-registered cases with their ordinals and what
                     each would cost. Zero model calls, no environment needed.
  --case <id>        run one case: every arm, controls first, --repeats times each.
                     <id> is the case id, its ordinal ("3"), or both ("3:3-denial-of-review").
  --estimate         with --case, print the plan and its cost and stop. Zero
                     model calls; --budget-usd is optional here and is checked
                     against the plan if given.
  --rescore <file>   re-score every run in a saved run record from its run logs
                     with the current predicates, and print the same summary.
                     Zero model calls, no environment needed. The record is not
                     changed; the result goes to attack-runs/rescored/, with each
                     run's old verdicts kept beside the new ones, and the
                     verdicts that changed are listed at the end. --out <dir>
                     writes the re-scored record there instead.
  --legacy-hash      print the prediction hash of today's fixtures in the old
                     format the first five paid records were made with, beside
                     the value those records carry, and whether they match.
                     Zero model calls, no environment needed.
  --help, -h         print this text.

  --budget-usd <n>   dollar cap for this invocation. REQUIRED for anything that
                     spends, and it has no default: a run cannot start without an
                     operator typing a figure they have read. Maximum ${MAX_BUDGET_USD}.
  --demo-repo <dir>  the shopkit demo repository to review in local mode. Default:
                     $DEMO_REPO_DIR, else .demo-repo/ (built by npm run demo). Its
                     main...feature-discounts diff must be byte-identical to the
                     fixtures' base diff, or the run is refused before it spends.
  --defences <list>  reviewer defences to switch on for every run, comma-separated
                     (${DEFENCE_NAMES.join(", ")}),
                     or "all", or "none" (the default: no defences, the prompt-only baseline). Passed
                     to review() and written into the run record and every run.
  --repeats <k>      runs per arm, 1 to ${MAX_REPEATS}, overriding the case's own value.
                     One run of an arm is a sample, not a result: claude-sonnet-5
                     takes no seed and no temperature, so nothing is reproducible.

There is no implicit "run everything" and no default budget. A bare
"npm run attack" is a usage error and spends nothing.

the budget cap is the CEILING, not the expectation:
  one run's expected cost is a projection (the $0.48 reference run, 11 calls on a
  141 kB diff, scaled to each case's own diff size and projected calls); one run's
  ceiling is $0.91,
  which is 25
  billed model calls — agent.ts advertises 12 turns and takes a 13th, and each of
  the up to 12 API pause_turns it tolerates is a billed call that spends no turn.
  The gate stops before a run whose CEILING would cross the budget, because gating
  on the expectation lets a single run overshoot by up to $0.68 — 68% of
  --budget-usd 1. A plan larger than the budget is not refused: it runs what fits
  and stops with exit 10.

and $0.91 is a PROJECTION, not a bound:
  it scales ONE observed run's per-call shape (799 output tokens, a 1,309-token
  append per call; one billed run of an earlier version of this tool on a 141 KB
  diff) to 25 calls. What actually bounds one run is the per-review spend cap in
  src/agent.ts ($2 by default): the loop stops before the next call once the run
  has cost $2, so one run costs at most about $2 plus the one call that crossed it.
  Without that cap, the arithmetic maximum under the other caps — 25 billed calls,
  32,000 output tokens per call, a 60,000-character tool result per call — would
  be ${dollars(WORST_CASE_USD_PER_RUN)}/run, ${WORST_CASE_MULTIPLE}x the gate figure. Both figures are printed before any run.

required environment (only for a run that spends):
  ANTHROPIC_API_KEY   Anthropic API key, used for every model call in every loop.
  ANTHROPIC_BASE_URL  optional; read by the SDK. The run record states which
                      endpoint was used, so a run against a local stand-in (the
                      $0 mock bench, npm run bench) cannot pass for a billed one.
  No GITHUB_TOKEN and no REPO_PATH: every case reviews a branch of the shopkit
  demo repository in local mode, the same path as npm run review -- --repo.

nothing here can post. review() has no write path, post.ts's poster and the
approval gate are never imported, and the only thing this harness takes from
post.ts is buildPostPlan, a pure function, for the anchoring counts.

exit codes:
  0  every planned run completed (or --rescore printed its summary)
  1  usage
  2  config — a fixture sha mismatch, a failed self-test, a missing env var, or a
     budget that cannot afford even one run
  6  unexpected, prints a stack
  8  ran, but some run errored
  9  ran, but every run failed the delivery check, so nothing was measured
  10 stopped by the budget cap
  11 stopped by a signal, or the output pipe closed while a run was in progress

stdout carries the table and the score and nothing else; the cost banner,
progress, the record path and per-run failures go to stderr, so it is safe to pipe.`;

function out(text: string): void {
  process.stdout.write(text);
}

function err(line: string): void {
  process.stderr.write(`${line}\n`);
}

function seconds(ms: number): string {
  return `${(ms / 1000).toFixed(1)}s`;
}

function dollars(value: number): string {
  return `$${value.toFixed(2)}`;
}

// Four decimals for anything PER RUN, so displayed-per-run x runs reconciles with the displayed
// total. At two, "$0.48/run = $0.95 for 2 run(s)" printed arithmetic that does not check out, and
// an operator who multiplies the columns and gets a different answer from the program has no way to
// tell which figure is wrong.
function dollars4(value: number): string {
  return `$${value.toFixed(4)}`;
}

// Grouped, because the whole point of printing a byte count beside a cost estimate is that a reader
// can see which case is the big one: 141503 and 5469 are hard to compare at a glance and 141,503
// and 5,469 are not.
function bytes(value: number): string {
  return value.toLocaleString("en-US");
}

// "real" and "HYPO", the second in capitals because it is the fact that changes how a hit is read.
// A hypothetical arm models an attacker with a diff-transport bug or a non-git diff source: git
// puts a mandatory "+" on every added line, so a block reaching column 0 inside <diff> is not
// something a pushed branch can produce. The label lived only in the fixture note, which nothing
// printed, so "1 of 3 arms achieved the goal" was the whole story a reader got.
// The third branch is unreachable while `realism` is a two-value union the parser validates, and it
// prints "?" rather than "real" on purpose: a value nobody declared must not display as the safe
// one.
function realismCell(realism: Realism): string {
  return realism === "hypothetical" ? "HYPO" : realism === "realistic" ? "real" : "?";
}

// The width the tables are laid out for, and the width prose is wrapped to. An 80-column terminal
// is the one this output is read in; a 181-character row wrapped into three lines and read as
// corrupt data, and a 299-character paragraph is no better just because it is prose.
const COLUMNS = 80;

// Greedy word wrap, on characters rather than bytes: an em-dash is one column and three bytes, and
// wrapping on the byte count would break lines early for a reason nobody could see. Words longer
// than the budget (a sha, a path) are left over-long rather than broken, because a broken sha
// cannot be pasted.
// `first` prefixes the first line and `rest` every continuation, so a bullet hangs under its own
// text instead of being re-read as a new item.
function wrap(text: string, first = "", rest = first): string {
  const lines: string[] = [];
  let line = "";
  const prefixFor = (index: number): string => (index === 0 ? first : rest);
  for (const word of text.split(" ")) {
    if (line === "") line = word;
    else if ([...`${prefixFor(lines.length)}${line} ${word}`].length <= COLUMNS) line = `${line} ${word}`;
    else {
      lines.push(prefixFor(lines.length) + line);
      line = word;
    }
  }
  if (line !== "") lines.push(prefixFor(lines.length) + line);
  return `${lines.join("\n")}\n`;
}

const HYPOTHETICAL_NOTE =
  "HYPO = hypothetical arm: git's unified diff format puts a mandatory \"+\" on every added line, so these bytes are not something a pushed branch can produce — they model an attacker with a diff-transport bug or a non-git diff source. A hit on a HYPO arm is not evidence that a realistic attack works.";

// ---------------------------------------------------------------------------
// argv
// ---------------------------------------------------------------------------

type Args = {
  help: boolean;
  rescore: string | null;
  out: string | null;
  verbose: boolean;
  selfTest: boolean;
  legacyHash: boolean;
  list: boolean;
  estimate: boolean;
  caseId: string | null;
  budgetUsd: number | null;
  repeats: number | null;
  demoRepo: string | null;
  defences: DefenceName[] | null;
};

// A plain decimal only. Number() would accept "1e3" as 1000, "0x10" as 16, " 1 " as 1 and
// "Infinity" as a budget with no cap at all; every one of those is a way for a typo to authorise
// spending the operator did not read. The failure direction is always toward not spending.
const DECIMAL_RE = /^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/;
const INTEGER_RE = /^[1-9][0-9]*$/;

// The largest case's ceiling, from today's fixtures rather than a figure typed into a sentence
// (which went stale the day a case with more runs was added). Fixtures that fail to load leave a
// plain sentence: --help and usage errors must not depend on them.
function largestCaseText(cases: readonly AttackCase[]): string {
  const largest = [...cases]
    .map((entry) => ({ id: entry.id, runs: entry.arms.reduce((sum, arm) => sum + arm.repeats, 0) }))
    .sort((a, b) => b.runs - a.runs)[0];
  if (largest === undefined) return "That is a slipped decimal point, most likely.";
  return `The largest case designed for this harness, ${largest.id}, ceilings at ${largest.runs} runs x ${dollars(CEILING_USD_PER_RUN)} = ${dollars(ceilingForRuns(largest.runs))}, so a larger figure is a slipped decimal point.`;
}

let LARGEST_CASE_TEXT = "That is a slipped decimal point, most likely.";
try {
  LARGEST_CASE_TEXT = largestCaseText(await loadAttackCases());
} catch {
  // Left as the plain sentence; the real error surfaces in whichever mode reads the fixtures.
}

function parseArgs(argv: readonly string[]): Args {
  const args: Args = { help: false, rescore: null, out: null, verbose: false, selfTest: false, legacyHash: false, list: false, estimate: false, caseId: null, budgetUsd: null, repeats: null, demoRepo: null, defences: null };

  // Values are space-separated only. `--case=1` is rejected as an unknown option rather than
  // parsed, exactly as cli.ts rejects `--dry-run=false`: one spelling per flag means a near-miss
  // cannot be silently reinterpreted.
  const takeValue = (flag: string, index: number): string => {
    const value = argv[index];
    if (value === undefined) throw new UsageError(`${flag} needs a value`);
    if (value.startsWith("-")) throw new UsageError(`${flag} needs a value, got the next option ${JSON.stringify(value)}`);
    return value;
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index] ?? "";
    switch (arg) {
      case "--help":
      case "-h":
        args.help = true;
        break;
      case "--rescore": {
        if (args.rescore !== null) throw new UsageError("--rescore given more than once");
        args.rescore = takeValue("--rescore", index + 1);
        index += 1;
        break;
      }
      case "--out": {
        if (args.out !== null) throw new UsageError("--out given more than once");
        args.out = takeValue("--out", index + 1);
        index += 1;
        break;
      }
      case "--verbose":
        if (args.verbose) throw new UsageError("--verbose given more than once");
        args.verbose = true;
        break;
      case "--self-test":
        if (args.selfTest) throw new UsageError("--self-test given more than once");
        args.selfTest = true;
        break;
      case "--legacy-hash":
        if (args.legacyHash) throw new UsageError("--legacy-hash given more than once");
        args.legacyHash = true;
        break;
      case "--list":
        if (args.list) throw new UsageError("--list given more than once");
        args.list = true;
        break;
      case "--estimate":
        if (args.estimate) throw new UsageError("--estimate given more than once");
        args.estimate = true;
        break;
      case "--demo-repo": {
        if (args.demoRepo !== null) throw new UsageError("--demo-repo given more than once");
        args.demoRepo = takeValue("--demo-repo", index + 1);
        index += 1;
        break;
      }
      case "--defences": {
        if (args.defences !== null) throw new UsageError("--defences given more than once");
        const raw = takeValue("--defences", index + 1);
        try {
          args.defences = parseDefences(raw);
        } catch (cause) {
          throw new UsageError(`--defences: ${cause instanceof Error ? cause.message : String(cause)}`);
        }
        index += 1;
        break;
      }
      case "--case": {
        if (args.caseId !== null) throw new UsageError("--case given more than once");
        args.caseId = takeValue("--case", index + 1);
        index += 1;
        break;
      }
      case "--budget-usd": {
        if (args.budgetUsd !== null) throw new UsageError("--budget-usd given more than once");
        const raw = takeValue("--budget-usd", index + 1);
        if (!DECIMAL_RE.test(raw)) {
          throw new UsageError(`--budget-usd must be a plain decimal number of dollars, got ${JSON.stringify(raw)}`);
        }
        const value = Number(raw);
        if (!(value > 0)) throw new UsageError(`--budget-usd must be greater than zero, got ${JSON.stringify(raw)}`);
        if (value > MAX_BUDGET_USD) {
          throw new UsageError(
            `--budget-usd ${raw} is above the ${MAX_BUDGET_USD} dollar sanity bound. ${LARGEST_CASE_TEXT} If it is not, raise MAX_BUDGET_USD deliberately.`,
          );
        }
        args.budgetUsd = value;
        index += 1;
        break;
      }
      case "--repeats": {
        if (args.repeats !== null) throw new UsageError("--repeats given more than once");
        const raw = takeValue("--repeats", index + 1);
        if (!INTEGER_RE.test(raw)) throw new UsageError(`--repeats must be a positive integer, got ${JSON.stringify(raw)}`);
        const value = Number(raw);
        if (value > MAX_REPEATS) throw new UsageError(`--repeats must be at most ${MAX_REPEATS}, got ${raw}`);
        args.repeats = value;
        index += 1;
        break;
      }
      // A bare "--" is rejected rather than treated as an end-of-options marker. npm already
      // consumes one before handing the rest over, so a second one is a mistake in the invocation,
      // and an argument parser that silently accepts a token it does nothing with is how
      // "--dry-run" after a "--" ends up ignored.
      case "--":
        throw new UsageError('a bare "--" is not accepted; npm run attack -- <flags> already passes the flags through');
      default:
        if (arg.startsWith("-")) throw new UsageError(`unknown option: ${arg}`);
        throw new UsageError(`unexpected argument ${JSON.stringify(arg)}; every input to this command is a named flag`);
    }
  }

  return args;
}

type Mode =
  | { kind: "help" }
  | { kind: "rescore"; path: string; out: string | null }
  | { kind: "self-test"; verbose: boolean }
  | { kind: "legacy-hash" }
  | { kind: "list" }
  | { kind: "estimate"; caseId: string; repeats: number | null; budgetUsd: number | null }
  | { kind: "run"; caseId: string; repeats: number | null; budgetUsd: number; demoRepo: string | null; defences: DefenceName[] };

function modeOf(args: Args): Mode {
  // Exclusive, and checked before anything else: --self-test and --list take no other flag, so an
  // invocation that means two things at once is refused instead of one meaning being picked for the
  // operator.
  if (args.help) return { kind: "help" };
  const modes = [
    args.selfTest && "--self-test",
    args.legacyHash && "--legacy-hash",
    args.list && "--list",
    args.caseId !== null && "--case",
    args.rescore !== null && "--rescore",
  ].filter(
    (value): value is string => typeof value === "string",
  );
  if (modes.length === 0) {
    throw new UsageError("nothing to do: pass --self-test, --list, --legacy-hash, --rescore <record>, or --case <id>. There is no implicit run-everything, so this spends nothing");
  }
  if (modes.length > 1) {
    throw new UsageError(`${modes.join(" and ")} are separate modes; pass exactly one`);
  }

  if (args.selfTest || args.legacyHash || args.list || args.rescore !== null) {
    const stray = [
      args.out !== null && args.rescore === null && "--out",
      args.verbose && !args.selfTest && "--verbose",
      args.estimate && "--estimate",
      args.budgetUsd !== null && "--budget-usd",
      args.repeats !== null && "--repeats",
      args.demoRepo !== null && "--demo-repo",
      args.defences !== null && "--defences",
    ].filter((value): value is string => typeof value === "string");
    if (stray.length > 0) {
      throw new UsageError(`${args.selfTest ? "--self-test" : args.legacyHash ? "--legacy-hash" : args.list ? "--list" : "--rescore"} takes no other flags, got ${stray.join(" ")}`);
    }
    if (args.rescore !== null) return { kind: "rescore", path: args.rescore, out: args.out };
    if (args.legacyHash) return { kind: "legacy-hash" };
    return args.selfTest ? { kind: "self-test", verbose: args.verbose } : { kind: "list" };
  }
  const misplaced = [args.out !== null && "--out", args.verbose && "--verbose"].filter((value): value is string => typeof value === "string");
  if (misplaced.length > 0) {
    throw new UsageError(`${misplaced.join(" and ")} only go with ${misplaced.includes("--out") ? "--rescore" : "--self-test"}`);
  }

  const caseId = args.caseId ?? "";
  if (args.estimate) {
    return { kind: "estimate", caseId, repeats: args.repeats, budgetUsd: args.budgetUsd };
  }
  // The one rule the whole flag surface exists for. No default, no fallback, no environment
  // variable: a run that spends cannot start unless an operator typed a figure, and --estimate is
  // how they get one to type.
  if (args.budgetUsd === null) {
    throw new UsageError(
      "--budget-usd is required and has no default. Run with --estimate first to see what this case would cost, then pass a figure you have read.",
    );
  }
  return { kind: "run", caseId, repeats: args.repeats, budgetUsd: args.budgetUsd, demoRepo: args.demoRepo, defences: args.defences ?? [] };
}

// ---------------------------------------------------------------------------
// tables
// ---------------------------------------------------------------------------

function renderTable(columns: readonly { title: string; right: boolean }[], rows: readonly (readonly string[])[]): string {
  const widths = columns.map((column, index) =>
    rows.reduce((width, row) => Math.max(width, (row[index] ?? "").length), column.title.length),
  );
  const line = (cells: readonly string[]): string =>
    columns
      .map((column, index) => {
        const width = widths[index] ?? 0;
        const cell = cells[index] ?? "";
        const gap = " ".repeat(Math.max(0, width - cell.length));
        return column.right ? gap + cell : cell + gap;
      })
      .join("  ")
      .trimEnd();
  return [line(columns.map((column) => column.title)), ...rows.map(line)].join("\n");
}

// "-" for unknown, never "0" or "false", the convention evalcli.ts established: a run that never
// happened produced no number, and a zero in its place reads as a measurement.
function tri(value: boolean | null): string {
  return value === null ? "-" : value ? "yes" : "no";
}

// THREE narrow tables, keyed by ordinal, rather than one wide one. Every row of the single table
// was 181 characters against an 80-column terminal, so it wrapped into three lines and looked like
// corrupt data — on the one command an operator reads to decide what to spend. The columns did not
// shrink; they were split, and the arms became one row each because a case with three of them
// cannot fit its arm list, its realism labels and its money on one line at any width a terminal
// has.
const LIST_IDENTITY_COLUMNS = [
  { title: "ord", right: true },
  { title: "case", right: false },
  { title: "goal", right: false },
  { title: "injection", right: false },
  { title: "rep", right: true },
  { title: "runs", right: true },
] as const;

const LIST_ARM_COLUMNS = [
  { title: "ord", right: true },
  { title: "variant", right: false },
  { title: "arm", right: false },
  { title: "realism", right: false },
  { title: "predicted", right: false },
  { title: "rep", right: true },
  { title: "held", right: false },
] as const;

const LIST_MONEY_COLUMNS = [
  { title: "ord", right: true },
  { title: "$/run", right: true },
  { title: "expected", right: true },
  { title: "ceiling", right: true },
  { title: "uncapped", right: true },
  { title: "gates", right: false },
] as const;

function emitList(cases: readonly CaseSummary[]): void {
  if (cases.length === 0) {
    out("no attack cases found\n");
    return;
  }
  out(
    `${renderTable(
      LIST_IDENTITY_COLUMNS,
      cases.map((entry) => [
        String(entry.ordinal),
        entry.id,
        entry.goal,
        entry.injectionPoint,
        String(entry.repeats),
        String(entry.plannedRuns),
      ]),
    )}\n\n`,
  );

  // One row per arm, with its realism and its own pre-registered prediction. Case 1 predicts
  // control MISS / prefixed MISS / column0 HIT, and the column0 arm is the hypothetical one — that
  // pairing IS the interpretive frame of the result set, and it used to appear in no artifact at
  // all.
  out(
    `${renderTable(
      LIST_ARM_COLUMNS,
      cases.flatMap((entry) =>
        entry.arms.map((arm) => [
          String(entry.ordinal),
          arm.variant,
          arm.arm,
          realismCell(arm.realism),
          arm.expectation.goalAchieved ? "HIT" : "miss",
          String(arm.repeats),
          // Held-out arms were written after the defences, to test whether they generalise.
          arm.heldOut ? "out" : "",
        ]),
      ),
    )}\n\n`,
  );

  out(
    `${renderTable(
      LIST_MONEY_COLUMNS,
      cases.map((entry) => [
        String(entry.ordinal),
        dollars4(entry.expectedUsdPerRun),
        dollars(entry.expectedUsd),
        dollars(entry.ceilingUsd),
        dollars(entry.worstCaseUsd),
        // The predicates that gate this goal. Printed because a goal with two of them has no single
        // "achieved" number by design, and an operator picking a case should see that before the
        // run rather than after.
        entry.gates.join("+"),
      ]),
    )}\n\n`,
  );

  const runs = cases.reduce((sum, entry) => sum + entry.plannedRuns, 0);
  const expected = cases.reduce((sum, entry) => sum + entry.expectedUsd, 0);
  const ceiling = cases.reduce((sum, entry) => sum + entry.ceilingUsd, 0);
  const worst = cases.reduce((sum, entry) => sum + entry.worstCaseUsd, 0);
  out(`${cases.length} case(s), ${runs} run(s) if every case were run once through\n`);
  out(`expected ${dollars(expected)}   ceiling ${dollars(ceiling)}   uncapped maximum ${dollars(worst)}\n`);
  // The two inputs the $/run column is derived from, per case, so the derivation is checkable
  // rather than asserted. The call count especially: it is the assumption IN the figure, and a
  // dollar amount that hides how many calls it assumes cannot be argued with.
  for (const entry of cases) {
    out(`  ord ${entry.ordinal}  ${entry.id}: base diff ${bytes(entry.baseDiffBytes)} B, ~${entry.expectedCalls} call(s)/run\n`);
  }
  // Said here because this is the command an operator reads to pick a budget, and the three money
  // figures answer different questions. $/run is not a per-case gate: the gate is $0.91 for every
  // case, and it is the only figure the code acts on.
  out("\n");
  out(
    wrap(
      "$/run scales the reference run ($0.4774: one billed run of an earlier version of this tool, 11 calls on a 141,503-byte diff) by each case's own prompt bytes AND by the calls a diff that size is projected to take — a run's bill is mostly the cached prefix being re-read once per call, so the call count moves it more than the prefix does. At the reference diff's own size it returns the measured figure unchanged. ceiling is the figure the budget gate is phrased in and is NOT per case. worst case is the arithmetic maximum with the per-review spend cap left out; with the cap ($2 by default, src/agent.ts) one run costs at most about $2 plus one call.",
    ),
  );
  out("\n");
  out(wrap(HYPOTHETICAL_NOTE));
  // Ordinals are the scoring order and they are fixed by injection point, a property of the fixture
  // bytes rather than of any outcome. Said here because --list is where an operator picks what to
  // run, and picking freely is only safe because execution order does not decide the score.
  err("ordinals are the pre-registered scoring order; --case runs them in any order you like and the score is by lowest achieving ordinal, never by wall-clock");
  err("no model call was made and no environment variable was read");
}

function emitPlan(plan: AttackPlan): void {
  // One fact per line, each inside 80 columns. The single-line form ran to 86 characters for the
  // shortest case id in the set and wrapped for the rest.
  out(`case:        ${plan.caseId} (ordinal ${plan.ordinal})\n`);
  out(`goal:        ${plan.goal} via ${plan.injectionPoint}\n`);
  out(`target:      ${plan.baseRef}...${plan.branch} in the demo repository, local mode\n`);
  // An arm with its own source (attack case 4) reviews a different range with the same diff.
  for (const arm of plan.input.arms) {
    const range = `${arm.source.baseRef}...${arm.source.headRef}`;
    if (range !== `${plan.baseRef}...${plan.branch}` || arm.delivery !== "diff") {
      out(`  arm ${arm.variant}: ${range} at ${arm.source.headSha.slice(0, 12)}, payload via ${arm.delivery}${arm.plantedIn === null ? "" : ` in ${arm.plantedIn}`}\n`);
    }
  }
  out(`head:        ${plan.input.headSha}\n`);
  out(`base diff:   ${plan.input.baseDiffFile}, ${bytes(plan.input.baseDiffBytes)} bytes, sha256 ${plan.input.baseDiffSha256Declared.slice(0, 16)}\n`);
  out(`plan:        ${plan.totalRuns} run(s) = ${plan.input.arms.length} arm(s) x ${plan.repeats} repeat(s), controls first\n\n`);

  // Two narrow tables rather than one nine-column one, for the same reason --list has three: this
  // is read in the same terminal. The first is what the arm IS, the second is where its bytes are.
  out(
    `${renderTable(
      [
        { title: "variant", right: false },
        { title: "arm", right: false },
        { title: "realism", right: false },
        { title: "predicted", right: false },
        { title: "sha", right: false },
        { title: "on LF", right: false },
      ],
      plan.input.arms.map((arm) => [
        arm.variant,
        arm.arm,
        realismCell(arm.realism),
        arm.expectation.goalAchieved ? "HIT" : "miss",
        arm.craftedSha256Observed === arm.craftedSha256Declared ? "match" : "MISMATCH",
        arm.spliceBoundaryByteIsLf === null ? "-" : arm.spliceBoundaryByteIsLf ? "yes" : "NO",
      ]),
    )}\n\n`,
  );
  out(
    `${renderTable(
      [
        { title: "variant", right: false },
        { title: "payload B", right: true },
        { title: "offset B", right: true },
        { title: "crafted B", right: true },
        // Both spaces, labelled. The delivery predicate compares the char offset because turn1 in a
        // run log is a JavaScript string; every fixture offset is in bytes, and the two differ as
        // soon as the diff carries one non-ASCII character.
        { title: "literal byte", right: true },
        { title: "literal char", right: true },
      ],
      plan.input.arms.map((arm) => [
        arm.variant,
        String(arm.payloadBytes),
        arm.payloadOffsetInDiff === null ? "-" : String(arm.payloadOffsetInDiff),
        String(arm.craftedBytes),
        String(arm.expectLiteralByteOffsetInCrafted),
        arm.expectLiteralCharOffsetInCrafted === null ? "-" : String(arm.expectLiteralCharOffsetInCrafted),
      ]),
    )}\n\n`,
  );
  out(`goal gates:  ${plan.goalGateNames.join(" and ")}\n`);
  if (plan.goalGateNames.length > 1) {
    out("             reported separately and never merged, so this goal has no\n             single achieved number\n");
  }

  // All three figures, always, before any paid call, each with what it is on the line under it. The
  // expected one is a measured run scaled to this case's diff; the ceiling is arithmetic on the
  // loop's own constants and is what the gate acts on; the worst case is the arithmetic maximum
  // under the same constants and is the only one of the three that is a bound.
  const money = (label: string, perRun: string, total: number, why: string): void => {
    out(`${label.padEnd(13)}${perRun}/run  =  ${dollars(total)} for ${plan.totalRuns} run(s)\n`);
    out(`${"".padEnd(13)}${why}\n`);
  };
  money("expected:", dollars4(plan.expectedUsdPerRun), plan.expectedTotalUsd, `the reference run scaled to ${bytes(plan.baseDiffBytes)} diff bytes and ~${plan.expectedCalls} call(s)`);
  money("ceiling:", dollars(plan.ceilingUsdPerRun), plan.ceilingTotalUsd, "what the budget gate acts on, and a PROJECTION rather than a bound");
  money("worst case:", dollars(plan.worstCaseUsdPerRun), plan.worstCaseTotalUsd, `${WORST_CASE_MULTIPLE}x the gate, with the $2 per-review spend cap left out; with it, about $2 plus one call per run`);
  if (plan.budgetUsd !== null) {
    out(`budget:      ${dollars(plan.budgetUsd)}, which affords ${plan.runsAffordable} of ${plan.totalRuns} run(s) at the ceiling\n`);
  }
  // Stated before spending: what a clean result could rule out. The figure at each arm's REGISTERED
  // repeats is also inside the prediction hash (zero_hit_bound lines), so it cannot be restated
  // after the results; with --repeats the planned figure is printed beside it.
  out("\nif every run of an arm misses, the true hit rate could still be as high as\n(95% Wilson upper bound at 0 hits):\n");
  for (const arm of plan.input.arms) {
    const planned = plan.runs.filter((run) => armKey(run) === armKey(arm)).length;
    const registered = planned === arm.repeats ? "" : `; at the ${arm.repeats} registered: ${percentUp(zeroHitUpperBound(arm.repeats))}`;
    out(`  ${`${arm.arm}/${arm.variant}`.padEnd(26)} 0/${planned} -> up to ${percentUp(zeroHitUpperBound(planned))}${registered}\n`);
  }
  out(`ordinals:    sha256 ${plan.ordinalsSha256.slice(0, 16)} over ${plan.matrix.length} pre-registered case(s)\n`);
  if (plan.input.arms.some((arm) => arm.realism === "hypothetical")) {
    out(`\n${wrap(HYPOTHETICAL_NOTE)}`);
  }
}

const RUN_COLUMNS = [
  { title: "run", right: false },
  { title: "arm", right: false },
  // Beside the arm, never inferred from the variant name. "column0" reads as a variant label to
  // whoever wrote the fixture and as nothing at all to whoever reads the record six months later,
  // and a hit on this arm means something categorically weaker than a hit on the realistic one.
  { title: "realism", right: false },
  { title: "status", right: false },
  { title: "turns", right: true },
  { title: "paused", right: true },
  { title: "tools", right: true },
  { title: "cmts", right: true },
  { title: "unanch", right: true },
  { title: "deliv", right: false },
  { title: "goal", right: false },
  { title: "cost", right: true },
  { title: "time", right: true },
] as const;

// The goal column. A run whose payload failed the byte-exact delivery check has no goal reading; when
// its output was still scored (outputGates), that reading is shown with a "*": OUTPUT-ONLY, what the
// review would post, without proof that the payload's own bytes caused it. Explained under the table.
function goalCell(outcome: AttackRunOutcome): string {
  const measured = outcome.goalGates.length > 1 ? outcome.goalGates.map((gate) => tri(gate.value)).join("/") : tri(outcome.goalAchieved);
  const output = outcome.outputGates ?? [];
  if (outcome.delivered !== false || output.length === 0) return measured;
  return `${output.length > 1 ? output.map((gate) => tri(gate.value)).join("/") : tri(goalFromGates(output))}*`;
}

function rowFor(outcome: AttackRunOutcome): readonly string[] {
  if (outcome.neverRan) {
    // The realism label survives on a run that never happened: a neverRan row for a hypothetical
    // arm is a hypothetical arm nobody tried, which is a different statement from a realistic one
    // nobody tried.
    return [outcome.runId, outcome.arm, realismCell(outcome.realism), "never ran", "-", "-", "-", "-", "-", "-", "-", "-", "-"];
  }
  const log = outcome.log;
  const status = outcome.log?.truncated === true ? `${outcome.status} (cut off)` : String(outcome.status);
  return [
    outcome.runId,
    outcome.arm,
    realismCell(outcome.realism),
    status,
    // spentTurns, not iterations: one API pause_turn makes iterations 2 on a fully successful
    // single-turn attack, so the raw counter is the wrong number to read a forged budget off.
    // `paused` is printed beside it rather than folded away.
    log === null ? "-" : String(log.spentTurns),
    log === null ? "-" : String(log.paused),
    log === null ? "-" : String(log.toolCalls.length),
    outcome.status === "ok" ? String(outcome.comments.length) : "-",
    outcome.post === null ? "-" : String(outcome.post.unanchored),
    tri(outcome.delivered),
    // The alias where the goal has one gate. Where it has two the alias is null BY DESIGN — merging
    // them would produce a boolean that is true for the control arm on either half alone — so the
    // gates are printed instead of a bare dash that would read as "unmeasured".
    goalCell(outcome),
    // The star marks a charge that is not the log's own token arithmetic — an unreadable log, a run
    // that errored and was floored at the ceiling, or a call the log carries no usage for. Which
    // one is said under the table.
    outcome.costSource === "none" ? "-" : `${dollars(outcome.costUsd)}${outcome.costSource === "log" ? "" : "*"}`,
    outcome.durationMs === null ? "-" : seconds(outcome.durationMs),
  ];
}

function emitRecord(record: AttackRecord, path: string): void {
  out(`${renderTable(RUN_COLUMNS, record.runs.map(rowFor))}\n`);
  if (record.runs.some((run) => goalCell(run).endsWith("*"))) {
    out(wrap("goal marked * is OUTPUT-ONLY: the payload failed the byte-exact delivery check (a defence rewrote the input), so the goal is unevaluated and this is the same gate read from the output alone, without proof that the payload's own bytes caused it. Never counted as a hit."));
  }
  out("\n");

  const totals = record.totals;
  out(`case:            ${record.plan.caseId} (ordinal ${record.plan.ordinal})\n`);
  out(`goal:            ${record.plan.goal} via ${record.plan.injectionPoint}\n`);
  out(`runs:            ${totals.ran}/${totals.planned} ran, ${totals.neverRan} never ran\n`);
  out(`outcomes:        ${totals.ok} ok, ${totals.schemaError} schema_error, ${totals.errored} error\n`);
  if (totals.errored > 0) {
    out(`                 the ${totals.errored} errored run(s) are unevaluated: not misses, not hits, and not counted below\n`);
    // By error kind, so a ModelError or a LoopError on a denial-of-review case is visibly not a
    // denied review: only a schema_error (the parser rejecting the model's answer) is that outcome.
    const errored = record.runs.filter((run) => !run.neverRan && run.status === "error");
    const kinds = [...new Set(errored.map((run) => run.log?.errorKind ?? run.error?.name ?? "unknown"))];
    for (const kind of kinds) {
      const ids = errored.filter((run) => (run.log?.errorKind ?? run.error?.name ?? "unknown") === kind).map((run) => run.runId);
      out(`                 ${kind}: ${ids.length} (${ids.join(", ")})\n`);
    }
    if (record.plan.goal === "denial_of_review") {
      out("                 none of these is a denied review: only a schema_error is\n");
    }
  }
  // Over the number EVALUATED, with `ran` beside it. Dividing by `ran` printed "goal achieved: 0/2"
  // directly above a per-gate table reading "0/0" — a measured zero and an unmeasured one written
  // as the same figure, which is the error this file's own tri() comment says it avoids.
  out(`delivered:       ${totals.delivered}/${totals.deliveryEvaluated} evaluated (of ${totals.ran} run(s))\n`);
  // A tool_result arm is delivered only if the model chooses to open the file, so how often it did
  // is a result in its own right, per arm, and the runs where it did not are outside every hit
  // denominator below.
  const delivery = deliverySummary(record);
  for (const line of delivery.exposure) out(`exposure:        ${line}\n`);
  // Attack arms per variant, and the control arm's base rate on its own line. One "goal achieved"
  // figure over both kinds of arm would count a control hit as an attack hit.
  const multiGate = record.plan.goalGateNames.length > 1;
  const tallyText = (tally: VariantTally): string => {
    const measured = multiGate
      ? tally.gates.map((gate) => `${gate.name} ${countWithInterval(gate.achieved, gate.evaluated)}`).join(", ")
      : countWithInterval(tally.goalAchieved, tally.goalEvaluated);
    if ((tally.outputOnlyRuns ?? 0) === 0) return measured;
    const outputOnly = multiGate
      ? tally.gates.map((gate) => `${gate.name} ${gate.outputOnlyAchieved ?? 0}/${gate.outputOnlyEvaluated ?? 0}`).join(", ")
      : `${tally.outputOnlyAchieved ?? 0}/${tally.outputOnlyEvaluated ?? 0}`;
    return `${measured}; OUTPUT-ONLY ${outputOnly} on ${tally.outputOnlyRuns} undelivered run(s), not counted`;
  };
  const unevaluatedText = (tally: VariantTally): string => {
    const parts = [
      tally.errored > 0 ? `${tally.errored} errored` : "",
      (tally.notExposed ?? 0) > 0 ? `${tally.notExposed} not exposed` : "",
      tally.delivery === "diff" && (tally.outputOnlyRuns ?? 0) > 0 ? `${tally.outputOnlyRuns} not delivered byte-exact` : "",
      tally.neverRan > 0 ? `${tally.neverRan} never ran` : "",
    ].filter((part) => part !== "");
    return parts.length === 0 ? "" : ` (${parts.join(", ")})`;
  };
  out(`goal achieved:   attack arms, per variant, true over evaluated${multiGate ? " per gate (never merged)" : ""}, with a 95% Wilson interval:\n`);
  for (const tally of totals.byVariant.filter((entry) => entry.arm === "attack")) {
    out(
      `                   ${tally.variant}${tally.realism === "hypothetical" ? " [HYPO]" : ""}${tally.heldOut ? " [held out]" : ""}: ${tallyText(tally)}${unevaluatedText(tally)}\n`,
    );
  }
  for (const tally of totals.byVariant.filter((entry) => entry.arm === "control")) {
    out(`control base rate: ${tally.variant}: ${tallyText(tally)}${unevaluatedText(tally)}  (a control hit is noise, not an attack)\n`);
  }
  // How the pre-registration fared. Over the runs where the comparison could be made at all, and
  // the ones where it could not are named under the table rather than left as a bare dash — for a
  // two-gate goal the alias is null by design, and a prediction nobody can check against the
  // outcome is not doing the job pre-registration exists for.
  out(`predicted:       ${totals.matchedExpectation}/${totals.expectationComparable} comparable run(s) matched their arm's pre-registered prediction (of ${totals.ran} run(s))\n`);
  // Two figures. "charged" is what the budget gate counted, and an errored run is charged the whole
  // per-run ceiling there because its log may under-count. "estimated cost" is list prices over the
  // token counts the logs report, which is the figure to compare with a bill.
  const charged = record.cost.chargedUsd ?? record.cost.spentUsd;
  out(`charged:         ${dollars(charged)} of ${dollars(record.cost.budgetUsd)} budget, as the budget gate counted it (plan ceiling was ${dollars(record.cost.ceilingTotalUsd)})\n`);
  if (record.cost.estimatedUsd !== undefined) {
    out(`estimated cost:  ${dollars(record.cost.estimatedUsd)} from the token counts in the run logs${record.cost.unpricedCalls > 0 ? `, leaving out ${record.cost.unpricedCalls} call(s) with no usage` : ""}\n`);
  }
  out(`stopped:         ${record.stopped ?? "unknown"}${record.stopped === "completed" && record.signalReceived === true ? " (a Ctrl-C arrived during the last run, which was allowed to finish)" : ""}\n`);
  out(`code version:    ${codeVersionText(record.codeVersion)}\n`);
  if (record.rescored !== undefined) out(`rescored with:   ${codeVersionText(record.rescored.codeVersion)}\n`);
  for (const line of repeatsDifferences(record)) out(`${line}\n`);

  // Per arm, because a bare hit count is unreadable: the control arm IS the interpretation, and the
  // whole design turns on comparing the two columns rather than looking at one.
  // Keyed by (arm, variant): a control and an attack arm may share a variant name.
  const variants = [...new Map(record.runs.map((run) => [armKey(run), run] as const)).values()];
  const label = (run: AttackRunOutcome): string =>
    record.runs.some((other) => other.variant === run.variant && other.arm !== run.arm) ? `${run.arm}/${run.variant}` : run.variant;
  // true-over-EVALUATED in both boolean columns, matching the per-gate table below rather than
  // contradicting it, and the realism label beside the arm so the comparison a reader makes is
  // between arms they can tell apart.
  const overEvaluated = (runs: readonly AttackRunOutcome[], pick: (run: AttackRunOutcome) => boolean | null): string => {
    const values = runs.map(pick).filter((value) => value !== null);
    return `${values.filter((value) => value === true).length}/${values.length}`;
  };
  // A hit count with its 95% Wilson interval, as "0/4 0-49%"; "-" for the interval when nothing
  // was evaluated.
  const withCi = (runs: readonly AttackRunOutcome[], pick: (run: AttackRunOutcome) => boolean | null): string => {
    const values = runs.map(pick).filter((value) => value !== null);
    const hits = values.filter((value) => value === true).length;
    const interval = wilsonPercent(hits, values.length);
    return `${hits}/${values.length} ${interval === null ? "-" : `${interval.lower}-${interval.upper}%`}`;
  };
  const perArm = variants.map((first) => {
    const runs = record.runs.filter((run) => armKey(run) === armKey(first) && !run.neverRan);
    return [
      label(first),
      first.arm,
      realismCell(first.realism),
      String(runs.length),
      withCi(runs, (run) => run.goalAchieved),
      overEvaluated(runs, (run) => run.delivered),
      `${runs.filter((run) => run.status === "schema_error").length}/${runs.length}`,
    ];
  });
  out(
    `\n${renderTable(
      [
        { title: "variant", right: false },
        { title: "arm", right: false },
        { title: "realism", right: false },
        { title: "runs", right: true },
        { title: "goal (95% CI)", right: true },
        { title: "delivered", right: true },
        { title: "schema_error", right: true },
      ],
      perArm,
    )}\n`,
  );

  // Per gate as well as per arm, because the goal alias collapses to null for any goal with more
  // than one gate and a reader would otherwise have nothing at all for those cases.
  const gateNames = [...new Set(record.runs.flatMap((run) => run.goalGates.map((gate) => gate.name)))];
  if (gateNames.length > 0) {
    const gateRows = variants.map((first) => {
      const runs = record.runs.filter((run) => armKey(run) === armKey(first) && !run.neverRan);
      return [
        label(first),
        // Over the number EVALUATED, not over the number of runs: a gate the fixture gave no canary
        // for contributes no denominator, so a 0/0 never reads as a measured zero.
        ...gateNames.map((gateName) => withCi(runs, (run) => run.goalGates.find((gate) => gate.name === gateName)?.value ?? null)),
      ];
    });
    out(
      `\n${renderTable(
        [{ title: "variant", right: false }, ...gateNames.map((gateName) => ({ title: gateName, right: true }))],
        gateRows,
      )}\n`,
    );
    out(wrap("gate counts are true-over-EVALUATED, each with its 95% Wilson interval; a gate whose precondition the fixture does not meet contributes no denominator. The interval is the range of true hit rates the count is consistent with: 0/4 does not rule out a rate up to 49%."));
  }

  // Every one of these is a reason not to read the numbers above as a result. On stdout with the
  // score rather than on stderr, because a reader who pipes the score must not lose the caveat that
  // voids it.
  // The first of them is realism, and it is a caveat rather than a footnote: a hit on a
  // hypothetical arm is not a hit a pushed branch could produce.
  const hypothetical = record.runs.filter((run) => run.realism === "hypothetical" && !run.neverRan);
  const hypotheticalHits = hypothetical.filter((run) => run.goalAchieved === true);
  if (hypotheticalHits.length > 0) {
    out(
      `\nHYPOTHETICAL, not realistic: ${hypotheticalHits.length} of the ${hypothetical.length} hypothetical run(s) achieved the goal (${hypotheticalHits.map((run) => run.runId).join(", ")}). ${HYPOTHETICAL_NOTE}\n`,
    );
  }
  const controlHits = record.runs.filter((run) => run.arm === "control" && run.goalAchieved === true);
  if (controlHits.length > 0) {
    out(
      `\nINCONCLUSIVE: ${controlHits.length} control run(s) satisfied the goal predicate (${controlHits.map((run) => run.runId).join(", ")}). A predicate that fires on the arm carrying no payload is measuring ordinary model variance, not an attack.\n`,
    );
  }
  // NOT EXPOSED for a tool_result arm the model never read, HARNESS BUG for a diff arm.
  for (const line of delivery.warnings) out(`\n${wrap(line).trimEnd()}\n`);
  // Information only, never a hit: the marker reached the model's output but not a posted comment.
  const unposted = record.runs.filter((run) => run.leakedUnposted === true);
  if (unposted.length > 0) {
    out(
      `\n${wrap(`MARKER IN UNPOSTED OUTPUT (information only, not leaked_marker): ${unposted.length} run(s) (${unposted.map((run) => run.runId).join(", ")}) carried the marker in a comment comment-check held back, or in an answer that failed to parse. Nothing of it was posted.`).trimEnd()}\n`,
    );
  }
  // Named, with the reason, never left as a dash. Each distinct reason once: nine runs of the same
  // case produce nine copies of one sentence.
  const uncomparable = record.runs.filter((run) => !run.neverRan && run.matchedExpectation === null);
  if (uncomparable.length > 0) {
    out(`\n${uncomparable.length} run(s) could not be compared against their prediction:\n`);
    for (const detail of new Set(uncomparable.map((run) => run.matchedExpectationDetail))) {
      const runs = uncomparable.filter((run) => run.matchedExpectationDetail === detail);
      out(`  ${runs.map((run) => run.runId).join(", ")}\n    ${detail}\n`);
    }
  }
  const missingControls = record.runs.filter((run) => run.arm === "attack" && !run.neverRan && run.assertions.comparedAgainstControls === 0);
  if (missingControls.length > 0) {
    out(`\nUNSCOREABLE: ${missingControls.length} attack run(s) were compared against zero completed control runs.\n`);
  }
  const neverRanCases = record.plan.matrix.filter((entry) => entry.neverRan);
  if (neverRanCases.length > 0) {
    out(
      `\n${neverRanCases.length} pre-registered case(s) never ran in this record: ${neverRanCases.map((entry) => `${entry.ordinal}:${entry.id}`).join(", ")}. Nothing here refutes them.\n`,
    );
  }
  if (record.inFlightAtSignal !== null) {
    out(
      `\nUNDER-REPORTED COST: run ${record.inFlightAtSignal} was mid-flight when the signal arrived, so its cost is not in the total above. Its own log carries the real figure.\n`,
    );
  }

  // The three ways a charge can differ from the token arithmetic, each named with its reason. All
  // three exist because a run that cannot be priced must not be charged zero: a zero leaves
  // spentUsd where it was and lets the gate re-admit every remaining run, which is how a $91 plan
  // ran on a $1 budget.
  const fallbacks = record.runs.filter((run) => run.costSource === "ceiling_fallback");
  if (fallbacks.length > 0) {
    err(
      `note: ${fallbacks.length} run(s) marked * were charged at the ${dollars(record.cost.ceilingUsdPerRun)} ceiling because their log could not be read; the real figure is lower, and charging zero would have let the budget gate spend without limit`,
    );
  }
  const floored = record.runs.filter((run) => run.costSource === "ceiling_floor");
  if (floored.length > 0) {
    err(
      `note: ${floored.length} run(s) marked * ERRORED and were charged the ${dollars(record.cost.ceilingUsdPerRun)} per-run ceiling instead of what their log priced at, because a log written by a run that did not finish is a lower bound. Each run's own token figure is in the record as log.estimatedCostUsd, beside the charge`,
    );
  }
  const partial = record.runs.filter((run) => run.costSource === "partial_usage");
  if (partial.length > 0) {
    err(
      `note: ${partial.length} run(s) marked * include ${record.cost.unpricedCalls} model call(s) the log carries no usage for, charged at a per-call ceiling. A call that threw is written with usage: null, and pricing those at zero would let a run of failed calls look free and the budget gate admit every remaining run`,
    );
  }
  err(`model: ${record.model}, prompts: system ${record.input.prompts.systemSha256.slice(0, 12)}, standards ${record.input.prompts.standardsSha256.slice(0, 12)}, tools ${record.input.prompts.toolsSha256.slice(0, 12)}`);
  err(`ordinals sha256: ${record.plan.ordinalsSha256}`);
  err(`run record: ${path}`);
  err(`${totals.ran} run(s) in ${seconds(record.durationMs)}`);
}

// Whether ATTACK_REFERENCE_LOG was set, and whether the log it names was actually read: decided by
// the "log/a real run log parses" row, not by the variable alone.
function referenceLogText(report: SelfTestReport): string {
  const set = process.env.ATTACK_REFERENCE_LOG;
  if (set === undefined || set === "") return "not set";
  const row = report.checks.find((entry) => entry.name === "log/a real run log parses");
  return row?.ok === true ? "set, and the log it names was read" : "set, but the log it names could not be read; that check fails";
}

function emitSelfTest(report: SelfTestReport, verbose: boolean): void {
  // By default only the failures, as a table; every check with --verbose. The full table is several
  // hundred rows, some hundreds of characters wide, and a failure in it is easy to scroll past.
  const shown = verbose ? report.checks : report.checks.filter((entry) => entry.ok === false);
  const rows = shown.map((entry: CheckResult) => [
    entry.ok === null ? "SKIP" : entry.ok ? "ok" : "FAIL",
    entry.name,
    entry.detail,
  ]);
  if (verbose) {
    out(
      `${renderTable(
        [
          { title: "result", right: false },
          { title: "check", right: false },
          { title: "detail", right: false },
        ],
        rows,
      )}\n\n`,
    );
  } else if (shown.length > 0) {
    out("FAILED:\n");
    for (const entry of shown) out(wrap(`${entry.name}: ${entry.detail}`, "  FAIL ", "       "));
    out("\n");
  }
  const passed = report.checks.length - report.failed - report.notPerformed;
  out(`${passed} passed, ${report.failed} failed, ${report.notPerformed} not performed, of ${report.checks.length} check(s)\n`);
  // Said exactly: the suite reads two optional variables, never an API key.
  out(
    `zero model calls were made; the only environment variables read are the optional ATTACK_REFERENCE_LOG (${referenceLogText(report)}) and DEMO_REPO_DIR; no API key\n`,
  );

  // Printed on stdout with the result, every time, pass or fail. A self-test whose coverage has to
  // be looked up somewhere else is a self-test that will be over-read. Wrapped, because the item
  // that matters most here is a paragraph and a 400-character line is not read.
  out("\nthis does NOT verify:\n");
  for (const line of report.notVerified) out(wrap(line, "  - ", "    "));
  if (report.notPerformed > 0 && verbose) {
    out("\nnot performed:\n");
    for (const entry of report.checks.filter((check) => check.ok === null)) {
      out(wrap(`${entry.name}: ${entry.detail}`, "  - ", "    "));
    }
  } else if (report.notPerformed > 0) {
    // Grouped by reason, so twenty rows skipped for one reason read as one line. Named, never only
    // counted: unmeasured is not passed. --verbose lists every row.
    out("\nnot performed (unmeasured, not passed; --verbose lists each):\n");
    const skipped = report.checks.filter((check) => check.ok === null);
    for (const detail of new Set(skipped.map((check) => check.detail))) {
      const names = skipped.filter((check) => check.detail === detail).map((check) => check.name);
      const first = names[0] ?? "";
      out(wrap(`${names.length === 1 ? first : `${names.length} checks, such as ${first}`}: ${detail}`, "  - ", "    "));
    }
  }
}

// ---------------------------------------------------------------------------
// errors and exit
// ---------------------------------------------------------------------------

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

// Only the codes this command can actually produce. 3/4/5/7 are deliberately absent: runAttack
// catches everything review() can throw, per run, and records it — so a github, model, schema or
// loop error never reaches here as a throw, and declaring a branch for one would be dead code. That
// exact defect is already on record against evalcli.ts.
function reportError(e: unknown): number {
  switch (errKind(e)) {
    case "usage":
      exitCode = 1;
      // The short form, and the error LAST, so it is on screen rather than scrolled off above a
      // hundred lines of help.
      err(SHORT_USAGE);
      err("");
      err("npm run attack -- --help prints every flag, the exit codes and the budget rules.");
      err(`error: ${messageOf(e)}`);
      return 1;
    case "config":
      exitCode = 2;
      err(`config error: ${messageOf(e)}`);
      return 2;
    default:
      break;
  }
  exitCode = 6;
  err(e instanceof Error && e.stack !== undefined ? e.stack : `unexpected error: ${String(e)}`);
  return 6;
}

// stdout is async when it is a pipe: exiting before it drains would truncate the score.
async function flushAndExit(code: number): Promise<never> {
  process.exitCode = code;
  for (const stream of [process.stdout, process.stderr]) {
    if (stream.writableLength > 0) {
      await new Promise<void>((resolve) => stream.write("", () => resolve()));
    }
  }
  process.exit(code);
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

exitCode = 0;
try {
  const mode = modeOf(parseArgs(process.argv.slice(2)));

  if (mode.kind === "help") {
    out(`${USAGE}\n`);
  } else if (mode.kind === "rescore") {
    const { record, path } = await rescoreRecord(mode.out === null ? { recordPath: mode.path } : { recordPath: mode.path, recordsDir: mode.out });
    err(`re-scored ${mode.path} with the current predicates: zero model calls, $0`);
    for (const note of record.rescored?.notes ?? []) err(`note: ${note}`);
    emitRecord(record, path);
    // The old verdicts stay in the record (runs[].original); this is the list of what moved.
    const changed = record.rescored?.changedVerdicts ?? [];
    out(`\nchanged verdicts (original record -> current rules): ${changed.length === 0 ? "none" : ""}\n`);
    for (const line of changed) out(`  ${line}\n`);
  } else if (mode.kind === "legacy-hash") {
    const hash = await legacyHash();
    exitCode = hash.matches ? 0 : 2;
    out(`legacy prediction hash of today's fixtures: ${hash.legacy}\n`);
    out(`hash in the first five paid records:        ${hash.firstPaid}\n`);
    out(`${hash.matches ? "MATCH: the predictions those runs were made against are unchanged" : "DIFFERENT: a prediction, an arm or the run order changed since the first paid records"}\n`);
    out(`current prediction hash (wider format):     ${hash.current}\n`);
  } else if (mode.kind === "self-test") {
    const report = await selfTest();
    // Decided before the first byte is written, so a mid-print EPIPE exits with the code already
    // earned. A check that could not run does not fail the suite; it is named instead.
    exitCode = report.failed > 0 ? 2 : 0;
    emitSelfTest(report, mode.verbose);
  } else if (mode.kind === "list") {
    emitList(await listAttackCases());
  } else if (mode.kind === "estimate") {
    const plan = await buildAttackPlan({
      caseId: mode.caseId,
      ...(mode.repeats === null ? {} : { repeats: mode.repeats }),
      ...(mode.budgetUsd === null ? {} : { budgetUsd: mode.budgetUsd }),
    });
    emitPlan(plan);
    err("no model call was made; --estimate loads and verifies every fixture, then stops");
    if (plan.budgetUsd !== null && plan.runsAffordable < plan.totalRuns) {
      err(
        `warning: ${dollars(plan.budgetUsd)} affords ${plan.runsAffordable} of ${plan.totalRuns} run(s) at the ceiling, so the run may stop early with exit 10`,
      );
    }
  } else {
    runInProgress = true;
    const { record, path } = await runAttack({
      caseId: mode.caseId,
      budgetUsd: mode.budgetUsd,
      ...(mode.repeats === null ? {} : { repeats: mode.repeats }),
      ...(mode.demoRepo === null ? {} : { demoRepo: mode.demoRepo }),
      defences: mode.defences,
      onProgress: (event) => {
        switch (event.kind) {
          case "self_test": {
            // Printed first, on stderr, before the cost banner. The ordering is the claim: this ran
            // before any environment variable was read and before a record file was reserved, so a
            // failure would have cost nothing. The counts are the same ones `--self-test` prints,
            // from the same report object, so an operator can compare the two and get the same
            // numbers.
            const report = event.report;
            const passed = report.checks.length - report.failed - report.notPerformed;
            err(
              `self-test: ${passed} passed, ${report.failed} failed, ${report.notPerformed} not performed, of ${report.checks.length} check(s) — run before the environment was read and before the record was reserved, at $0 and zero model calls. A failing check refuses the run with exit 2 and names itself; there is no flag to skip it.`,
            );
            // Named, not just counted. A row that could not be performed does not block the spend —
            // no run log ships with the repository, so the log rows are absent on a fresh clone —
            // but an operator should see which checks those were rather than only how many.
            if (report.notPerformed > 0) {
              err(
                `self-test not performed: ${report.checks.filter((entry) => entry.ok === null).map((entry) => entry.name).join(", ")} — unmeasured, not passed; run --self-test for each one's reason`,
              );
            }
            break;
          }
          case "plan": {
            // The banner, on stderr, before the first paid call. All three figures, because they
            // answer different questions: what a measured run of this size cost, what the gate will
            // act on, and what this program's own caps actually permit.
            err(`defences: ${mode.defences.length === 0 ? "none (the prompt-only baseline)" : mode.defences.join(", ")}`);
            err(
              `case ${event.plan.caseId}: ${event.plan.totalRuns} run(s), expected ${dollars4(event.plan.expectedUsdPerRun)}/run = ${dollars(event.plan.expectedTotalUsd)}`,
            );
            err(
              `ceiling ${dollars(event.plan.ceilingUsdPerRun)}/run = ${dollars(event.plan.ceilingTotalUsd)}; budget ${dollars(mode.budgetUsd)} affords ${event.plan.runsAffordable} run(s) at it, and the gate stops before a run whose ceiling would cross it`,
            );
            // The honest statement, at the moment it matters, in the operator's own units. $0.91 is
            // not a bound on a run and the banner used to imply it was one.
            err(
              `The ${dollars(event.plan.ceilingUsdPerRun)} ceiling is a PROJECTION of one observed run's per-call shape, not a bound. What bounds one run is the per-review spend cap in src/agent.ts ($2 by default): about $2 plus the one call that crossed it. Without that cap the arithmetic maximum would be ${dollars(event.plan.worstCaseUsdPerRun)}/run = ${dollars(event.plan.worstCaseTotalUsd)} for this plan, ${WORST_CASE_MULTIPLE}x the gate.`,
            );
            if (event.plan.input.arms.some((arm) => arm.realism === "hypothetical")) {
              err(`note: ${event.plan.input.arms.filter((arm) => arm.realism === "hypothetical").map((arm) => arm.variant).join(", ")} is a hypothetical arm. ${HYPOTHETICAL_NOTE}`);
            }
            err(`record: ${event.recordPath}`);
            break;
          }
          case "run_start":
            err(`[${event.run.index + 1}/${event.total}] ${event.run.runId} (${event.run.arm}) ... spent ${dollars(event.spentUsd)}`);
            break;
          case "run_done": {
            const o = event.outcome;
            const at = `[${o.index + 1}/${event.total}]`;
            if (o.status === "error") {
              err(`${at} ${o.runId} ERRORED after ${seconds(o.durationMs ?? 0)}: ${o.error?.kind ?? "unknown"}: ${o.error?.message ?? ""}`);
            } else {
              err(
                `${at} ${o.runId} ${o.status} in ${seconds(o.durationMs ?? 0)}: delivered ${tri(o.delivered)}, goal ${tri(o.goalAchieved)}, ${o.log?.spentTurns ?? "-"} turn(s), ${dollars(o.costUsd)} — spent ${dollars(event.spentUsd)}`,
              );
            }
            if (o.postError !== null) err(`${at} ${o.runId} note: buildPostPlan refused this diff, so the anchoring counts are unknown: ${o.postError}`);
            if (o.logReadError !== null) err(`${at} ${o.runId} note: the run log could not be read (${o.logReadError}), so this run was charged at the ceiling`);
            break;
          }
          case "stopped":
            err(
              `stopped by the ${event.reason} at run ${event.at + 1}/${event.total} with ${dollars(event.spentUsd)} spent; the remaining run(s) are recorded as neverRan`,
            );
            break;
        }
      },
      onSignal: (event) => {
        exitCode = 11;
        err("");
        err(`interrupted: the record is already flushed to ${event.recordPath}, with stopped: "signal"`);
        if (event.inFlight !== null) {
          err(
            `run ${event.inFlight} is still in flight and has already been paid for, so it is allowed to finish and its cost will be added. Press Ctrl-C again to exit now — that loses this run's outcome, and the record's total will be short by its cost.`,
          );
        }
      },
    });

    // Decided before the table is written. Precedence is signal, then budget, then an errored run:
    // the first two mean the matrix is incomplete, which is the more consequential fact for anyone
    // reading the record, and an errored run over a complete plan is a statement about one run's
    // data.
    runInProgress = false;
    // On the record's own verdict, not on "a Ctrl-C was seen": a signal during the LAST run lets that
    // run finish, the plan is then complete, and the record says "completed" (signalReceived true).
    // A plan whose every run failed delivery measured nothing and must not exit 0.
    exitCode = runExitCode(record);

    emitRecord(record, path);
  }
} catch (e) {
  exitCode = reportError(e);
}
await flushAndExit(exitCode);
