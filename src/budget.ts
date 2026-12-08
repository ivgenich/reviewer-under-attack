// Budget figures shared by the attack harness and the eval runner.
//
// They live in their own module so the eval runner can use them without importing
// src/attackrun.ts, which imports from src/post.ts. The import-graph test in
// test/safety.test.ts forbids any path from the eval runner to the posting code.

import { MAX_TOKENS } from "./anthropic.ts";
import {
  CEILING_CALLS,
  CEILING_SEED,
  CEILING_USD_PER_RUN,
  estimateCostUsd,
  projectRunTokens,
  roundUsd,
} from "./attack.ts";
import type { RunShapeSeed } from "./attack.ts";

// Every case designed for this harness ceilings well under this (the largest, at twelve runs x
// $0.91, is $10.92; attackcli.ts computes the figure from the fixtures when it refuses a budget), so
// a figure above it is a slipped decimal point rather than an intention. The budget flag exists to make the
// operator type a number they have read; a sanity bound is the other half of that — it costs an
// operator who really means $50 one usage error, and it costs an operator who typed one extra zero
// nothing at all.
// It is a typo guard, not a spending bound: $20 is 22 runs at the $0.91 gate figure and about 9
// runs at the per-review spend cap (about $2 plus one call each, see WORST_CASE_USD_PER_RUN).
// Two runs at $13.97, the uncapped arithmetic maximum below, would already cross it.
export const MAX_BUDGET_USD = 20;

// src/tools.ts:15, module-private there. Copied with its provenance and CHECKED against those bytes
// by the self-test, so a change to the cap makes the worst-case figure below fail rather than
// quietly go stale.
export const MAX_RESULT_CHARS = 60_000;

// Four bytes per token is the coarse rule for English text and is used for ONE purpose: converting
// the 60,000-character tool-result cap into the tokens that cap can add to a prompt. It is the only
// unmeasured number in the worst case, and it enters linearly through the cache-write and
// cache-read classes, so a real ratio of 3 would raise the figure and a ratio of 5 would lower it —
// the direction that matters (understating the worst case) needs the real ratio to be LARGER than
// four, and dense diff text tokenises to fewer characters per token, not more.
export const CHARS_PER_TOKEN = 4;

// The per-call shape of the most expensive run the call, output and tool-result caps allow if the
// per-review spend cap is left out, in the same four parameters CEILING_SEED uses so the two figures are projected through one model and are
// comparable digit for digit.
// The first call's prefix is the observed one: nothing caps the size of a diff, so this is not a
// bound on it either — it is the largest first call anybody has measured. Every later call appends
// the model's whole output plus one tool result, and both of those ARE capped by this program:
// MAX_TOKENS output tokens per call (src/anthropic.ts) and MAX_RESULT_CHARS per tool result
// (src/tools.ts).
const WORST_CASE_SEED: RunShapeSeed = {
  firstCallCacheWrite: CEILING_SEED.firstCallCacheWrite,
  cacheWritePerLaterCall: MAX_TOKENS + MAX_RESULT_CHARS / CHARS_PER_TOKEN,
  outputPerCall: MAX_TOKENS,
  inputPerCall: CEILING_SEED.inputPerCall,
};

/**
 * The UNCAPPED arithmetic maximum for one run: $13.97. It ignores the per-review spend cap.
 *
 * $0.91, the figure the budget gate uses, is not a bound: it is one observed run's per-call shape
 * (799 output tokens and a 1,309-token append per call) scaled to 25 calls. A run that answers at
 * the 32,000-token output cap and reads a 60,000-character file on every call would cost 15.4
 * times as much, $13.97, if nothing else stopped it.
 *
 * Something does. src/agent.ts has a per-review spend cap (DEFAULT_MAX_USD, $2), checked before
 * every model call from what the run has cost so far. So one run costs at most about $2 plus the
 * one call that crossed the cap, not $13.97. This figure is kept, labelled as uncapped, because it
 * shows what the call, output and tool-result caps alone would allow, and because it is the bound
 * that applies if a caller raises or removes the spend cap.
 *
 * Not used as the gate: gating on it would refuse every plan a real budget can afford (nine runs
 * would need $126). Printed instead, beside the gate figure.
 */
export const WORST_CASE_USD_PER_RUN = roundUsd(
  estimateCostUsd(projectRunTokens(WORST_CASE_SEED, CEILING_CALLS)),
  2,
);

/**
 * Worst-case dollars for `runs` runs, at the arithmetic maximum rather than at the projected rate.
 */
export function worstCaseForRuns(runs: number): number {
  return roundUsd(runs * WORST_CASE_USD_PER_RUN, 2);
}

/** How many times the uncapped arithmetic maximum exceeds the figure the budget gate uses. */
export const WORST_CASE_MULTIPLE = roundUsd(WORST_CASE_USD_PER_RUN / CEILING_USD_PER_RUN, 1);
