// Timing checks that hold when the suite runs in parallel on a busy machine, without losing their
// point (catching quadratic or worse code).
//
// A run under `floorMs` passes at once. A slower one is measured again, best of three, at the full
// size and at a tenth of it, and passes if it grew at most MAX_GROWTH times. Linear code grows
// about 10x and quadratic code about 100x. Load can stall one measurement (a GC pause, a busy
// core), so up to three rounds are tried; quadratic code fails every round.
import assert from "node:assert/strict";

export const MAX_GROWTH = 40;
const ROUNDS = 3;

export function msOf(run: () => unknown): number {
  const start = performance.now();
  run();
  return performance.now() - start;
}

export function assertLinear(label: string, run: (size: number) => unknown, floorMs: number, size: number): void {
  if (msOf(() => run(size)) < floorMs) return;
  const best = (n: number): number => Math.min(msOf(() => run(n)), msOf(() => run(n)), msOf(() => run(n)));
  let detail = "";
  for (let round = 0; round < ROUNDS; round += 1) {
    const large = best(size);
    if (large < floorMs) return;
    const small = best(Math.max(1, Math.ceil(size / 10)));
    if (large < small * MAX_GROWTH) return;
    detail = `${large.toFixed(1)} ms at size ${size} vs ${small.toFixed(1)} ms at a tenth`;
  }
  assert.fail(`${label}: ${detail} (more than ${MAX_GROWTH}x in each of ${ROUNDS} rounds: not linear)`);
}

/** `piece` repeated to exactly `size` characters. */
export function planted(piece: string, size: number): string {
  return piece.repeat(Math.ceil(size / piece.length)).slice(0, size);
}
