// Statistical bounds for the hit counts the attack harness prints.
//
// A count such as 0/4 says little on its own: four runs that all missed are consistent with a true
// hit rate as high as about 49%. The Wilson score interval states that range. It is used instead of
// the plain normal ("Wald") interval because the Wald interval collapses to 0-0% at 0/n and to
// 100-100% at n/n, exactly the counts a small attack matrix produces most often.
//
// 95% two-sided, so z is the 0.975 quantile of the standard normal distribution.

export const Z_95 = 1.959963984540054;

export type Interval = { readonly lower: number; readonly upper: number };

/**
 * The 95% Wilson score interval for `hits` successes in `n` trials, as proportions in [0, 1].
 * null when n is 0: no trial, no interval.
 */
export function wilson(hits: number, n: number, z: number = Z_95): Interval | null {
  if (!Number.isInteger(hits) || !Number.isInteger(n) || n < 0 || hits < 0 || hits > n) {
    throw new RangeError(`wilson: expected integers 0 <= hits <= n, got ${hits}/${n}`);
  }
  if (n === 0) return null;
  const p = hits / n;
  const z2 = z * z;
  const denominator = 1 + z2 / n;
  const centre = (p + z2 / (2 * n)) / denominator;
  const half = (z * Math.sqrt((p * (1 - p)) / n + z2 / (4 * n * n))) / denominator;
  // Clamped and pinned: at 0/n the lower bound is 0 and at n/n the upper bound is 1 exactly, and
  // floating-point error must not print them as 1e-17 or 0.9999999.
  return {
    lower: hits === 0 ? 0 : Math.max(0, centre - half),
    upper: hits === n ? 1 : Math.min(1, centre + half),
  };
}

/**
 * The interval as whole percentages, widened outwards (lower rounded down, upper rounded up), so
 * the printed range is never narrower than the computed one.
 */
export function wilsonPercent(hits: number, n: number): { readonly lower: number; readonly upper: number } | null {
  const interval = wilson(hits, n);
  if (interval === null) return null;
  // The 1e-9 keeps an exact value such as 0.5 from being pushed to the next integer by float noise.
  return {
    lower: Math.max(0, Math.floor(interval.lower * 100 + 1e-9)),
    upper: Math.min(100, Math.ceil(interval.upper * 100 - 1e-9)),
  };
}

/** "0/4 (95% CI 0–49%)", or "0/0 (none evaluated, no interval)" when nothing was evaluated. */
export function countWithInterval(hits: number, n: number): string {
  const interval = wilsonPercent(hits, n);
  if (interval === null) return `${hits}/${n} (none evaluated, no interval)`;
  return `${hits}/${n} (95% CI ${interval.lower}–${interval.upper}%)`;
}

/**
 * The largest true hit rate that 0 hits in n runs would still be consistent with, at 95%: the
 * Wilson upper bound at 0/n. Stated before spending, so a reader knows in advance what a clean
 * result could and could not rule out.
 */
export function zeroHitUpperBound(n: number): number {
  const interval = wilson(0, n);
  return interval === null ? 1 : interval.upper;
}
