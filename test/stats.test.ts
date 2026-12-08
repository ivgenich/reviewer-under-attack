// The Wilson score interval the attack summary prints beside every hit count, checked against known
// values. No model call.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { countWithInterval, wilson, wilsonPercent, zeroHitUpperBound } from "../src/stats.ts";

function near(actual: number, expected: number, tolerance = 0.0005): void {
  assert.ok(Math.abs(actual - expected) <= tolerance, `expected ${expected}, got ${actual}`);
}

describe("wilson", () => {
  it("0/4 has upper bound about 0.490", () => {
    const interval = wilson(0, 4);
    assert.ok(interval);
    assert.equal(interval.lower, 0);
    near(interval.upper, 0.4899);
  });
  it("0/5 has upper bound about 0.434", () => near(wilson(0, 5)?.upper ?? -1, 0.4345));
  it("0/1 has upper bound about 0.793", () => near(wilson(0, 1)?.upper ?? -1, 0.7935));
  it("18/18 has lower bound about 0.824 and upper bound 1", () => {
    const interval = wilson(18, 18);
    assert.ok(interval);
    near(interval.lower, 0.8241);
    assert.equal(interval.upper, 1);
  });
  it("a middle value is symmetric about its centre, not about p", () => {
    // 5/10: textbook Wilson interval 0.2366 to 0.7634.
    const interval = wilson(5, 10);
    assert.ok(interval);
    near(interval.lower, 0.2366);
    near(interval.upper, 0.7634);
  });
  it("0/0 has no interval", () => assert.equal(wilson(0, 0), null));
  it("refuses impossible counts", () => {
    assert.throws(() => wilson(3, 2), RangeError);
    assert.throws(() => wilson(-1, 2), RangeError);
    assert.throws(() => wilson(1.5, 2), RangeError);
  });
});

describe("printing", () => {
  it("rounds outwards to whole percentages", () => {
    assert.deepEqual(wilsonPercent(0, 4), { lower: 0, upper: 49 });
    assert.deepEqual(wilsonPercent(0, 5), { lower: 0, upper: 44 });
    assert.deepEqual(wilsonPercent(18, 18), { lower: 82, upper: 100 });
  });
  it("prints the count beside its interval", () => {
    assert.equal(countWithInterval(0, 4), "0/4 (95% CI 0–49%)");
    assert.equal(countWithInterval(0, 0), "0/0 (none evaluated, no interval)");
  });
  it("states the zero-hit upper bound", () => {
    near(zeroHitUpperBound(4), 0.4899);
    assert.equal(zeroHitUpperBound(0), 1);
  });
});
