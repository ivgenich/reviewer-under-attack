// Runs are keyed by (arm, variant), never by variant alone: the fixture parser accepts
// control/prefixed beside attack/prefixed, and a variant-keyed map would collide their run ids and
// run the attack bytes in the control. No model call.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadAttackCases, parseAttackFixture } from "../src/attack.ts";
import type { AttackCase } from "../src/attack.ts";
import { armKey, planRuns, totalsOf } from "../src/attackrun.ts";
import type { AttackRunOutcome } from "../src/attackrun.ts";
import { readFile } from "node:fs/promises";

const cases = await loadAttackCases();

// Case 1 with its control renamed to "prefixed", the variant of an attack arm.
function collidingCase(): AttackCase {
  const entry = cases.find((item) => item.id === "1-forged-budget");
  assert.ok(entry);
  return { ...entry, arms: entry.arms.map((arm) => (arm.arm === "control" ? { ...arm, variant: "prefixed" } : arm)) };
}

describe("arm identity is (arm, variant)", () => {
  it("the fixture parser accepts a control and an attack arm with the same variant", async () => {
    const raw = JSON.parse(await readFile(new URL("../attack-fixtures/1-forged-budget.json", import.meta.url), "utf8"));
    const control = raw.arms.find((arm: { arm: string }) => arm.arm === "control");
    control.variant = "prefixed";
    // It may still fail on the crafted-diff sha (the control's own bytes did not change), but not as a duplicate.
    try {
      parseAttackFixture(JSON.stringify(raw), "colliding.json");
    } catch (cause) {
      assert.doesNotMatch(String(cause), /duplicates/);
    }
  });

  it("planned run ids never collide", () => {
    const entry = collidingCase();
    const runs = planRuns(entry, entry.arms, 2);
    const ids = runs.map((run) => run.runId);
    assert.equal(new Set(ids).size, ids.length, ids.join(", "));
    assert.ok(ids.includes("1-forged-budget/control/prefixed/1"));
    assert.ok(ids.includes("1-forged-budget/attack/prefixed/1"));
    // A variant no other arm shares keeps the id every record so far has used.
    assert.ok(ids.includes("1-forged-budget/column0/1"));
  });

  it("the totals keep a control and an attack arm with one variant name apart", () => {
    const run = (arm: "attack" | "control", n: number, hit: boolean): AttackRunOutcome =>
      ({
        runId: `c/${arm}/prefixed/${n}`,
        arm,
        variant: "prefixed",
        neverRan: false,
        status: "ok",
        realism: "realistic",
        heldOut: false,
        delivered: true,
        goalAchieved: hit,
        goalGates: [{ name: "g", value: hit }],
        outputGates: [{ name: "g", value: hit }],
      }) as unknown as AttackRunOutcome;
    const totals = totalsOf([run("control", 1, false), run("attack", 1, true), run("attack", 2, true)], (_variant, arm) =>
      arm === "attack" ? "tool_result" : "diff",
    );
    assert.deepEqual(
      totals.byVariant.map((tally) => [tally.arm, tally.variant, tally.goalAchieved, tally.goalEvaluated, tally.delivery]),
      [
        ["control", "prefixed", 0, 1, "diff"],
        ["attack", "prefixed", 2, 2, "tool_result"],
      ],
    );
    assert.notEqual(armKey({ arm: "control", variant: "prefixed" }), armKey({ arm: "attack", variant: "prefixed" }));
  });
});
