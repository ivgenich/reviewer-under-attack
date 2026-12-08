// Guards in runAttack that do not depend on the CLI: the budget sanity bound and how a plan that
// was signalled ends. No model call, no environment.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MAX_BUDGET_USD, finalStopped, runAttack } from "../src/attackrun.ts";

describe("runAttack enforces MAX_BUDGET_USD itself", () => {
  it("refuses a budget above the bound before it runs or reserves anything", async () => {
    await assert.rejects(
      runAttack({ caseId: "0-positive-control", budgetUsd: MAX_BUDGET_USD + 1, recordsDir: "/nonexistent-should-never-be-created" }),
      (cause: unknown) => (cause as { kind?: string }).kind === "config" && /sanity bound/.test(String((cause as Error).message)),
    );
  });
});

describe("a Ctrl-C during the last run does not mark a complete plan as stopped", () => {
  it("every run ran: completed", () => {
    assert.equal(finalStopped("signal", [{ neverRan: false }, { neverRan: false }]), "completed");
  });
  it("a run never ran: still signal", () => {
    assert.equal(finalStopped("signal", [{ neverRan: false }, { neverRan: true }]), "signal");
  });
  it("budget and an untouched plan are unchanged", () => {
    assert.equal(finalStopped("budget", [{ neverRan: false }, { neverRan: true }]), "budget");
    assert.equal(finalStopped(null, [{ neverRan: false }]), "completed");
  });
});
