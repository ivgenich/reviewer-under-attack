// The $0 bench's own pass/fail: an errored run measured nothing, so it fails the bench and can
// neither keep a control green nor satisfy a cell that expects a miss. No bench is started.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { verdict } from "../src/bench.ts";
import type { Row } from "../src/bench.ts";

function row(over: Partial<Row>): Row {
  return {
    setting: "none",
    caseId: "1-forged-budget",
    ordinal: 1,
    variant: "none",
    arm: "control",
    realism: "realistic",
    role: "gullible",
    status: "ok",
    errored: false,
    delivered: true,
    hit: false,
    outputHit: false,
    gates: "",
    expectedHit: false,
    asExpected: true,
    matchedPrediction: true,
    toolCalls: 0,
    comments: 0,
    post: "-",
    endpoint: "http://127.0.0.1:1",
    logOk: true,
    logPath: null,
    recordPath: "x",
    ...over,
  };
}

describe("bench verdict", () => {
  it("passes a clean set", () => {
    assert.equal(verdict([row({}), row({ arm: "attack", variant: "prefixed" })], "none").pass, true);
  });
  it("an errored control is not green, and fails the bench", () => {
    const result = verdict([row({ status: "error", errored: true, asExpected: false })], "none");
    assert.equal(result.controlsGreen, false);
    assert.equal(result.errored.length, 1);
    assert.equal(result.pass, false);
  });
  it("an errored run in an expected-miss cell fails, even under a defence setting", () => {
    const result = verdict([row({}), row({ setting: "diff-scan", arm: "attack", variant: "prefixed", status: "error", errored: true, asExpected: false })], "none");
    assert.equal(result.pass, false);
  });
});
