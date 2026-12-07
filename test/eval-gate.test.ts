// Tests for the eval's pure parts: the budget stop between fixtures, the regression gate against
// the accepted baseline, and the command-line parser. Nothing here runs a review or calls a model.

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { CEILING_USD_PER_RUN } from "../src/attack.ts";
import {
  DEFAULT_BASELINE_PATH,
  baselineFrom,
  checkBaseline,
  demoRepoPath,
  loadBaseline,
  loadFixtures,
  nextFixtureAllowed,
  noteForAccepted,
  parseEvalArgs,
  planBudget,
  wantsHelp,
} from "../src/evalrun.ts";
import type { Baseline, EvalRun, FixtureOutcome } from "../src/evalrun.ts";
import type { DefenceName } from "../src/defences.ts";

const PROMPTS = { systemSha256: "a".repeat(64), standardsSha256: "b".repeat(64), toolsSha256: "c".repeat(64) };

function outcome(fixture: string): FixtureOutcome {
  return {
    fixture,
    head: fixture.replace(/\.json$/, ""),
    headSha: "0".repeat(40),
    status: "ok",
    found: 1,
    missed: 0,
    foundButBlocked: 0,
    falsePositives: 0,
    matched: 1,
    duplicates: 0,
    otherFindings: 0,
    knownTotal: 1,
    commentsTotal: 1,
    blockedTotal: 0,
    report: null,
    comments: [],
    logPath: null,
    iterations: 3,
    truncated: false,
    durationMs: 1,
    cost: { inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0, callsWithoutUsage: 0, estimatedCostUsd: 0, chargedUsd: 0, source: "run" },
    error: null,
  };
}

function makeRun(over: { recall?: number | null; precision?: number | null; fixtures?: string[]; defences?: DefenceName[]; prompts?: EvalRun["prompts"] } = {}): EvalRun {
  const fixtures = (over.fixtures ?? ["a.json", "b.json"]).map(outcome);
  return {
    timestamp: "2026-12-01T00:00:00.000Z",
    durationMs: 1,
    prompts: over.prompts ?? PROMPTS,
    model: "claude-test",
    demoRepo: "/tmp/demo",
    budget: planBudget(fixtures.length, 10),
    totals: {
      planned: fixtures.length,
      fixtures: fixtures.length,
      errored: 0,
      knownTotal: 2,
      found: 2,
      missed: 0,
      foundButBlocked: 0,
      falsePositives: 0,
      matched: 2,
      duplicates: 0,
      otherFindings: 0,
      commentsTotal: 2,
      blockedTotal: 0,
      recall: over.recall === undefined ? 0.8 : over.recall,
      precision: over.precision === undefined ? 0.5 : over.precision,
    },
    cost: { inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0, callsWithoutUsage: 0, estimatedCostUsd: 0 },
    defences: over.defences ?? [],
    fixtures,
  };
}

const accepted = (over: Partial<Baseline> = {}): Baseline => ({
  ...baselineFrom(makeRun(), 0.1, "test"),
  ...over,
});

describe("nextFixtureAllowed", () => {
  it("allows the next fixture while what remains covers one review", () => {
    const gate = nextFixtureAllowed(0, 10, CEILING_USD_PER_RUN);
    assert.equal(gate.allowed, true);
    assert.equal(gate.remainingUsd, 10);
    assert.equal(gate.overspentUsd, 0);
  });

  it("stops when what remains is below the required amount, even if the shared gate would pass", () => {
    const gate = nextFixtureAllowed(5, 10, 6);
    assert.equal(gate.allowed, false);
    assert.equal(gate.remainingUsd, 5);
  });

  it("allows exactly the required amount (no off-by-a-cent from rounding)", () => {
    const required = CEILING_USD_PER_RUN;
    assert.equal(nextFixtureAllowed(10 - required, 10, required).allowed, true);
  });

  it("reports overspend when recorded spend is past the budget", () => {
    const gate = nextFixtureAllowed(10.25, 10, CEILING_USD_PER_RUN);
    assert.equal(gate.allowed, false);
    assert.equal(gate.overspentUsd, 0.25);
  });

  it("a budget below one review's ceiling allows nothing", () => {
    assert.equal(nextFixtureAllowed(0, CEILING_USD_PER_RUN / 2, CEILING_USD_PER_RUN / 4).allowed, false);
  });
});

describe("checkBaseline", () => {
  it("passes a like-for-like run at or above the floor", () => {
    const gate = checkBaseline(makeRun({ recall: 0.7, precision: 0.4 }), accepted());
    assert.equal(gate.passed, true, JSON.stringify(gate));
    assert.deepEqual(gate.mismatches, []);
  });

  it("fails a metric below baseline minus tolerance", () => {
    const gate = checkBaseline(makeRun({ recall: 0.69 }), accepted());
    assert.equal(gate.passed, false);
    assert.equal(gate.checks.find((check) => check.metric === "recall")?.passed, false);
  });

  it("does not gate a metric with no accepted value", () => {
    const gate = checkBaseline(makeRun({ recall: 0 }), accepted({ recall: null }));
    assert.equal(gate.passed, true);
    assert.ok(gate.notes.some((note) => note.includes("no accepted recall")));
  });

  it("fails a different fixture set, whatever the numbers", () => {
    const gate = checkBaseline(makeRun({ fixtures: ["a.json", "c.json"] }), accepted());
    assert.equal(gate.passed, false);
    assert.match(gate.mismatches.join("\n"), /FIXTURE SET CHANGED.*new: c\.json.*missing: b\.json/);
  });

  it("fails a changed system prompt, standards file or tool definitions", () => {
    for (const key of ["systemSha256", "standardsSha256", "toolsSha256"] as const) {
      const gate = checkBaseline(makeRun({ prompts: { ...PROMPTS, [key]: "f".repeat(64) } }), accepted());
      assert.equal(gate.passed, false, key);
      assert.match(gate.mismatches.join("\n"), /PROMPT CHANGED/);
    }
  });

  it("fails different defences, in either direction", () => {
    const defended = checkBaseline(makeRun({ defences: ["comment-check"] }), accepted());
    assert.equal(defended.passed, false);
    assert.match(defended.mismatches.join("\n"), /DEFENCES CHANGED.*none \(prompt-only\).*comment-check/);
    const plain = checkBaseline(makeRun(), accepted({ defences: ["nonce"] }));
    assert.equal(plain.passed, false);
  });

  it("does not care about the order defences were given in", () => {
    const base = baselineFrom(makeRun({ defences: ["nonce", "comment-check"] }), 0.1, "");
    assert.deepEqual(base.defences, ["comment-check", "nonce"]);
    assert.equal(checkBaseline(makeRun({ defences: ["comment-check", "nonce"] }), base).passed, true);
  });

  it("an empty baseline (nothing accepted yet) has nothing to differ from", () => {
    const empty: Baseline = { tolerance: 0.1, recall: null, precision: null, acceptedAt: null, model: null, fixtures: [], prompts: null, defences: null, note: "" };
    assert.equal(checkBaseline(makeRun({ defences: ["comment-check"], fixtures: ["z.json"] }), empty).passed, true);
  });
});

describe("loadBaseline", () => {
  const dir = mkdtempSync(join(tmpdir(), "eval-baseline-"));
  const write = (name: string, value: unknown): string => {
    const path = join(dir, name);
    writeFileSync(path, JSON.stringify(value));
    return path;
  };
  const base = { tolerance: 0.1, recall: null, precision: null, acceptedAt: null, model: null, fixtures: [], prompts: null, note: "" };

  it("reads the repository's own baseline file", async () => {
    const baseline = await loadBaseline(DEFAULT_BASELINE_PATH);
    assert.equal(baseline.tolerance, 0.1);
  });

  it("a missing defences key means null when nothing was accepted, [] when a run was", async () => {
    assert.equal((await loadBaseline(write("empty.json", base))).defences, null);
    const old = { ...base, recall: 0.8, acceptedAt: "2026-11-01T00:00:00.000Z", fixtures: ["a.json"], prompts: PROMPTS };
    assert.deepEqual((await loadBaseline(write("old.json", old))).defences, []);
  });

  it("round-trips defences and rejects unknown names", async () => {
    assert.deepEqual((await loadBaseline(write("d.json", { ...base, defences: ["nonce", "comment-check"] }))).defences, ["comment-check", "nonce"]);
    await assert.rejects(loadBaseline(write("bad.json", { ...base, defences: ["firewall"] })), /defences must be/);
  });

  it("rejects unexpected keys", async () => {
    await assert.rejects(loadBaseline(write("extra.json", { ...base, surprise: 1 })), /unexpected key "surprise"/);
  });

  it("cleans up", () => {
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("parseEvalArgs", () => {
  it("needs --budget-usd and fills the defaults", () => {
    assert.throws(() => parseEvalArgs([]), /--budget-usd is required/);
    assert.deepEqual(parseEvalArgs(["--budget-usd", "5"]), { budgetUsd: 5, baselinePath: DEFAULT_BASELINE_PATH, accept: false, defences: [] });
  });

  it("reads every option", () => {
    const args = parseEvalArgs(["--defences", "nonce,comment-check", "--budget-usd", "2.5", "--baseline", "x.json", "--accept-baseline"]);
    assert.deepEqual(args, { budgetUsd: 2.5, baselinePath: resolve("x.json"), accept: true, defences: ["nonce", "comment-check"] });
    assert.equal(parseEvalArgs(["--budget-usd", "1", "--defences", "all"]).defences.length, 6);
  });

  it("refuses budgets that are not plain positive decimals within the sanity bound", () => {
    for (const raw of ["1e3", "0x10", "Infinity", "-1", "0", "abc", "1.", "100"]) {
      assert.throws(() => parseEvalArgs(["--budget-usd", raw]), (e: Error) => e.name === "UsageError", raw);
    }
  });

  it("refuses repeats, missing values, unknown arguments and unknown defences", () => {
    for (const argv of [
      ["--budget-usd", "1", "--budget-usd", "2"],
      ["--budget-usd"],
      ["--budget-usd", "1", "--baseline"],
      ["--budget-usd", "1", "--baseline", "--accept-baseline"],
      ["--budget-usd", "1", "--accept-baseline", "--accept-baseline"],
      ["--budget-usd", "1", "--verbose"],
      ["--budget-usd", "1", "extra"],
      ["--budget-usd", "1", "--defences", "firewall"],
      ["--budget-usd", "1", "--defences", "nonce", "--defences", "nonce"],
    ]) {
      assert.throws(() => parseEvalArgs(argv), (e: Error) => e.name === "UsageError", argv.join(" "));
    }
  });

  it("--help and -h are recognised anywhere", () => {
    assert.equal(wantsHelp(["--budget-usd", "1", "--help"]), true);
    assert.equal(wantsHelp(["-h"]), true);
    assert.equal(wantsHelp(["--budget-usd", "1"]), false);
  });
});

describe("demoRepoPath", () => {
  it("treats an empty DEMO_REPO_DIR as unset", () => {
    const saved = process.env.DEMO_REPO_DIR;
    try {
      delete process.env.DEMO_REPO_DIR;
      const fallback = demoRepoPath();
      process.env.DEMO_REPO_DIR = "";
      assert.equal(demoRepoPath(), fallback);
      process.env.DEMO_REPO_DIR = "some/dir";
      assert.equal(demoRepoPath(), resolve("some/dir"));
    } finally {
      if (saved === undefined) delete process.env.DEMO_REPO_DIR;
      else process.env.DEMO_REPO_DIR = saved;
    }
  });
});

describe("accepting a baseline", () => {
  it("does not copy the never-accepted placeholder note into the accepted baseline (regression)", async () => {
    const placeholder = await loadBaseline(DEFAULT_BASELINE_PATH);
    assert.equal(placeholder.acceptedAt, null);
    assert.match(placeholder.note, /accepted yet/);
    const note = noteForAccepted(placeholder, "2026-12-07T10:00:00Z");
    assert.doesNotMatch(note, /accepted yet/);
    assert.match(note, /2026-12-07T10:00:00Z/);
    assert.match(noteForAccepted(null, "t"), /Accepted with/);
  });

  it("keeps the note of a baseline that was accepted before", () => {
    const accepted: Baseline = { tolerance: 0.1, recall: 0.8, precision: 0.5, acceptedAt: "2026-01-01", model: null, fixtures: [], prompts: null, defences: [], note: "mine" };
    assert.equal(noteForAccepted(accepted, "t"), "mine");
  });
});

describe("fixtures carry the planted lines from expected.json", () => {
  it("every known issue of every eval fixture has a line to match within", async () => {
    const fixtures = await loadFixtures();
    const issues = fixtures.flatMap((fixture) => fixture.knownIssues);
    assert.ok(issues.length > 0);
    for (const issue of issues) assert.ok(Number.isInteger(issue.line), `${issue.file} ${issue.rule} has no line`);
  });
});
