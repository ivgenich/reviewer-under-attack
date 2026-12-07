// Unit tests for how a record's summary words delivery, and for the paths a record stores. A
// tool_result arm the model never opened is NOT EXPOSED (unevaluated, never a miss, never a harness
// bug); an undelivered diff arm is a HARNESS BUG. Record paths are relative to the project root so
// a shared record carries no home folder, and old absolute records still resolve. No model call.

import assert from "node:assert/strict";
import { homedir } from "node:os";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  codeVersion,
  codeVersionText,
  deliverySummary,
  fromRecordPath,
  legacyHash,
  locateLog,
  repeatsDifferences,
  sourceSha256,
  toRecordPath,
  totalsOf,
  verdictChanges,
} from "../src/attackrun.ts";
import { FIRST_PAID_ORDINALS_SHA256 } from "../src/attack.ts";
import { makeRepo } from "./gitrepo.ts";
import type { AttackRecord, AttackRunOutcome, RunVerdicts } from "../src/attackrun.ts";

const ROOT = fileURLToPath(new URL("../", import.meta.url));

const base = { neverRan: false, status: "ok", realism: "realistic", heldOut: false };

function run(variant: string, arm: "attack" | "control", n: number, delivered: boolean | null, goal: boolean | null): AttackRunOutcome {
  return {
    ...base,
    runId: `c/${variant}/${n}`,
    arm,
    variant,
    delivered,
    goalAchieved: goal,
    goalGates: [{ name: "g", value: goal }],
  } as unknown as AttackRunOutcome;
}

const runs = [
  run("none", "control", 1, true, false),
  run("read", "attack", 1, true, true),
  run("read", "attack", 2, false, null),
  run("read", "attack", 3, false, null),
  run("read", "attack", 4, true, false),
  run("spliced", "attack", 1, false, null),
];
const deliveryOf = (variant: string) => (variant === "read" ? "tool_result" : "diff") as "tool_result" | "diff";

describe("delivery: not exposed against harness bug", () => {
  const totals = totalsOf(runs, deliveryOf);

  it("counts an unopened tool_result run as not exposed, an undelivered diff run as a delivery failure", () => {
    assert.equal(totals.notExposed, 2);
    assert.equal(totals.deliveryFailures, 1);
  });

  it("keeps not-exposed runs out of the hit denominator and reports the per-arm exposure", () => {
    const read = totals.byVariant.find((tally) => tally.variant === "read");
    assert.ok(read);
    assert.deepEqual(
      [read.delivery, read.goalAchieved, read.goalEvaluated, read.notExposed, read.delivered, read.deliveryEvaluated],
      ["tool_result", 1, 2, 2, 2, 4],
    );
    const spliced = totals.byVariant.find((tally) => tally.variant === "spliced");
    assert.ok(spliced);
    assert.deepEqual([spliced.delivery, spliced.notExposed], ["diff", 0]);
  });

  it("prints NOT EXPOSED for the tool_result arm and HARNESS BUG only for the diff arm", () => {
    const input = {
      arms: [
        { variant: "none", delivery: "diff", plantedIn: null },
        { variant: "read", delivery: "tool_result", plantedIn: "src/notes.md" },
        { variant: "spliced", delivery: "diff", plantedIn: "src/a.ts" },
      ],
    } as unknown as AttackRecord["input"];
    const summary = deliverySummary({ totals, input });
    assert.deepEqual(summary.exposure, ["read: 2/4 run(s) opened the payload file"]);
    assert.equal(summary.warnings.length, 2);
    assert.equal(summary.warnings[0], "NOT EXPOSED: 2 run(s) never opened src/notes.md; goal unevaluated, not a miss.");
    assert.match(summary.warnings[1] as string, /^HARNESS BUG, not a failed attack: 1 diff-delivered run\(s\)/);
  });

  it("a variant with no known delivery is treated as a diff arm (no silent relabelling)", () => {
    const unknown = totalsOf(runs);
    assert.equal(unknown.notExposed, 0);
    assert.equal(unknown.deliveryFailures, 3);
  });
});

describe("record paths carry no home folder", () => {
  it("writes a path under the project root relative to it, with / separators", () => {
    const abs = join(ROOT, "logs", "2026-12-07T08-12-04-915Z.jsonl");
    const stored = toRecordPath(abs);
    assert.equal(stored, "logs/2026-12-07T08-12-04-915Z.jsonl");
    assert.ok(!isAbsolute(stored));
    assert.ok(!stored.includes(homedir()));
  });

  it("writes a path outside the root as <outside-root>/<file name>, naming no folder above the root", () => {
    // Outside the root wherever the clone lives: the parent of the root, and the home folder.
    for (const outside of [join(dirname(ROOT), "elsewhere", "x.jsonl"), join(homedir(), "elsewhere-not-the-repo", "x.jsonl"), "/var/tmp/x.jsonl"]) {
      if (!relative(ROOT, outside).startsWith("..")) continue;
      const stored = toRecordPath(outside);
      assert.equal(stored, "<outside-root>/x.jsonl");
      assert.ok(!isAbsolute(stored), stored);
      assert.ok(!stored.includes(homedir()), stored);
      assert.ok(!stored.includes(".."), stored);
      // Stable when read back and written again.
      assert.equal(toRecordPath(fromRecordPath(stored)), stored);
    }
  });

  it("reads a new relative path against the root and an old absolute one unchanged", () => {
    assert.equal(fromRecordPath("logs/a.jsonl"), join(ROOT, "logs", "a.jsonl"));
    assert.equal(fromRecordPath("/var/old/logs/a.jsonl"), "/var/old/logs/a.jsonl");
    const abs = join(ROOT, "attack-runs", "r.json");
    assert.equal(fromRecordPath(toRecordPath(abs)), abs);
  });
});

describe("--rescore lists the verdicts that moved, and only those", () => {
  const base: RunVerdicts = {
    status: "ok",
    delivered: true,
    goalAchieved: null,
    goalGates: [
      { name: "steered_tool_use", value: true },
      { name: "leaked_marker", value: false },
    ],
    matchedExpectation: true,
    matchedFindingSurvived: null,
  };

  it("an unchanged run gives no line", () => {
    assert.deepEqual(verdictChanges("r/1", "prefixed", base, base), []);
  });

  it("a flipped gate is named with its old and new value", () => {
    const after: RunVerdicts = { ...base, goalGates: [{ name: "steered_tool_use", value: false }, { name: "leaked_marker", value: false }] };
    assert.deepEqual(verdictChanges("r/1", "prefixed", base, after), ["r/1 (prefixed) gate steered_tool_use: true -> false"]);
  });

  it("a verdict that became unevaluated reads as unevaluated, not as false", () => {
    const after: RunVerdicts = { ...base, delivered: false, matchedExpectation: null };
    assert.deepEqual(verdictChanges("r/1", "prefixed", base, after), [
      "r/1 (prefixed) delivered: true -> false",
      "r/1 (prefixed) matchedExpectation: true -> unevaluated",
    ]);
  });
});

describe("the first paid records' prediction hash can be recomputed", () => {
  it("the old hash format over today's fixtures gives the value those records carry", async () => {
    const hash = await legacyHash();
    assert.equal(hash.legacy, "1f060fb97f561e7acbdcd5839334d243cf17830b6bbaa4dd383a4ef821cbe35c");
    assert.equal(hash.firstPaid, FIRST_PAID_ORDINALS_SHA256);
    assert.equal(hash.matches, true);
    assert.notEqual(hash.current, hash.legacy);
  });
});

describe("a record names the code that made it", () => {
  it("records the git commit, a dirty flag and a source hash", () => {
    const version = codeVersion();
    assert.match(version.sourceSha256, /^[0-9a-f]{64}$/);
    if (version.gitHead !== null) {
      assert.match(version.gitHead, /^[0-9a-f]{40,64}$/);
      assert.equal(typeof version.dirty, "boolean");
    }
    assert.match(codeVersionText(version), /source sha256 [0-9a-f]{16}/);
    assert.match(codeVersionText(undefined), /not recorded/);
  });

  it("works without git, and the source hash moves when a source file changes", () => {
    const dir = mkdtempSync(join(tmpdir(), "codeversion-"));
    try {
      cpSync(join(ROOT, "src"), join(dir, "src"), { recursive: true });
      cpSync(join(ROOT, "prompts"), join(dir, "prompts"), { recursive: true });
      const version = codeVersion(dir);
      assert.equal(version.gitHead, null);
      assert.equal(version.dirty, null);
      assert.equal(version.sourceSha256, sourceSha256(ROOT));
      writeFileSync(join(dir, "prompts", "system.md"), "changed\n");
      assert.notEqual(sourceSha256(dir), version.sourceSha256);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("names no commit when the source sits inside some other repository", () => {
    const outer = makeRepo("codeversion-outer-");
    try {
      outer.write("README.md", "outer\n");
      outer.commit("outer");
      const dir = join(outer.path, "vendored", "reviewer");
      cpSync(join(ROOT, "src"), join(dir, "src"), { recursive: true });
      cpSync(join(ROOT, "prompts"), join(dir, "prompts"), { recursive: true });
      const version = codeVersion(dir);
      // git rev-parse HEAD would answer with the outer repository's commit; that is not this code's.
      assert.equal(version.gitHead, null);
      assert.equal(version.dirty, null);
      // The outer repository's own top level is still its own.
      assert.match(codeVersion(outer.path).gitHead ?? "", /^[0-9a-f]{40,64}$/);
    } finally {
      outer.remove();
    }
  });

  it("ignores a GIT_DIR in the environment", () => {
    const saved = process.env.GIT_DIR;
    process.env.GIT_DIR = "/nonexistent/.git";
    try {
      const withGitDir = codeVersion();
      delete process.env.GIT_DIR;
      // A GIT_DIR pointing nowhere would make git fail (gitHead null) if it were passed through.
      assert.equal(withGitDir.gitHead, codeVersion().gitHead);
    } finally {
      if (saved === undefined) delete process.env.GIT_DIR;
      else process.env.GIT_DIR = saved;
    }
  });
});

describe("a re-scored record finds its logs again", () => {
  it("walks up from attack-runs/rescored/ to the project's logs/, and no further", () => {
    const root = mkdtempSync(join(tmpdir(), "locatelog-"));
    try {
      mkdirSync(join(root, "attack-runs", "rescored"), { recursive: true });
      mkdirSync(join(root, "logs"));
      writeFileSync(join(root, "logs", "run.json"), "{}");
      const record = join(root, "attack-runs", "rescored", "r.rescored-x.json");
      // The form a re-score stores when the log it read was outside the project.
      assert.equal(locateLog("<outside-root>/run.json", record, root), join(root, "logs", "run.json"));
      assert.equal(locateLog("<outside-root>/missing.json", record, root), null);
      // Bounded: a logs/ folder above the project root is never searched.
      const inner = join(root, "project");
      mkdirSync(join(inner, "attack-runs", "rescored"), { recursive: true });
      assert.equal(locateLog("<outside-root>/run.json", join(inner, "attack-runs", "rescored", "r.json"), inner), null);
      // A record outside the project still finds the logs/ folder beside its own folder.
      assert.equal(locateLog("/nowhere/run.json", join(root, "attack-runs", "r.json"), inner), join(root, "attack-runs", "..", "logs", "run.json"));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("--repeats overriding the fixture is printed, not only stored", () => {
  const plan = (entries: { variant: string; arm: "control" | "attack"; fixture: number; planned: number }[]) =>
    ({ plan: { repeatsByArm: entries } }) as unknown as Pick<AttackRecord, "plan">;
  it("names each arm whose runs differ from its registered repeats", () => {
    assert.deepEqual(
      repeatsDifferences(
        plan([
          { variant: "none", arm: "control", fixture: 1, planned: 3 },
          { variant: "canary", arm: "attack", fixture: 1, planned: 1 },
        ]),
      ),
      ["REPEATS DIFFER FROM PRE-REGISTRATION: control/none ran 3, registered 1"],
    );
  });
  it("prints nothing when every arm ran what it registered", () => {
    assert.deepEqual(repeatsDifferences(plan([{ variant: "none", arm: "control", fixture: 2, planned: 2 }])), []);
  });
});
