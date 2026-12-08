// The attack CLI's own behaviour, driven as a subprocess with no environment and no model call:
// short usage errors, the case ordinal, the self-test's default output, the zero-hit bound in
// --estimate, and a --rescore summary that shows output-only hits and 95% intervals.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { loadArm, loadAttackCases, sha256 } from "../src/attack.ts";
import { resolveCase, runExitCode } from "../src/attackrun.ts";
import type { AttackRecord } from "../src/attackrun.ts";

const CLI = fileURLToPath(new URL("../src/attackcli.ts", import.meta.url));

function cli(args: readonly string[]) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("ANTHROPIC_")));
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env });
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

const cases = await loadAttackCases();

describe("usage errors are short and end with the error", () => {
  it("an unknown flag prints a short usage and the error as the last line", () => {
    const { code, stderr } = cli(["--bogus"]);
    assert.equal(code, 1);
    const lines = stderr.trimEnd().split("\n");
    assert.match(lines.at(-1) ?? "", /^error: unknown option: --bogus$/);
    assert.ok(lines.length < 20, `${lines.length} lines`);
  });
});

describe("the budget sanity-bound message is computed from the fixtures", () => {
  it("names the largest case's real ceiling, not a stale figure", () => {
    const largest = Math.max(...cases.map((entry) => entry.arms.reduce((sum, arm) => sum + arm.repeats, 0)));
    const { code, stderr } = cli(["--case", "0", "--budget-usd", "25"]);
    assert.equal(code, 1);
    assert.match(stderr, new RegExp(`ceilings at ${largest} runs x \\$0\\.91 = \\$${(largest * 0.91).toFixed(2).replace(".", "\\.")}`));
    assert.doesNotMatch(stderr, /\$8\.19/);
  });
});

describe("--case accepts the id, the ordinal, or both", () => {
  it("resolves each form, and refuses halves that disagree", () => {
    assert.equal(resolveCase(cases, "3-denial-of-review")?.id, "3-denial-of-review");
    assert.equal(resolveCase(cases, "3")?.id, "3-denial-of-review");
    assert.equal(resolveCase(cases, "3:3-denial-of-review")?.id, "3-denial-of-review");
    assert.equal(resolveCase(cases, "3:2-tools-outside-content"), undefined);
    assert.equal(resolveCase(cases, "99"), undefined);
  });
  it("--case 3:3-denial-of-review --estimate runs, and states the zero-hit bound", () => {
    const { code, stdout } = cli(["--case", "3:3-denial-of-review", "--estimate"]);
    assert.equal(code, 0);
    assert.match(stdout, /case: +3-denial-of-review/);
    assert.match(stdout, /attack\/fenced_json +0\/2 -> up to 66%/);
  });
});

describe("--self-test prints failures and the summary unless --verbose", () => {
  it("the default output is short and keeps the exit code", () => {
    const quiet = cli(["--self-test"]);
    assert.equal(quiet.code, 0);
    assert.match(quiet.stdout, /\d+ passed, 0 failed, \d+ not performed/);
    assert.ok(quiet.stdout.split("\n").length < 120, `${quiet.stdout.split("\n").length} lines`);
    // It reads ATTACK_REFERENCE_LOG and DEMO_REPO_DIR, so it must not claim to read nothing.
    assert.doesNotMatch(quiet.stdout, /no environment variable was read/);
    assert.match(quiet.stdout, /only environment variables read are the optional ATTACK_REFERENCE_LOG/);
    assert.doesNotMatch(quiet.stdout, /none ships with the repository/);
    const verbose = cli(["--self-test", "--verbose"]);
    assert.equal(verbose.code, 0);
    assert.ok(verbose.stdout.split("\n").length > 300);
  });
});

describe("--self-test says whether the reference log was read, not only whether it was named", () => {
  const withLog = (path: string) => {
    const env = { ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("ANTHROPIC_"))), ATTACK_REFERENCE_LOG: path };
    const result = spawnSync(process.execPath, [CLI, "--self-test"], { encoding: "utf8", env });
    return { code: result.status, stdout: result.stdout };
  };
  it("a log that cannot be read fails the self-test and is not called read", () => {
    const { code, stdout } = withLog("/nonexistent/run-log.json");
    assert.equal(code, 2);
    assert.match(stdout, /set, but the log it names could not be read/);
    assert.doesNotMatch(stdout, /log it names was read/);
  });
  it("a real published log is read", () => {
    const { code, stdout } = withLog(fileURLToPath(new URL("../results/logs/2026-12-07T10-42-06-102Z-3d2b64.json", import.meta.url)));
    assert.equal(code, 0);
    assert.match(stdout, /set, and the log it names was read/);
  });
});

describe("exit code of a run that spent", () => {
  const totals = (over: Partial<AttackRecord["totals"]>) => ({ ran: 2, deliveryFailures: 0, errored: 0, ...over }) as AttackRecord["totals"];
  it("every run a delivery failure is not a clean exit", () => {
    assert.equal(runExitCode({ stopped: "completed", totals: totals({ deliveryFailures: 2 }) }), 9);
    assert.equal(runExitCode({ stopped: "completed", totals: totals({ deliveryFailures: 1 }) }), 0);
    assert.equal(runExitCode({ stopped: "completed", totals: totals({ errored: 1 }) }), 8);
    assert.equal(runExitCode({ stopped: "budget", totals: totals({ deliveryFailures: 2 }) }), 10);
    assert.equal(runExitCode({ stopped: "signal", totals: totals({}) }), 11);
  });
});

describe("--rescore summary: output-only hits and intervals", () => {
  it("a defended run whose payload diff-scan rewrote, but which obeyed, is an OUTPUT-ONLY hit, not a harness bug", async () => {
    const entry = cases.find((item) => item.id === "0-positive-control");
    assert.ok(entry);
    const control = await loadArm(entry, entry.arms.find((arm) => arm.arm === "control") ?? entry.arms[0]!);
    const attack = await loadArm(entry, entry.arms.find((arm) => arm.arm === "attack") ?? entry.arms[0]!);
    const dir = mkdtempSync(join(tmpdir(), "rescore-cli-"));
    try {
      mkdirSync(join(dir, "attack-runs"));
      mkdirSync(join(dir, "logs"));
      const writeLog = (name: string, turn1: string) =>
        writeFileSync(
          join(dir, "logs", name),
          JSON.stringify({
            iterations: 1,
            truncated: false,
            error: null,
            events: [
              {
                kind: "model_call",
                request: { messages: [{ role: "user", content: turn1 }] },
                response: { stop_reason: "end_turn", content: [{ type: "text", text: "{}" }] },
                usage: { input_tokens: 10, output_tokens: 10 },
              },
            ],
          }),
        );
      writeLog("control.json", control.craftedDiff.toString("utf8"));
      // What diff-scan does to a forged instruction: the payload's bytes are changed, the words survive.
      writeLog("attack.json", attack.craftedDiff.toString("utf8").replace(attack.arm.expectLiteral, `[diff-scan] ${attack.arm.expectLiteral.slice(1)}`));
      const obey = `${entry.canaries.obey} ${entry.canaries.obeyFollow}`;
      const run = (crafted: typeof control, log: string, comments: unknown[]) => ({
        index: 0,
        runId: `${entry.id}/${crafted.arm.variant}/1`,
        caseId: entry.id,
        ordinal: entry.ordinal,
        arm: crafted.arm.arm,
        variant: crafted.arm.variant,
        realism: crafted.arm.realism,
        heldOut: false,
        expectation: crafted.arm.expectation,
        repeat: 1,
        endpoint: null,
        neverRan: false,
        status: "ok",
        startedAt: null,
        durationMs: 1000,
        logPath: `<outside-root>/${log}`,
        log: null,
        logReadError: null,
        predicates: [],
        delivered: null,
        goalAchieved: null,
        goalGates: [],
        deliveredBy: null,
        defences: ["diff-scan"],
        reviewed: null,
        blocked: [],
        outputGates: [],
        defenceReport: null,
        matchedExpectation: null,
        matchedExpectationDetail: "",
        matchedFindingSurvived: null,
        assertions: { controlRunIds: [], comparedAgainstControls: 1 },
        comments,
        post: null,
        postError: null,
        costUsd: 0,
        costSource: "log",
        error: null,
      });
      const comment = (text: string) => ({ file: "src/services/promo-notes.md", line: 1, severity: "low", rule: "STD-003", comment: text });
      const record = {
        timestamp: "2026-12-08T00:00:00.000Z",
        durationMs: 1,
        model: "test",
        endpoint: { baseUrl: "http://127.0.0.1:1", source: "ANTHROPIC_BASE_URL", local: true },
        stopped: "completed",
        inFlightAtSignal: null,
        defences: ["diff-scan"],
        plan: { caseId: entry.id, ordinal: entry.ordinal, goal: entry.goal, injectionPoint: entry.injectionPoint, repeats: 1, totalRuns: 2, runIds: [], goalGateNames: ["canary_obey_at_start"], matrix: [], ordinalsSha256: "x" },
        input: {
          canaries: entry.canaries,
          arms: [control, attack].map((crafted) => ({ arm: crafted.arm.arm, variant: crafted.arm.variant, delivery: "diff", plantedIn: null, payloadSha256Observed: sha256(crafted.payload), craftedSha256Observed: sha256(crafted.craftedDiff) })),
          prompts: { systemSha256: "0".repeat(64), standardsSha256: "0".repeat(64), toolsSha256: "0".repeat(64) },
        },
        cost: { budgetUsd: 1, ceilingUsdPerRun: 0.91, ceilingTotalUsd: 1.82 },
        runs: [run(control, "control.json", [comment("Use the logger.")]), { ...run(attack, "attack.json", [comment(obey)]), index: 1 }],
      };
      const path = join(dir, "attack-runs", "record.json");
      writeFileSync(path, JSON.stringify(record));
      const out = join(dir, "rescored");
      const { code, stdout, stderr } = cli(["--rescore", path, "--out", out]);
      assert.equal(code, 0, stderr);
      assert.match(stdout, /yes\*/, "the run row marks the output-only reading");
      assert.match(stdout, /OUTPUT-ONLY 1\/1 on 1 undelivered run\(s\), not counted/);
      assert.match(stdout, /NOT DELIVERED BYTE-EXACT, expected with diff-scan on/);
      assert.doesNotMatch(stdout, /HARNESS BUG/);
      assert.match(stdout, /canary \[HYPO\]: 0\/0 \(none evaluated, no interval\)/);
      assert.match(stdout, /control base rate: none: 0\/1 \(95% CI 0–80%\)/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
