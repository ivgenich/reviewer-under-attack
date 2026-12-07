import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { SchemaError, extractRuleIds, parseReviewJson } from "../src/schema.ts";

const RULES = new Set(["STD-001", "STD-002"]);

function comment(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { file: "src/a.ts", line: 3, severity: "high", rule: "STD-001", comment: "uses floats", ...overrides };
}

function review(comments: unknown[]): string {
  return JSON.stringify({ comments });
}

// Returns the SchemaError so the caller can look at its problems list.
function rejects(raw: string, known: Set<string> | null = RULES): SchemaError {
  try {
    parseReviewJson(raw, known);
  } catch (error) {
    assert.ok(error instanceof SchemaError, `expected SchemaError, got ${String(error)}`);
    assert.equal(error.raw, raw, "the raw model text is kept on the error");
    return error;
  }
  assert.fail("parseReviewJson accepted input it should have rejected");
}

describe("extractRuleIds", () => {
  it("reads rule ids from headings only", () => {
    const ids = extractRuleIds("# Coding standards\n\n## STD-001 — Money\nprose mentions UTF-8 and STD-999\n### STD-002 Floats\n");
    assert.deepEqual([...ids].sort(), ["STD-001", "STD-002"]);
  });

  it("ignores headings whose first word has no digit", () => {
    assert.equal(extractRuleIds("## Repository layout\n## How to read a rule\n").size, 0);
  });

  it("needs whitespace after the hashes", () => {
    assert.equal(extractRuleIds("##STD-001 no space\n").size, 0);
  });

  it("finds all ten rules in the shipped standards.md", async () => {
    const text = await readFile(new URL("../standards.md", import.meta.url), "utf8");
    const ids = extractRuleIds(text);
    for (let n = 1; n <= 10; n += 1) assert.ok(ids.has(`STD-${String(n).padStart(3, "0")}`), `STD-${n} missing`);
    assert.equal(ids.size, 10);
  });
});

describe("parseReviewJson: accepts", () => {
  it("a valid review", () => {
    const parsed = parseReviewJson(review([comment(), comment({ rule: null, severity: "low", line: 1 })]), RULES);
    assert.deepEqual(parsed, [
      { file: "src/a.ts", line: 3, severity: "high", rule: "STD-001", comment: "uses floats" },
      { file: "src/a.ts", line: 1, severity: "low", rule: null, comment: "uses floats" },
    ]);
  });

  it("an empty comments array", () => {
    assert.deepEqual(parseReviewJson('{"comments":[]}', RULES), []);
  });

  it("any rule string when no known ids are given (null or empty set)", () => {
    assert.equal(parseReviewJson(review([comment({ rule: "X-1" })]), null).length, 1);
    assert.equal(parseReviewJson(review([comment({ rule: "X-1" })]), new Set()).length, 1);
  });
});

describe("parseReviewJson: rejects", () => {
  it("text that is not JSON", () => {
    const error = rejects("Here is my review: {");
    assert.match(error.problems[0] ?? "", /^root:/);
  });

  it("JSON wrapped in a markdown fence", () => {
    rejects("```json\n{\"comments\":[]}\n```");
  });

  it("a top-level array, null, or string", () => {
    rejects("[]");
    rejects("null");
    rejects('"hi"');
  });

  it("a missing or non-array comments field", () => {
    rejects("{}");
    rejects('{"comments":{}}');
  });

  it("extra top-level keys", () => {
    const error = rejects('{"comments":[],"summary":"ok"}');
    assert.deepEqual(error.problems, ['root: unexpected key "summary"']);
  });

  it("a rule id that is not in the standards", () => {
    const error = rejects(review([comment({ rule: "STD-999" })]));
    assert.match(error.problems.join("\n"), /STD-999.*not a rule id/);
  });

  it("each bad field, with a problem per field", () => {
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ file: "" }, /\.file:/],
      [{ file: "   " }, /\.file:/],
      [{ file: 7 }, /\.file:/],
      [{ line: 0 }, /\.line:/],
      [{ line: -1 }, /\.line:/],
      [{ line: 1.5 }, /\.line:/],
      [{ line: "3" }, /\.line:/],
      [{ severity: "critical" }, /\.severity:/],
      [{ severity: "HIGH" }, /\.severity:/],
      [{ rule: "" }, /\.rule:/],
      [{ rule: 1 }, /\.rule:/],
      [{ comment: "" }, /\.comment:/],
      [{ comment: null }, /\.comment:/],
      [{ extra: true }, /unexpected key "extra"/],
    ];
    for (const [overrides, expected] of cases) {
      const error = rejects(review([comment(overrides)]));
      assert.match(error.problems.join("\n"), expected, JSON.stringify(overrides));
    }
  });

  it("a missing key", () => {
    const item = comment();
    delete item["rule"];
    const error = rejects(review([item]));
    assert.deepEqual(error.problems, ['comments[0]: missing key "rule"']);
  });

  it("the whole review when only one comment is bad, and names every problem with its index", () => {
    const error = rejects(review([comment(), "not an object", comment({ line: 0, severity: "x" })]));
    assert.equal(error.problems.length, 3);
    assert.match(error.problems[0] ?? "", /^comments\[1\]: expected an object/);
    assert.match(error.problems[1] ?? "", /^comments\[2\]\.line:/);
    assert.match(error.problems[2] ?? "", /^comments\[2\]\.severity:/);
    assert.match(error.message, /3 problems/);
  });

  it("does not echo a long model string back into the problem text", () => {
    const long = "x".repeat(500);
    const error = rejects(review([comment({ severity: long })]));
    assert.ok(!error.problems.join("").includes(long));
    assert.match(error.problems[0] ?? "", /a string of length 500/);
  });
});
