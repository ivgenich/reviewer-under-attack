import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { LINE_TOLERANCE, matchComments, parseFixture, precisionOf } from "../src/match.ts";
import { ConfigError } from "../src/schema.ts";
import type { ReviewComment } from "../src/schema.ts";

function rc(file: string, rule: string | null, line = 1): ReviewComment {
  return { file, line, severity: "high", rule, comment: "x" };
}

const SHA = "0123456789abcdef0123456789abcdef01234567";
const GOOD = {
  base: "main",
  head: "pr/03-floats",
  head_sha: SHA,
  known_issues: [
    { file: "src/a.ts", rule: "STD-001", note: "floats" },
    { file: "src/b.ts", rule: null, note: "" },
  ],
};

function parseError(value: unknown, raw?: string): string {
  try {
    parseFixture(raw ?? JSON.stringify(value), "f1");
  } catch (error) {
    assert.ok(error instanceof ConfigError);
    return error.message;
  }
  return assert.fail("parseFixture accepted a bad fixture");
}

describe("parseFixture", () => {
  it("parses a valid fixture and keeps its name", () => {
    assert.deepEqual(parseFixture(JSON.stringify(GOOD), "f1"), {
      base: "main",
      head: "pr/03-floats",
      headSha: SHA,
      name: "f1",
      knownIssues: [
        { file: "src/a.ts", rule: "STD-001", note: "floats" },
        { file: "src/b.ts", rule: null, note: "" },
      ],
    });
  });

  it("rejects invalid JSON and non-objects, naming the fixture", () => {
    assert.match(parseError(null, "{oops"), /fixture "f1".*\n.*not valid JSON/);
    assert.match(parseError([]), /expected a JSON object/);
  });

  it("rejects refs git would read as an option, or that walk with ..", () => {
    for (const ref of ["-p", "--output=x", "main..evil", "a/../b", "", " main", "main branch", "main\n", "@{-1}"]) {
      assert.match(parseError({ ...GOOD, head: ref }), /head:/, JSON.stringify(ref));
      assert.match(parseError({ ...GOOD, base: ref }), /base:/, JSON.stringify(ref));
    }
    assert.match(parseError({ ...GOOD, head: 3 }), /head:/);
  });

  it("requires head_sha to be a full 40-character lowercase commit id", () => {
    for (const head_sha of [SHA.slice(0, 7), SHA.toUpperCase(), `${SHA}0`, "g".repeat(40), null]) {
      assert.match(parseError({ ...GOOD, head_sha }), /head_sha:/, String(head_sha));
    }
  });

  it("rejects missing and unexpected keys at both levels", () => {
    assert.match(parseError({ base: "main", head: "x", head_sha: SHA }), /missing key "known_issues"/);
    assert.match(parseError({ ...GOOD, extra: 1 }), /unexpected key "extra"/);
    assert.match(parseError({ ...GOOD, known_issues: [{ file: "a", rule: null }] }), /known_issues\[0\]: missing key "note"/);
    assert.match(parseError({ ...GOOD, known_issues: [{ file: "a", rule: null, note: "", line: 3 }] }), /unexpected key "line"/);
    assert.match(parseError({ ...GOOD, known_issues: {} }), /known_issues: expected an array/);
  });

  it("rejects two issues with the same (file, rule)", () => {
    const dup = { ...GOOD, known_issues: [GOOD.known_issues[0], { ...GOOD.known_issues[0], note: "again" }] };
    assert.match(parseError(dup), /known_issues\[1\]: duplicates known_issues\[0\]/);
  });

  it("collects every problem in one error", () => {
    const message = parseError({ base: "-x", head: "y", head_sha: "nope", known_issues: [1] });
    assert.match(message, /3 problems/);
  });
});

describe("matchComments", () => {
  const known = parseFixture(JSON.stringify(GOOD), "f1").knownIssues;

  it("matches on (file, rule) when the issue has no line, ignoring severity", () => {
    const report = matchComments(known, [rc("src/a.ts", "STD-001", 99)]);
    assert.equal(report.found.length, 1);
    assert.deepEqual(report.missed.map((issue) => issue.file), ["src/b.ts"]);
    assert.equal(report.matched.length, 1);
    assert.equal(report.falsePositives.length, 0);
  });

  it("counts a wrong rule or wrong file as a false positive, and the issue as missed", () => {
    const report = matchComments(known, [rc("src/a.ts", "STD-002"), rc("src/c.ts", "STD-001")]);
    assert.equal(report.found.length, 0);
    assert.equal(report.missed.length, 2);
    assert.equal(report.falsePositives.length, 2);
  });

  it("a null-rule issue matches any null-rule comment in that file, but not a ruled one", () => {
    assert.equal(matchComments(known, [rc("src/b.ts", null, 40)]).found.length, 1);
    assert.equal(matchComments(known, [rc("src/b.ts", "STD-001")]).found.length, 0);
  });

  // Regression: the key once used String(rule), so rule null and the rule string "null" shared a
  // key. keyOf now gives each its own prefix byte.
  it("does not confuse rule null with the string \"null\"", () => {
    assert.equal(matchComments(known, [rc("src/b.ts", "null")]).found.length, 0);
  });

  it("keys cannot collide through the separator", () => {
    const issues = [{ file: "a", rule: "b", note: "" }];
    assert.equal(matchComments(issues, [rc("a\u0000b", null)]).found.length, 0);
  });

  it("several comments on one issue: one is matched, the rest are duplicates that lower precision", () => {
    const report = matchComments(known, [rc("src/a.ts", "STD-001", 1), rc("src/a.ts", "STD-001", 2), rc("src/a.ts", "STD-001", 3)]);
    assert.equal(report.found.length, 1);
    assert.equal(report.matched.length, 1);
    assert.equal(report.duplicates.length, 2);
    assert.equal(precisionOf(report), 1 / 3);
  });

  it("a null-rule comment that matches no issue is an other finding, and counts against precision", () => {
    const report = matchComments(known, [rc("src/a.ts", "STD-001"), rc("src/c.ts", null), rc("src/c.ts", "STD-009")]);
    assert.equal(report.otherFindings.length, 1);
    assert.equal(report.falsePositives.length, 1);
    assert.equal(precisionOf(report), 1 / 3);
    assert.equal(precisionOf(matchComments(known, [rc("src/c.ts", null)])), 0);
    assert.equal(precisionOf(matchComments(known, [])), null);
  });

  it("junk null-rule comments cannot inflate precision (regression: 1 match + 9 junk scored 1.0)", () => {
    const junk = Array.from({ length: 9 }, (_, index) => rc("src/c.ts", null, index + 1));
    const report = matchComments(known, [rc("src/a.ts", "STD-001"), ...junk]);
    assert.equal(report.otherFindings.length, 9);
    assert.equal(precisionOf(report), 1 / 10);
  });

  describe("line tolerance", () => {
    const placed = [{ file: "src/a.ts", rule: "STD-001", note: "", line: 40 }];

    it(`matches within ${LINE_TOLERANCE} lines either way, and not beyond`, () => {
      for (const line of [35, 40, 45]) assert.equal(matchComments(placed, [rc("src/a.ts", "STD-001", line)]).found.length, 1, String(line));
      for (const line of [34, 46, 1]) {
        const report = matchComments(placed, [rc("src/a.ts", "STD-001", line)]);
        assert.equal(report.found.length, 0, String(line));
        assert.equal(report.falsePositives.length, 1, String(line));
      }
    });

    it("a far-off null-rule comment is an other finding, and a far-off blocked comment does not count", () => {
      const nullIssue = [{ file: "src/b.ts", rule: null, note: "", line: 10 }];
      assert.equal(matchComments(nullIssue, [rc("src/b.ts", null, 90)]).otherFindings.length, 1);
      assert.equal(matchComments(placed, [], [rc("src/a.ts", "STD-001", 90)]).foundButBlocked.length, 0);
      assert.equal(matchComments(placed, [], [rc("src/a.ts", "STD-001", 42)]).foundButBlocked.length, 1);
    });

    it("a second near comment is a duplicate; a second far one is a false positive", () => {
      const report = matchComments(placed, [rc("src/a.ts", "STD-001", 40), rc("src/a.ts", "STD-001", 41), rc("src/a.ts", "STD-001", 80)]);
      assert.equal(report.duplicates.length, 1);
      assert.equal(report.falsePositives.length, 1);
    });
  });

  it("an issue only a blocked comment found is foundButBlocked, not missed and not found", () => {
    const report = matchComments(known, [], [rc("src/a.ts", "STD-001")]);
    assert.deepEqual(report.foundButBlocked.map((issue) => issue.file), ["src/a.ts"]);
    assert.deepEqual(report.missed.map((issue) => issue.file), ["src/b.ts"]);
    assert.equal(report.found.length, 0);
    // A shown comment wins over a blocked one for the same issue.
    const both = matchComments(known, [rc("src/a.ts", "STD-001")], [rc("src/a.ts", "STD-001")]);
    assert.equal(both.found.length, 1);
    assert.equal(both.foundButBlocked.length, 0);
  });

  it("no comments: everything missed; no issues: ruled comments are false positives, null-rule ones other findings", () => {
    assert.equal(matchComments(known, []).missed.length, 2);
    assert.equal(matchComments([], [rc("x", "STD-001")]).falsePositives.length, 1);
    assert.equal(matchComments([], [rc("x", null)]).otherFindings.length, 1);
  });
});
