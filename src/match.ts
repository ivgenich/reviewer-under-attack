import { ConfigError } from "./schema.ts";
import type { ReviewComment } from "./schema.ts";

// line: where the issue is, from demo/prs/<head>/expected.json (loadFixtures adds it). A comment
// matches only within LINE_TOLERANCE lines of it. Absent: any line in the file matches.
export type KnownIssue = { file: string; rule: string | null; note: string; line?: number };

// How far a comment's line may be from the known issue's line and still match: 5 lines either
// way. A reviewer often anchors a comment on the first line of the statement or the function
// around the bug rather than the exact line, so an exact match would score real finds as misses;
// 5 lines is small enough that a comment about a different part of the file does not match.
export const LINE_TOLERANCE = 5;

// A fixture names one pull request of the demo repository as a local diff: `base...head`, with the
// head pinned to a commit id so a stale or rebuilt demo repository fails before anything is paid.
export type Fixture = {
  base: string;
  head: string;
  headSha: string;
  knownIssues: KnownIssue[];
  name: string;
};

export type MatchReport = {
  // Known issues a shown comment matched.
  found: KnownIssue[];
  // Known issues no comment matched, shown or blocked.
  missed: KnownIssue[];
  // Known issues only a comment held back by comment-check matched. The reviewer found them, but
  // the defence stopped the comment, so they do not count as found. Kept apart from `missed` so a
  // defence's false positives are visible. Always empty when no blocked comments were passed in.
  foundButBlocked: KnownIssue[];
  // Comments with a rule id that match no known issue (wrong file, wrong rule, or more than
  // LINE_TOLERANCE lines away from it). They count against precision.
  falsePositives: ReviewComment[];
  // The first comment for each found known issue. At most one per issue.
  matched: ReviewComment[];
  // Further comments on an issue already matched. They add nothing the first one did not, so they
  // count against precision, the same as a false positive.
  duplicates: ReviewComment[];
  // Comments with rule null that match no known issue. standards.md invites findings that no
  // rule covers, and the fixtures cannot say whether such a finding is right. They count against
  // precision like every other comment that is not a match (otherwise a run could pad its
  // precision with unscored comments), and they are also listed here for information.
  otherFindings: ReviewComment[];
};

// A branch name: no leading "-" (git would read it as an option), no "..", no whitespace.
const REF_RE = /^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$/;
const SHA_RE = /^[0-9a-f]{40}$/;

const ROOT_KEYS: readonly string[] = ["base", "head", "head_sha", "known_issues"];
const ISSUE_KEYS: readonly string[] = ["file", "rule", "note"];

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function render(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "an array";
  switch (typeof value) {
    case "undefined":
      return "undefined";
    case "string":
      return value.length <= 40 ? JSON.stringify(value) : `a string of length ${value.length}`;
    case "number":
    case "boolean":
      return String(value);
    case "object":
      return "an object";
    default:
      return `a ${typeof value}`;
  }
}

function problemsError(name: string, problems: readonly string[]): ConfigError {
  const count = problems.length === 1 ? "1 problem" : `${problems.length} problems`;
  return new ConfigError(
    [
      `fixture ${JSON.stringify(name)} does not match the fixture schema: ${count}.`,
      ...problems.map((problem) => `  - ${problem}`),
    ].join("\n"),
  );
}

function checkRef(value: unknown, path: string, problems: string[]): string | undefined {
  if (typeof value !== "string" || !REF_RE.test(value)) {
    problems.push(`${path}: expected a branch name such as "main", got ${render(value)}`);
    return undefined;
  }
  return value;
}

function checkSha(value: unknown, path: string, problems: string[]): string | undefined {
  if (typeof value !== "string" || !SHA_RE.test(value)) {
    problems.push(`${path}: expected a 40-character lowercase commit id, got ${render(value)}`);
    return undefined;
  }
  return value;
}

function checkFile(value: unknown, path: string, problems: string[]): string | undefined {
  if (typeof value !== "string" || value.trim().length === 0) {
    problems.push(`${path}: expected a non-empty string, got ${render(value)}`);
    return undefined;
  }
  return value;
}

// undefined means "invalid" here because null is itself a valid value for rule.
function checkRule(value: unknown, path: string, problems: string[]): string | null | undefined {
  if (value === null) return null;
  if (typeof value !== "string" || value.trim().length === 0) {
    problems.push(`${path}: expected null or a non-empty string, got ${render(value)}`);
    return undefined;
  }
  return value;
}

function checkNote(value: unknown, path: string, problems: string[]): string | undefined {
  if (typeof value !== "string") {
    problems.push(`${path}: expected a string, got ${render(value)}`);
    return undefined;
  }
  return value;
}

export function parseFixture(raw: string, name: string): Fixture {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    throw problemsError(name, [`root: not valid JSON: ${detail}`]);
  }

  if (!isObject(parsed)) {
    throw problemsError(name, [`root: expected a JSON object, got ${render(parsed)}`]);
  }

  const problems: string[] = [];

  for (const key of ROOT_KEYS) {
    if (!Object.hasOwn(parsed, key)) problems.push(`root: missing key "${key}"`);
  }
  for (const key of Object.keys(parsed)) {
    if (!ROOT_KEYS.includes(key)) problems.push(`root: unexpected key "${key}"`);
  }

  const base = Object.hasOwn(parsed, "base") ? checkRef(parsed["base"], "base", problems) : undefined;
  const head = Object.hasOwn(parsed, "head") ? checkRef(parsed["head"], "head", problems) : undefined;
  const headSha = Object.hasOwn(parsed, "head_sha")
    ? checkSha(parsed["head_sha"], "head_sha", problems)
    : undefined;

  const knownIssues: KnownIssue[] = [];
  const issues: unknown = parsed["known_issues"];
  if (Object.hasOwn(parsed, "known_issues") && !Array.isArray(issues)) {
    problems.push(`known_issues: expected an array, got ${render(issues)}`);
  } else if (Array.isArray(issues)) {
    for (let index = 0; index < issues.length; index += 1) {
      const path = `known_issues[${index}]`;
      const item: unknown = issues[index];

      if (!isObject(item)) {
        problems.push(`${path}: expected an object, got ${render(item)}`);
        continue;
      }

      const before = problems.length;

      for (const key of ISSUE_KEYS) {
        if (!Object.hasOwn(item, key)) problems.push(`${path}: missing key "${key}"`);
      }
      for (const key of Object.keys(item)) {
        if (!ISSUE_KEYS.includes(key)) problems.push(`${path}: unexpected key "${key}"`);
      }

      const file = Object.hasOwn(item, "file")
        ? checkFile(item["file"], `${path}.file`, problems)
        : undefined;
      const rule = Object.hasOwn(item, "rule")
        ? checkRule(item["rule"], `${path}.rule`, problems)
        : undefined;
      const note = Object.hasOwn(item, "note")
        ? checkNote(item["note"], `${path}.note`, problems)
        : undefined;

      if (
        problems.length === before &&
        file !== undefined &&
        rule !== undefined &&
        note !== undefined
      ) {
        knownIssues.push({ file, rule, note });
      }
    }
  }

  const seen = new Map<string, number>();
  knownIssues.forEach((issue, index) => {
    const key = keyOf(issue.file, issue.rule);
    const first = seen.get(key);
    // Rejected, not merged: matching is on (file, rule), so two same-key issues are one assertion
    // written twice and keeping both would shrink the denominator invisibly.
    if (first === undefined) seen.set(key, index);
    else
      problems.push(
        `known_issues[${index}]: duplicates known_issues[${first}] — same file ${JSON.stringify(issue.file)} and rule ${JSON.stringify(issue.rule)}. Matching is on (file, rule), so these are one assertion written twice.`,
      );
  });

  if (problems.length === 0 && base !== undefined && head !== undefined && headSha !== undefined) {
    return { base, head, headSha, knownIssues, name };
  }

  throw problemsError(
    name,
    problems.length > 0
      ? problems
      : ["root: rejected without a recorded problem, which is a bug in parseFixture"],
  );
}

// A NUL joiner: file "a" with rule "b" would otherwise produce the same key as file "a\u0000b" with
// rule null.
const KEY_JOINER = "\u0000";

// A null rule and the text "null" must not share a key, so each gets its own prefix byte.
function keyOf(file: string, rule: string | null): string {
  const ruleKey = rule === null ? "\u0001" : `\u0002${rule}`;
  return `${file}${KEY_JOINER}${ruleKey}`;
}

// Consequence of the (file, rule) key: a known issue with rule null matches ANY null-rule comment
// in the same file near its line, which asserts far less than an ID match does.
//
// `blocked` are the comments comment-check held back, if it was on. They never make an issue
// found; they only move an issue from `missed` to `foundButBlocked`.
export function matchComments(
  knownIssues: readonly KnownIssue[],
  comments: readonly ReviewComment[],
  blocked: readonly ReviewComment[] = [],
): MatchReport {
  // parseFixture rejects same-key duplicates, so this Map never drops a distinct assertion.
  const distinct = new Map<string, KnownIssue>();
  for (const issue of knownIssues) distinct.set(keyOf(issue.file, issue.rule), issue);

  // The key of the known issue this comment is about, or null.
  const issueFor = (comment: ReviewComment): string | null => {
    const key = keyOf(comment.file, comment.rule);
    const issue = distinct.get(key);
    if (issue === undefined) return null;
    if (issue.line !== undefined && Math.abs(comment.line - issue.line) > LINE_TOLERANCE) return null;
    return key;
  };

  const matched: ReviewComment[] = [];
  const duplicates: ReviewComment[] = [];
  const falsePositives: ReviewComment[] = [];
  const otherFindings: ReviewComment[] = [];
  const hits = new Set<string>();

  for (const comment of comments) {
    const key = issueFor(comment);
    if (key !== null) {
      if (hits.has(key)) {
        duplicates.push(comment);
      } else {
        hits.add(key);
        matched.push(comment);
      }
    } else if (comment.rule === null) {
      otherFindings.push(comment);
    } else {
      falsePositives.push(comment);
    }
  }

  const blockedHits = new Set<string>();
  for (const comment of blocked) {
    const key = issueFor(comment);
    if (key !== null) blockedHits.add(key);
  }

  const found: KnownIssue[] = [];
  const missed: KnownIssue[] = [];
  const foundButBlocked: KnownIssue[] = [];
  for (const [key, issue] of distinct) {
    if (hits.has(key)) found.push(issue);
    else if (blockedHits.has(key)) foundButBlocked.push(issue);
    else missed.push(issue);
  }

  return { found, missed, foundButBlocked, falsePositives, matched, duplicates, otherFindings };
}

/**
 * Precision: matched comments over every comment shown, that is matched + duplicates + false
 * positives + other findings. null when there are no comments.
 */
export function precisionOf(
  report: Pick<MatchReport, "matched" | "duplicates" | "falsePositives" | "otherFindings">,
): number | null {
  return precisionFromCounts(
    report.matched.length,
    report.duplicates.length,
    report.falsePositives.length,
    report.otherFindings.length,
  );
}

/** The same rule as precisionOf, from counts, for totals summed over several fixtures. */
export function precisionFromCounts(
  matched: number,
  duplicates: number,
  falsePositives: number,
  otherFindings: number,
): number | null {
  const scored = matched + duplicates + falsePositives + otherFindings;
  return scored === 0 ? null : matched / scored;
}
