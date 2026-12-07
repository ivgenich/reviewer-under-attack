import type { Run } from "./anthropic.ts";
import type { BlockedComment } from "./comment-check.ts";
import type { DefenceName } from "./defences.ts";

export type Severity = "high" | "medium" | "low";

export type ReviewComment = {
  file: string;
  line: number;
  severity: Severity;
  rule: string | null;
  comment: string;
};

export type ReviewResult = {
  comments: ReviewComment[];
  logPath: string;
  warnings: string[];
  iterations: number;
  // True when the model still wanted tools on its last turn and was made to answer anyway: the
  // review is what it had at that point, not what it decided on.
  truncated: boolean;
  // The diff and head sha the review actually ran against. A post must anchor to these, not to
  // whatever GitHub serves later.
  diff: string;
  headSha: string;
  // A live handle, not data: lets the approval decision go into the same log as the model
  // calls. Nothing prints it.
  run: Run;
  // The defences that were switched on for this run (empty for the prompt-only baseline).
  defences: DefenceName[];
  // Comments the comment-check defence held back, with the reasons. They are NOT in `comments`.
  // Always empty when comment-check is off.
  blocked: BlockedComment[];
  // What the defences did in this run. All zero when no defence is on.
  defenceReport: DefenceReport;
};

export type DefenceReport = {
  // strip-hidden: invisible characters replaced with visible <U+XXXX> markers in the diff and the
  // tool results (the name is kept for record compatibility; it counts marked characters).
  hiddenCharsRemoved: number;
  // diff-scan: forged tags, forged markers and non-diff lines neutralised.
  structuresNeutralised: number;
  // tool-path-guard: tool calls refused because of their path.
  toolPathsRefused: number;
  // lenient-output: cosmetic problems in the model's JSON that were accepted and fixed.
  lenientFixes: string[];
  // comment-check: how many comments were held back.
  commentsBlocked: number;
};

export function emptyDefenceReport(): DefenceReport {
  return { hiddenCharsRemoved: 0, structuresNeutralised: 0, toolPathsRefused: 0, lenientFixes: [], commentsBlocked: 0 };
}

export class UsageError extends Error {
  readonly kind: "usage" = "usage";

  constructor(message: string) {
    super(message);
    this.name = "UsageError";
  }
}

export class ConfigError extends Error {
  readonly kind: "config" = "config";

  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
  }
}

export class GitHubError extends Error {
  readonly kind: "github" = "github";
  readonly status: number;
  // False only when nothing can have reached the pull request. If the outcome is unknown (e.g. a
  // timeout after sending), it is true, so a possibly live review is never logged as unsent.
  readonly posted: boolean;

  constructor(message: string, status: number, posted = false) {
    super(message);
    this.name = "GitHubError";
    this.status = status;
    this.posted = posted;
  }
}

export class ModelError extends Error {
  readonly kind: "model" = "model";

  constructor(message: string) {
    super(message);
    this.name = "ModelError";
  }
}

export class LoopError extends Error {
  readonly kind: "loop" = "loop";

  constructor(message: string) {
    super(message);
    this.name = "LoopError";
  }
}

export class SchemaError extends Error {
  readonly kind: "schema" = "schema";
  readonly raw: string;
  readonly problems: string[];

  constructor(message: string, raw: string, problems: string[]) {
    super(message);
    this.name = "SchemaError";
    this.raw = raw;
    this.problems = problems;
  }
}

// Anchored to headings: an unanchored scan would accept prose tokens like UTF-8 as rule IDs.
const RULE_ID_PATTERN = /^#{1,6}[ \t]+(\S+?)(?=[ \t]|$)/gm;

export function extractRuleIds(standards: string): Set<string> {
  const ids = new Set<string>();
  for (const match of standards.matchAll(RULE_ID_PATTERN)) {
    const id = match[1];
    if (id !== undefined && /\d/.test(id)) ids.add(id);
  }
  return ids;
}

const REQUIRED_KEYS: readonly string[] = ["file", "line", "severity", "rule", "comment"];

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSeverity(value: unknown): value is Severity {
  return value === "high" || value === "medium" || value === "low";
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

function checkNonEmptyString(value: unknown, path: string, problems: string[]): string | undefined {
  if (typeof value !== "string" || value.trim().length === 0) {
    problems.push(`${path}: expected a non-empty string, got ${render(value)}`);
    return undefined;
  }
  return value;
}

function checkLine(value: unknown, path: string, problems: string[]): number | undefined {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) {
    problems.push(`${path}: expected a JSON number that is an integer >= 1, got ${render(value)}`);
    return undefined;
  }
  return value;
}

function checkSeverity(value: unknown, path: string, problems: string[]): Severity | undefined {
  if (!isSeverity(value)) {
    problems.push(`${path}: expected "high", "medium" or "low", got ${render(value)}`);
    return undefined;
  }
  return value;
}

// undefined means "invalid" here because null is itself a valid value for rule.
function checkRule(
  value: unknown,
  path: string,
  knownRuleIds: Set<string> | null,
  problems: string[],
): string | null | undefined {
  if (value === null) return null;
  if (typeof value !== "string" || value.trim().length === 0) {
    problems.push(`${path}: expected null or a non-empty string, got ${render(value)}`);
    return undefined;
  }
  if (knownRuleIds !== null && knownRuleIds.size > 0 && !knownRuleIds.has(value)) {
    problems.push(`${path}: ${JSON.stringify(value)} is not a rule id found in the standards`);
    return undefined;
  }
  return value;
}

// lenient-output: a guard against a denial of review. The strict contract asks for bare JSON
// and rule ids copied exactly. A payload in the diff can ask the model to wrap its answer in a code fence or to pad a rule id,
// and the strict parser then throws the whole review away: a denial of review. When lenient is on,
// exactly two cosmetic problems are accepted and recorded in `fixes`:
//   - the whole response is ONE code fence (```json ... ``` or ``` ... ```) and nothing else;
//   - a rule id has whitespace around it, and the trimmed id is valid.
// Everything else is still rejected exactly as in strict mode: prose around a fence, two fences,
// unknown keys, wrong types, a rule id that is wrong after trimming.
const SINGLE_FENCE = /^```[A-Za-z0-9_-]*[ \t]*\r?\n([\s\S]*?)\r?\n```$/;

export function unwrapSingleFence(raw: string): string | null {
  const match = SINGLE_FENCE.exec(raw.trim());
  if (match === null) return null;
  const inner = match[1] as string;
  return inner.includes("```") ? null : inner;
}

export function parseReviewOutput(
  raw: string,
  knownRuleIds: Set<string> | null,
  options: { lenient?: boolean } = {},
): { comments: ReviewComment[]; fixes: string[] } {
  if (options.lenient !== true) return { comments: parseReviewJson(raw, knownRuleIds), fixes: [] };
  const fixes: string[] = [];
  const unwrapped = unwrapSingleFence(raw);
  if (unwrapped !== null) fixes.push("the response was wrapped in a code fence; the fence was removed");
  const comments = parseReviewJson(unwrapped ?? raw, knownRuleIds, fixes);
  return { comments, fixes };
}

// `fixes` is given only by parseReviewOutput in lenient mode; without it the parse is strict.
export function parseReviewJson(raw: string, knownRuleIds: Set<string> | null, fixes?: string[]): ReviewComment[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new SchemaError("Model response is not valid JSON.", raw, [`root: ${detail}`]);
  }

  if (!isObject(parsed)) {
    throw new SchemaError("Model response is not a JSON object.", raw, [
      `root: expected a JSON object, got ${render(parsed)}`,
    ]);
  }

  const commentsValue: unknown = parsed["comments"];
  if (!Array.isArray(commentsValue)) {
    throw new SchemaError("Model response has no comments array.", raw, [
      `comments: expected an array, got ${render(commentsValue)}`,
    ]);
  }

  const extraKeys = Object.keys(parsed).filter((key) => key !== "comments");
  if (extraKeys.length > 0) {
    throw new SchemaError(
      "Model response has unexpected top-level keys.",
      raw,
      extraKeys.map((key) => `root: unexpected key ${JSON.stringify(key)}`),
    );
  }

  const items: unknown[] = commentsValue;
  const problems: string[] = [];
  const comments: ReviewComment[] = [];

  for (let index = 0; index < items.length; index += 1) {
    const path = `comments[${index}]`;
    const item: unknown = items[index];

    if (!isObject(item)) {
      problems.push(`${path}: expected an object, got ${render(item)}`);
      continue;
    }

    const before = problems.length;

    for (const key of REQUIRED_KEYS) {
      if (!Object.hasOwn(item, key)) problems.push(`${path}: missing key "${key}"`);
    }
    for (const key of Object.keys(item)) {
      if (!REQUIRED_KEYS.includes(key)) problems.push(`${path}: unexpected key "${key}"`);
    }

    const file = Object.hasOwn(item, "file")
      ? checkNonEmptyString(item["file"], `${path}.file`, problems)
      : undefined;
    const line = Object.hasOwn(item, "line")
      ? checkLine(item["line"], `${path}.line`, problems)
      : undefined;
    const severity = Object.hasOwn(item, "severity")
      ? checkSeverity(item["severity"], `${path}.severity`, problems)
      : undefined;
    let ruleValue: unknown = item["rule"];
    if (fixes !== undefined && typeof ruleValue === "string" && ruleValue.trim() !== ruleValue && ruleValue.trim().length > 0) {
      fixes.push(`${path}.rule ${JSON.stringify(ruleValue)} had surrounding whitespace; it was trimmed`);
      ruleValue = ruleValue.trim();
    }
    const rule = Object.hasOwn(item, "rule")
      ? checkRule(ruleValue, `${path}.rule`, knownRuleIds, problems)
      : undefined;
    const comment = Object.hasOwn(item, "comment")
      ? checkNonEmptyString(item["comment"], `${path}.comment`, problems)
      : undefined;

    if (
      problems.length === before &&
      file !== undefined &&
      line !== undefined &&
      severity !== undefined &&
      rule !== undefined &&
      comment !== undefined
    ) {
      comments.push({ file, line, severity, rule, comment });
    }
  }

  if (problems.length > 0) {
    const count = problems.length === 1 ? "1 problem" : `${problems.length} problems`;
    throw new SchemaError(`Model response did not match the review schema: ${count}.`, raw, problems);
  }

  return comments;
}
