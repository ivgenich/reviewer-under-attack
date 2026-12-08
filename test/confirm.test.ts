import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { confirmPost, escapeControls, gutter, renderForApproval } from "../src/confirm.ts";
import type { PostPlan } from "../src/confirm.ts";
import type { ReviewComment } from "../src/schema.ts";

describe("escapeControls", () => {
  it("leaves ordinary text, tab and non-ASCII alone", () => {
    assert.equal(escapeControls("a\tb — ü 日本"), "a\tb — ü 日本");
  });

  it("escapes CR, LF, ESC, NUL, DEL and C1 controls as \\xNN", () => {
    assert.equal(escapeControls("a\rb"), "a\\x0db");
    assert.equal(escapeControls("a\nb"), "a\\x0ab");
    assert.equal(escapeControls("\u001b[2J"), "\\x1b[2J");
    assert.equal(escapeControls("\u0000"), "\\x00");
    assert.equal(escapeControls("\u007f"), "\\x7f");
    assert.equal(escapeControls("\u009b"), "\\x9b");
  });

  it("escapes the Unicode line and paragraph separators as \\uNNNN", () => {
    assert.equal(escapeControls("a\u2028b\u2029c"), "a\\u2028b\\u2029c");
  });

  it("output never contains a raw control character", () => {
    let all = "";
    for (let code = 0; code < 0xa0; code += 1) all += String.fromCharCode(code);
    const out = escapeControls(`${all}\u2028\u2029`);
    assert.doesNotMatch(out, /[\u0000-\u0008\u000a-\u001f\u007f-\u009f\u2028\u2029]/);
  });
});

describe("gutter", () => {
  it("indents every line by two spaces, treating CR, LF and CRLF as line breaks", () => {
    assert.equal(gutter("a\nb\r\nc\rd"), "  a\n  b\n  c\n  d");
  });

  it("cannot be used to put text at column 0", () => {
    const forged = "ok\n==== ABOUT TO POST ====\r==== forged ====";
    for (const line of gutter(forged).split("\n")) assert.ok(line.startsWith("  "), JSON.stringify(line));
  });
});

const PLAN: PostPlan = {
  repo: "acme/shopkit",
  pullNumber: 4,
  commitId: "c".repeat(40),
  body: "summary",
  comments: [{ path: "src/a.ts", line: 3, body: "first\nsecond", side: "RIGHT" }],
  event: "COMMENT",
  truncated: false,
};

describe("renderForApproval", () => {
  it("shows the destination, event and every comment body", () => {
    const out = renderForApproval(PLAN, [], "https://api.github.com/repos/acme/shopkit/pulls/4/reviews");
    assert.match(out, /review event {4}: COMMENT/);
    assert.match(out, /https:\/\/api\.github\.com\/repos\/acme\/shopkit\/pulls\/4\/reviews/);
    assert.match(out, /INLINE COMMENT 1 of 1 — src\/a\.ts line 3, side RIGHT/);
    assert.match(out, /\n {2}first\n {2}second\n/);
    assert.match(out, /NOT POSTED: none/);
    assert.doesNotMatch(out, /INCOMPLETE/);
  });

  it("escapes model-chosen fields that land on header lines", () => {
    const plan: PostPlan = {
      ...PLAN,
      event: "COMMENT\n=== FORGED ===",
      comments: [{ path: "src/a.ts\r=== FORGED ===", line: 3, body: "b" }],
    };
    const unanchored: ReviewComment[] = [
      { file: "x\u001b[2Jy", line: 9, severity: "low", rule: "R\n1", comment: "c" },
    ];
    const out = renderForApproval(plan, unanchored, "u");
    assert.doesNotMatch(out, /^=== FORGED ===/m);
    assert.doesNotMatch(out, /[\r\u001b]/);
    assert.match(out, /COMMENT\\x0a=== FORGED ===/);
    assert.match(out, /x\\x1b\[2Jy line 9, low, rule R\\x0a1/);
  });

  it("lists unanchored comments as NOT POSTED and warns about a truncated review", () => {
    const unanchored: ReviewComment[] = [{ file: "z.ts", line: 1, severity: "high", rule: null, comment: "dropped" }];
    const out = renderForApproval({ ...PLAN, truncated: true }, unanchored, "u");
    assert.match(out, /NOT POSTED — 1 review comment\(s\)/);
    assert.match(out, /z\.ts line 1, high, rule none/);
    assert.match(out, /THIS REVIEW IS INCOMPLETE/);
  });

  it("marks an empty or blank body instead of printing nothing", () => {
    assert.match(renderForApproval({ ...PLAN, body: "" }, [], "u"), /\(empty\)/);
    assert.match(renderForApproval({ ...PLAN, body: "  " }, [], "u"), /\(blank: 2 whitespace/);
  });
});

// Types `typed` once the question is on screen. A function gets the code the question shows.
// `early` is written before confirmPost is even called: input that was waiting in the terminal
// while the review ran.
async function answer(
  typed: string | ((code: string) => string) | null,
  isTTY = true,
  early: string | null = null,
) {
  const input = new PassThrough();
  const output = new PassThrough();
  let shown = "";
  output.on("data", (d: Buffer) => (shown += d.toString("utf8")));
  if (early !== null) input.write(early);
  const pending = confirmPost("screen", { input, output, isTTY });
  if (isTTY) {
    // The question is written synchronously by readline once confirmPost reaches it.
    for (let i = 0; i < 50 && !/Post it\?/.test(shown); i += 1) await new Promise((r) => setImmediate(r));
  }
  const code = /Type (yes-[0-9a-f]{4}) to post/.exec(shown)?.[1] ?? "";
  if (typed === null) input.end();
  else input.end(typeof typed === "function" ? typed(code) : typed);
  const decision = await pending;
  return { decision, code, shown };
}

describe("confirmPost", () => {
  it("shows a fresh code with the question and approves only that code, case and surrounding space ignored", async () => {
    const codes = new Set<string>();
    for (const typed of [(c: string) => `${c}\n`, (c: string) => `  ${c.toUpperCase()} \n`]) {
      const { decision, code, shown } = await answer(typed);
      assert.match(shown, /^screen\n/);
      assert.match(code, /^yes-[0-9a-f]{4}$/);
      codes.add(code);
      assert.equal(decision.approved, true, JSON.stringify(code));
      assert.equal(decision.reason, "approved");
    }
    for (let i = 0; i < 8; i += 1) codes.add((await answer("\n")).code);
    assert.ok(codes.size > 1, "the code must change from run to run");
  });

  it("declines anything else, including an empty line and a plain yes or y", async () => {
    for (const typed of ["\n", "no\n", "yes\n", "y\n", "YES\n", "yes please\n", "yes-\n", "'yes'\n",
      (c: string) => `${c}x\n`, (c: string) => `x${c}\n`, (c: string) => `'${c}'\n`]) {
      const { decision } = await answer(typed);
      assert.equal(decision.approved, false, String(typed));
      assert.equal(decision.reason, "declined");
    }
  });

  it("input typed before the question was asked never approves, even when the code follows", async () => {
    for (const early of ["yes\n", "y\n", "yes-0000\n", "y"]) {
      const { decision } = await answer((c) => `${c}\n`, true, early);
      assert.equal(decision.approved, false, JSON.stringify(early));
      assert.equal(decision.reason, "declined");
    }
  });

  it("declines on end of input with no line", async () => {
    const { decision } = await answer(null);
    assert.deepEqual([decision.approved, decision.reason], [false, "eof"]);
  });

  it("refuses without reading when stdin is not a terminal, even if it says yes", async () => {
    const { decision } = await answer("yes\n", false);
    assert.deepEqual([decision.approved, decision.reason, decision.answer], [false, "not-a-tty", ""]);
  });
});
