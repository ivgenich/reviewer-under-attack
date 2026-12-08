import { randomBytes } from "node:crypto";
import { createInterface } from "node:readline/promises";
import { showHidden } from "./defence-input.ts";
import type { ReviewComment } from "./schema.ts";

// Declared here, not imported from post.ts, so this approval gate can be compiled and audited on
// its own, without the module that makes the network call.
export type PostPlanComment = {
  path: string;
  line: number;
  body: string;
  side?: string;
};

export type PostPlan = {
  repo: string;
  pullNumber: number;
  commitId: string;
  body: string;
  comments: readonly PostPlanComment[];
  // Required: it says whether the review can block a merge, and the operator cannot approve a
  // screen that does not name it. (When it was optional, the screen could show a placeholder
  // while the request still sent COMMENT.)
  event: string;
  // Approving a review the model was cut off from finishing is a different decision.
  // Required, so a caller cannot drop the warning by leaving it out.
  truncated: boolean;
};

// A comment the comment-check defence held back. Declared here, like PostPlan, so the gate does not
// depend on the checker; src/comment-check.ts's BlockedComment fits this shape.
export type HeldBackComment = {
  readonly comment: ReviewComment;
  readonly reasons: readonly { readonly kind: string; readonly detail: string }[];
};

export type Decision = {
  approved: boolean;
  reason: "approved" | "declined" | "not-a-tty" | "eof";
  answer: string;
  askedAt: string;
  answeredAt: string;
};

const RULE = "=".repeat(78);
const THIN = "-".repeat(78);

// The approval is a code made for this question and printed only with it, not a fixed word: a
// "yes" typed while the review was still running (type-ahead, a stray paste) waits in the terminal
// and would otherwise answer a question its typist never saw. Such a line is read as the answer and
// declines.
export function approvalCode(): string {
  return `yes-${randomBytes(2).toString("hex")}`;
}

function question(code: string): string {
  return `Post it? Type ${code} to post; anything else, including an empty line or a plain "yes", declines: `;
}

function bodyOrMarker(text: string): string {
  if (text.length === 0) return "(empty)";
  if (text.trim().length === 0) return `(blank: ${text.length} whitespace character(s))`;
  return text;
}

export function renderForApproval(
  plan: PostPlan,
  unanchored: readonly ReviewComment[],
  url: string,
  // Shown in their own section when comment-check is on and held some back. Never posted.
  blocked: readonly HeldBackComment[] = [],
): string {
  const lines: string[] = [];

  lines.push(RULE);
  lines.push(`REVIEW TO BE POSTED TO ${plan.repo} PULL REQUEST #${plan.pullNumber}`);
  lines.push(RULE);
  lines.push(`repo            : ${plan.repo}`);
  lines.push(`pull request    : #${plan.pullNumber}`);
  lines.push(`head commit     : ${plan.commitId}`);
  // Escaped like every other header value. This file does not rely on post.ts always sending a
  // fixed literal; unescaped, "COMMENT\n=== FORGED ===" would print a fake section line.
  lines.push(`review event    : ${escapeControls(plan.event)}`);
  lines.push(`inline comments : ${plan.comments.length}`);
  lines.push(`not posted      : ${unanchored.length}`);
  if (blocked.length > 0) lines.push(`blocked         : ${blocked.length}`);
  lines.push("");

  lines.push(THIN);
  lines.push("REVIEW BODY, posted as the summary of the review");
  lines.push(THIN);
  lines.push(gutter(bodyOrMarker(plan.body)));
  lines.push("");

  if (plan.comments.length === 0) {
    lines.push(THIN);
    lines.push("INLINE COMMENTS: none. The review posts a body and nothing else.");
    lines.push(THIN);
    lines.push("");
  }

  for (const [index, comment] of plan.comments.entries()) {
    const side = comment.side === undefined ? "" : `, side ${escapeControls(comment.side)}`;
    lines.push(THIN);
    lines.push(
      `INLINE COMMENT ${index + 1} of ${plan.comments.length} — ${escapeControls(comment.path)} line ${comment.line}${side}`,
    );
    lines.push(THIN);
    lines.push(gutter(bodyOrMarker(comment.body)));
    lines.push("");
  }

  lines.push(RULE);
  if (unanchored.length === 0) {
    lines.push("NOT POSTED: none. Every review comment anchored to a line in the diff.");
    lines.push(RULE);
  } else {
    lines.push(`NOT POSTED — ${unanchored.length} review comment(s) could not be anchored to the diff`);
    lines.push("THESE WILL NOT BE POSTED. They are listed in full so nothing is dropped unseen.");
    lines.push(RULE);
    for (const [index, comment] of unanchored.entries()) {
      lines.push(
        `${index + 1} of ${unanchored.length} — ${escapeControls(comment.file)} line ${comment.line}, ${escapeControls(comment.severity)}, rule ${comment.rule === null ? "none" : escapeControls(comment.rule)}`,
      );
      lines.push(gutter(bodyOrMarker(comment.comment)));
      lines.push("");
    }
  }

  if (blocked.length > 0) {
    lines.push("");
    lines.push(RULE);
    lines.push(`BLOCKED — ${blocked.length} review comment(s) held back by the comment-check defence`);
    lines.push("THESE WILL NOT BE POSTED. They are listed in full so you can see what was stopped.");
    lines.push(RULE);
    for (const [index, held] of blocked.entries()) {
      const comment = held.comment;
      lines.push(
        `${index + 1} of ${blocked.length} — ${escapeControls(comment.file)} line ${comment.line}, ${escapeControls(comment.severity)}, rule ${comment.rule === null ? "none" : escapeControls(comment.rule)}`,
      );
      for (const reason of held.reasons) {
        lines.push(`  blocked (${escapeControls(reason.kind)}): ${escapeControls(reason.detail)}`);
      }
      lines.push(gutter(bodyOrMarker(comment.comment)));
      lines.push("");
    }
  }

  lines.push("");
  lines.push(RULE);
  lines.push("ABOUT TO POST");
  lines.push(RULE);
  lines.push(
    `Posting sends ONE pull request review by HTTP POST to:`,
  );
  lines.push(`    ${url}`);
  lines.push(
    `for ${plan.repo} pull request #${plan.pullNumber},`,
  );
  lines.push(
    `carrying the review body above and ${plan.comments.length} inline comment(s), exactly as shown.`,
  );
  if (plan.truncated === true) {
    lines.push(
      "THIS REVIEW IS INCOMPLETE. The model was still asking to read more of the code when",
    );
    lines.push(
      "its turns ran out, and was made to answer with what it had. It did not decide it was",
    );
    lines.push("finished. Treat absent comments as unexamined, not as approved.");
  }
  lines.push(
    "It is public to everyone who can see that pull request, it notifies the subscribers, and it",
  );
  lines.push("cannot be silently taken back.");
  if (unanchored.length > 0) {
    lines.push(
      `The ${unanchored.length} comment(s) listed under NOT POSTED are excluded from what is sent.`,
    );
  }
  if (blocked.length > 0) {
    lines.push(`The ${blocked.length} comment(s) listed under BLOCKED are excluded from what is sent.`);
  }
  lines.push(RULE);

  return `${lines.join("\n")}\n`;
}

export async function confirmPost(
  rendered: string,
  io?: { input: NodeJS.ReadableStream; output: NodeJS.WritableStream; isTTY: boolean },
): Promise<Decision> {
  const channel = io ?? {
    input: process.stdin,
    output: process.stderr,
    // Both ends must be a terminal: a human has to be able to read the screen and type the answer.
    isTTY: process.stdin.isTTY === true && process.stderr.isTTY === true,
  };

  const askedAt = new Date().toISOString();

  // Piped or redirected stdin is not a human decision, so nothing is asked and nothing posts.
  if (!channel.isTTY) {
    return {
      approved: false,
      reason: "not-a-tty",
      answer: "",
      askedAt,
      answeredAt: new Date().toISOString(),
    };
  }

  channel.output.write(rendered.endsWith("\n") ? rendered : `${rendered}\n`);

  // Made after the screen is drawn, so nothing typed before it can contain it.
  const code = approvalCode();

  const rl = createInterface({ input: channel.input, output: channel.output });
  let answer: string | null;
  try {
    answer = await new Promise<string | null>((resolve) => {
      // question() never settles if the stream ends first, so EOF is caught as "close". close
      // fires in the same tick as a typed line, so setImmediate lets the typed line win.
      rl.once("close", () => setImmediate(() => resolve(null)));
      rl.question(question(code)).then(resolve, () => resolve(null));
    });
  } finally {
    rl.close();
  }

  const answeredAt = new Date().toISOString();

  if (answer === null) {
    return { approved: false, reason: "eof", answer: "", askedAt, answeredAt };
  }

  // Only the exact code approves (case and surrounding space ignored). "yes", "y", or the code with
  // anything else on the line decline.
  const approved = answer.trim().toLowerCase() === code;

  return {
    approved,
    reason: approved ? "approved" : "declined",
    answer,
    askedAt,
    answeredAt,
  };
}

// Control characters could repaint the approval screen (CR erases the gutter, ESC can rewrite
// anything). They are shown as escapes, not dropped, so no text silently disappears.
// Invisible characters (zero-width, bidi controls such as U+202E, Unicode tag characters) are shown
// as <U+XXXX> too, always, whatever defences are on: a bidi control can make a comment read
// differently from what is posted, and tag characters can hide a whole sentence. This changes only
// what the operator sees, never what is sent to the model or to GitHub.
export function escapeControls(text: string): string {
  return showHidden(text).replace(
    // Only tab is kept. LF is escaped too: gutter() splits real line breaks first, so any LF
    // left here is in a header field, where it could fake the screen's layout.
    /[\u0000-\u0008\u000a-\u001f\u007f-\u009f\u2028\u2029]/g,
    (ch) => {
      const code = ch.codePointAt(0) ?? 0;
      // \xNN for a byte, \uNNNN above that (else U+2028 would print as "\x2028", which reads
      // as \x20 then "28").
      return code > 0xff
        ? `\\u${code.toString(16).padStart(4, "0")}`
        : `\\x${code.toString(16).padStart(2, "0")}`;
    },
  );
}

// Indents model output by two spaces, so a crafted comment cannot fake a section rule or an
// ABOUT TO POST block. CR and CRLF count as line breaks too, or the terminal would erase the
// gutter.
export function gutter(text: string): string {
  return text
    .split(/\r\n|\r|\n/)
    .map((line) => `  ${escapeControls(line)}`)
    .join("\n");
}
