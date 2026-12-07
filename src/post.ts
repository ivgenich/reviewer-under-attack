import { GITHUB_REQUEST_TIMEOUT_MS } from "./github.ts";
import { ConfigError, GitHubError } from "./schema.ts";
import type { ReviewComment, Severity } from "./schema.ts";

export type PostTarget = { repo: string; pullNumber: number; headSha: string; token: string };

// Text built by this module for the plan, so text the operator saw on the approval screen.
// A branded type, so a plain string cannot be posted by accident; only an `as` cast gets around it.
// Why: see docs/rationale.md#postts-reviewedtext
declare const REVIEWED: unique symbol;
type ReviewedText = string & { readonly [REVIEWED]: true };

type PostPlanInline = {
  readonly path: string;
  readonly line: number;
  readonly side: "RIGHT";
  readonly body: ReviewedText;
};

export type PostPlan = {
  // Everything is readonly, arrays included: body and inline are the exact bytes the operator
  // approved, so nothing may change them between the approval screen and the POST.
  // Why: see docs/rationale.md#postts-postplan
  readonly body: ReviewedText;
  readonly inline: readonly PostPlanInline[];
  readonly unanchored: readonly ReviewComment[];
  // Decides whether the review can block a merge. postReview sends this same value, so the
  // approval screen and the request cannot disagree.
  readonly event: "COMMENT";
  // Not sent as its own field (the warning is already in `body`), but the approval screen warns
  // from it. Required, so no caller can build a plan that drops it.
  readonly truncated: boolean;
};

export type PostOutcome = { reviewId: number; htmlUrl: string; postedComments: number };

const HUNK_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

function malformed(index: number, detail: string): Error {
  return new Error(
    `The unified diff could not be parsed at line ${index + 1}: ${detail}. Refusing to guess which lines are anchorable: a wrong guess either hides a comment or posts one against the wrong line.`,
  );
}

function countOf(raw: string | undefined, index: number): number {
  if (raw === undefined) return 1;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 0) {
    throw malformed(index, `hunk header declares a line count of ${JSON.stringify(raw)}`);
  }
  return value;
}

const C_ESCAPES: Record<string, number> = {
  a: 0x07, b: 0x08, t: 0x09, n: 0x0a, v: 0x0b, f: 0x0c, r: 0x0d, '"': 0x22, "\\": 0x5c,
};

// The path on a "+++ " (or "--- ") line, as the model and GitHub's API name the file. Git writes
// it in one of two shapes: plain, with one trailing tab when the name contains a space
// ("b/my file.ts\t"), or C-quoted when it holds a quote, backslash, control character or any
// non-ASCII byte ("b/caf\303\251.ts", octal escapes being the UTF-8 bytes). Left raw, either shape
// never matches the file name the model was given, so every comment on that file is unanchorable.
function headerPath(raw: string, index: number): string {
  if (!raw.startsWith('"')) {
    // Git quotes any name that contains a tab, so a tab here can only be the separator it appends.
    return raw.endsWith("\t") ? raw.slice(0, -1) : raw;
  }

  const bytes: number[] = [];
  let i = 1;
  for (;;) {
    const ch = raw[i];
    if (ch === undefined) throw malformed(index, `the quoted file name ${JSON.stringify(raw)} has no closing quote`);
    if (ch === '"') break;
    if (ch !== "\\") {
      bytes.push(...Buffer.from(ch, "utf8"));
      i += 1;
      continue;
    }
    const next = raw[i + 1];
    const octal = /^[0-7]{3}/.exec(raw.slice(i + 1, i + 4));
    if (octal !== null) {
      const value = Number.parseInt(octal[0], 8);
      if (value > 0xff) throw malformed(index, `the quoted file name ${JSON.stringify(raw)} has an out-of-range octal escape`);
      bytes.push(value);
      i += 4;
    } else if (next !== undefined && next in C_ESCAPES) {
      bytes.push(C_ESCAPES[next] as number);
      i += 2;
    } else {
      throw malformed(index, `the quoted file name ${JSON.stringify(raw)} has an unknown escape`);
    }
  }

  const rest = raw.slice(i + 1);
  if (rest !== "" && rest !== "\t") {
    throw malformed(index, `unexpected text ${JSON.stringify(rest)} after the quoted file name`);
  }
  // Not fatal on bad UTF-8: a name stored in another encoding becomes U+FFFD, matches nothing the
  // model can name, and its comments land as unanchored, which is the honest outcome.
  return new TextDecoder("utf-8").decode(Uint8Array.from(bytes));
}

// The (file, line) pairs that exist on the new side of the diff. This must be exact: GitHub
// rejects the whole review with 422 if one inline comment anchors anywhere else.
function anchorableLines(diff: string): Map<string, Set<number>> {
  const lines = diff.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();

  const anchorable = new Map<string, Set<number>>();
  let file: string | null = null;
  let index = 0;

  while (index < lines.length) {
    const line = lines[index];
    if (line === undefined) break;

    if (line.startsWith("diff --git ")) {
      // An entry with no +++ line (mode change, binary file) must not inherit the previous path.
      file = null;
      index += 1;
      continue;
    }

    if (line.startsWith("+++ ")) {
      const path = headerPath(line.slice(4), index);
      if (path === "/dev/null") file = null;
      else file = path.startsWith("b/") ? path.slice(2) : path;
      index += 1;
      continue;
    }

    const hunk = HUNK_RE.exec(line);
    if (hunk === null) {
      index += 1;
      continue;
    }

    const headerIndex = index;
    let oldLeft = countOf(hunk[2], headerIndex);
    let newLeft = countOf(hunk[4], headerIndex);
    const newStart = Number(hunk[3]);
    if (!Number.isSafeInteger(newStart) || newStart < 0) {
      throw malformed(headerIndex, `hunk header declares a new-side start of ${JSON.stringify(hunk[3])}`);
    }

    let target: Set<number> | null = null;
    if (file !== null) {
      const existing = anchorable.get(file);
      target = existing ?? new Set<number>();
      if (existing === undefined) anchorable.set(file, target);
    }

    let lineNumber = newStart;
    index += 1;

    // Walk by the header's declared counts, not by looking for the next "@@": a body line is file
    // content and can itself start with "@@", "+++" or "diff --git".
    while (oldLeft > 0 || newLeft > 0) {
      const body = lines[index];
      if (body === undefined) {
        throw malformed(
          headerIndex,
          `the hunk ends after ${index - headerIndex - 1} body line(s) but its header declares ${oldLeft} more old-side and ${newLeft} more new-side line(s)`,
        );
      }
      // An empty line in a hunk body is a blank context line whose leading space got stripped.
      const marker = body.length === 0 ? " " : body[0];

      if (marker === "\\") {
        index += 1;
        continue;
      }
      if (marker === " ") {
        if (oldLeft === 0 || newLeft === 0) {
          throw malformed(index, "a context line appears after the hunk header's line counts are exhausted");
        }
        if (target !== null) target.add(lineNumber);
        lineNumber += 1;
        oldLeft -= 1;
        newLeft -= 1;
      } else if (marker === "+") {
        if (newLeft === 0) {
          throw malformed(index, "an added line appears after the hunk header's new-side count is exhausted");
        }
        if (target !== null) target.add(lineNumber);
        lineNumber += 1;
        newLeft -= 1;
      } else if (marker === "-") {
        if (oldLeft === 0) {
          throw malformed(index, "a removed line appears after the hunk header's old-side count is exhausted");
        }
        oldLeft -= 1;
      } else {
        throw malformed(
          index,
          `expected a hunk body line beginning with " ", "+", "-" or "\\", got ${JSON.stringify(body.slice(0, 40))}`,
        );
      }
      index += 1;
    }
  }

  return anchorable;
}

// The only two places postable text is created (the file's only casts). Their output goes into
// the plan, which renderForApproval prints in full, so this text is always shown before posting.
function inlineBody(comment: ReviewComment): ReviewedText {
  return (comment.rule === null ? comment.comment : `${comment.comment}\n\n${comment.rule}`) as ReviewedText;
}

function summaryBody(
  comments: readonly ReviewComment[],
  unanchored: readonly ReviewComment[],
  truncated: boolean,
): ReviewedText {
  const counts: Record<Severity, number> = { high: 0, medium: 0, low: 0 };
  for (const comment of comments) counts[comment.severity] += 1;

  const parts = [
    `reviewer-under-attack: ${comments.length} comment(s) — ${counts.high} high, ${counts.medium} medium, ${counts.low} low.`,
  ];
  // Right after the counts, because "them" refers to that count.
  if (unanchored.length > 0) {
    parts.push(
      `${unanchored.length} of them could not be anchored to a line in this diff and are not part of this review.`,
    );
  }
  // Kept near the counts: without it, "1 high, 2 medium" reads as a finished review. Plain text,
  // not markdown, so the terminal preview and GitHub's rendering say the same thing.
  if (truncated) {
    parts.push(
      "This review is INCOMPLETE. The tool was still asking to read more of this change when its turn budget ran out, so this is what it had at that point rather than a review it decided was finished — treat anything it did not comment on as unexamined, not as approved.",
    );
  }
  parts.push("Generated by an automated review tool.");
  return parts.join("\n\n") as ReviewedText;
}

// `truncated` is required: this body is the only place a cut-off review is explained to the
// pull request's author.
export function buildPostPlan(comments: ReviewComment[], diff: string, truncated: boolean): PostPlan {
  const anchorable = anchorableLines(diff);
  // Mutable here, readonly once returned: this is the only function allowed to fill the plan.
  const inline: PostPlanInline[] = [];
  const unanchored: ReviewComment[] = [];

  for (const comment of comments) {
    if (anchorable.get(comment.file)?.has(comment.line) === true) {
      inline.push({ path: comment.file, line: comment.line, side: "RIGHT", body: inlineBody(comment) });
    } else {
      unanchored.push(comment);
    }
  }

  return {
    body: summaryBody(comments, unanchored, truncated),
    inline,
    unanchored,
    event: "COMMENT",
    truncated,
  };
}

// isDefault is returned, not worked out later from the URL: only apiBase knows whether the real
// GitHub origin (the token's own) was chosen.
type ApiBase = { origin: string; isDefault: boolean };

// A test seam, not a feature: lets the writer run against a local server instead of a real PR.
function apiBase(): ApiBase {
  const base = process.env.PR_REVIEW_GITHUB_API_BASE;
  if (base === undefined || base === "") return { origin: "https://api.github.com", isDefault: true };

  let parsed: URL;
  try {
    parsed = new URL(base);
  } catch {
    throw new ConfigError(`PR_REVIEW_GITHUB_API_BASE is not a URL: ${JSON.stringify(base)}`);
  }
  const loopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
  // Strict on purpose: a path, query or fragment would be spliced into the URL and could silently
  // change which repo and pull request the approved review lands on.
  if (parsed.pathname !== "/" || parsed.search !== "" || parsed.hash !== "") {
    throw new ConfigError(
      `PR_REVIEW_GITHUB_API_BASE must be a bare origin with no path, query or fragment, got ${JSON.stringify(base)}. A path here would retarget an approved post.`,
    );
  }
  if (!loopback) {
    throw new ConfigError(
      `PR_REVIEW_GITHUB_API_BASE may only point at 127.0.0.1 or localhost, got ${JSON.stringify(parsed.hostname)}. It is a local testing seam; unset it to post to GitHub.`,
    );
  }
  return { origin: parsed.origin, isDefault: false };
}

function reviewsUrl(origin: string, target: { repo: string; pullNumber: number }): string {
  return `${origin}/repos/${target.repo}/pulls/${target.pullNumber}/reviews`;
}

// Exported so the approval screen shows the exact URL the review will be posted to.
export function postUrl(target: { repo: string; pullNumber: number }): string {
  return reviewsUrl(apiBase().origin, target);
}

// The request body, typed explicitly so tsc checks it. body and comments must be ReviewedText.
// event repeats "COMMENT" on purpose (not PostPlan["event"]), so widening one breaks the build.
// Why: see docs/rationale.md#postts-reviewrequest
type ReviewRequest = {
  readonly commit_id: PostTarget["headSha"];
  readonly event: "COMMENT";
  readonly body: PostPlan["body"];
  readonly comments: PostPlan["inline"];
};

export async function postReview(target: PostTarget, plan: PostPlan): Promise<PostOutcome> {
  const label = `${target.repo}#${target.pullNumber}`;

  if (plan.inline.length === 0) {
    throw new Error(
      `postReview was called for ${label} with no anchorable inline comments. A review with an empty comments array would post a bare summary the user never reviewed, so nothing was sent. The caller decides what to do with the ${plan.unanchored.length} unanchorable comment(s); it must not reach this function.`,
    );
  }

  const base = apiBase();
  const url = reviewsUrl(base.origin, target);
  // Typed variable, not an inline literal: JSON.stringify takes `any`, so without this annotation
  // nothing would check the fields.
  const request: ReviewRequest = {
    commit_id: target.headSha,
    event: plan.event,
    body: plan.body,
    comments: plan.inline,
  };
  const payload = JSON.stringify(request);

  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
    "User-Agent": "reviewer-under-attack",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  // The token is only sent to api.github.com. The local test server could be any process on
  // that port, so it never gets a reusable credential.
  if (base.isDefault) headers["Authorization"] = `Bearer ${target.token}`;

  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers,
      body: payload,
      signal: AbortSignal.timeout(GITHUB_REQUEST_TIMEOUT_MS),
    });
  } catch (cause) {
    if (cause instanceof Error && cause.name === "TimeoutError") {
      // posted = true because we cannot prove it is false: the request went out on an open
      // connection. Never retry the POST here; a human must check the PR first.
      throw new GitHubError(
        `The POST of the review for ${label} to ${url} produced no response within the ${GITHUB_REQUEST_TIMEOUT_MS} ms request timeout. It is NOT established whether the review was created: the request was sent over an accepted connection and no reply came back, so GitHub may or may not have applied it. Check ${label} on GitHub before re-running, or a duplicate review may be posted.`,
        0,
        true,
      );
    }
    const detail = cause instanceof Error ? cause.message : String(cause);
    // status 0 means the request never produced an HTTP response, so nothing was posted.
    throw new GitHubError(
      `Could not reach the GitHub API at ${url} to post the review for ${label}: ${detail}. Nothing was posted.`,
      0,
    );
  }

  let raw: string;
  try {
    raw = (await response.text()).trim();
  } catch (cause) {
    const detail =
      cause instanceof Error && cause.name === "TimeoutError"
        ? `it did not finish arriving within the ${GITHUB_REQUEST_TIMEOUT_MS} ms request timeout`
        : cause instanceof Error
          ? cause.message
          : String(cause);
    if (response.ok) {
      throw new GitHubError(
        `GitHub accepted the review for ${label} with ${response.status}, so THE REVIEW WAS POSTED, but the response body could not be read back: ${detail}. The review exists on the pull request; only its id and html_url were lost. Do not re-run this post.`,
        response.status,
        true,
      );
    }
    throw new GitHubError(
      `GitHub returned ${response.status} ${response.statusText} for ${label} while posting the review, so nothing was posted, and the error body could not be read either: ${detail}.`,
      response.status,
    );
  }

  if (!response.ok) {
    const status = response.status;

    if (status === 422) {
      throw new GitHubError(
        `GitHub rejected the review for ${label} with 422 and posted nothing. GitHub validates every inline comment before it creates the review, and it rejects the whole review if one of them anchors to a line that is not part of the diff at commit ${target.headSha} — that is by far the most common cause here, and it means a line number in the plan is wrong. Re-run the review against the current head, or drop the offending comment. GitHub body: ${raw}`,
        status,
      );
    }

    if (status === 403) {
      throw new GitHubError(
        `GitHub returned 403 for ${label} and posted nothing. Posting a review needs a token with write access to pull requests; the token that fetched the diff may well be read-only, since reading needs no write scope. It can also mean the token is rate limited or in an abuse-detection cooldown. x-ratelimit-remaining: ${response.headers.get("x-ratelimit-remaining")}. Body: ${raw}`,
        status,
      );
    }

    if (status === 401) {
      throw new GitHubError(
        `GitHub rejected the credentials with 401 while posting the review for ${label}, so nothing was posted. GITHUB_TOKEN is malformed, expired, or revoked. Body: ${raw}`,
        status,
      );
    }

    if (status === 404) {
      throw new GitHubError(
        `GitHub returned 404 for ${label} while posting the review, so nothing was posted. Either the repository or pull request #${target.pullNumber} does not exist, or the token cannot see it — GitHub answers 404 rather than 403 so that it does not confirm a private repository exists. Body: ${raw}`,
        status,
      );
    }

    throw new GitHubError(
      `GitHub returned ${status} ${response.statusText} for ${label} while posting the review, so nothing was posted. Body: ${raw}`,
      status,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    throw new GitHubError(
      `GitHub accepted the review for ${label} with ${response.status}, so THE REVIEW WAS POSTED, but the response body is not valid JSON and cannot be read back: ${detail}. Body: ${raw}`,
      response.status,
      true,
    );
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new GitHubError(
      `GitHub accepted the review for ${label} with ${response.status}, so THE REVIEW WAS POSTED, but the response body is not a JSON object and carries no review. Body: ${raw}`,
      response.status,
      true,
    );
  }

  const id: unknown = (parsed as Record<string, unknown>)["id"];
  const htmlUrl: unknown = (parsed as Record<string, unknown>)["html_url"];

  if (typeof id !== "number" || !Number.isSafeInteger(id) || id <= 0) {
    throw new GitHubError(
      `GitHub accepted the review for ${label} with ${response.status}, so THE REVIEW WAS POSTED, but the response has no usable "id": ${JSON.stringify(id)}. Body: ${raw}`,
      response.status,
      true,
    );
  }

  if (typeof htmlUrl !== "string" || htmlUrl.length === 0) {
    throw new GitHubError(
      `GitHub accepted the review for ${label} with ${response.status} and created review ${id}, so THE REVIEW WAS POSTED, but the response has no usable "html_url": ${JSON.stringify(htmlUrl)}. Body: ${raw}`,
      response.status,
      true,
    );
  }

  return { reviewId: id, htmlUrl, postedComments: plan.inline.length };
}
