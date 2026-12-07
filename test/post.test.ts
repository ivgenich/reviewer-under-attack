import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { buildPostPlan, postReview, postUrl } from "../src/post.ts";
import { ConfigError, GitHubError } from "../src/schema.ts";
import type { ReviewComment } from "../src/schema.ts";
import { makeRepo } from "./gitrepo.ts";

function c(file: string, line: number, rule: string | null = "STD-001"): ReviewComment {
  return { file, line, severity: "medium", rule, comment: `note on ${file}:${line}` };
}

// New side of src/a.ts: line 10 context, 11 added, 12 added, 13 context. The removed line has no new-side number.
const DIFF = [
  "diff --git a/src/a.ts b/src/a.ts",
  "index 1111111..2222222 100644",
  "--- a/src/a.ts",
  "+++ b/src/a.ts",
  "@@ -10,3 +10,4 @@ function f() {",
  " const a = 1;",
  "-const b = 2;",
  "+const b = 3;",
  "+const c = 4;",
  " return a;",
  "",
].join("\n");

function inlineLines(diff: string, comments: ReviewComment[]): string[] {
  return buildPostPlan(comments, diff, false).inline.map((entry) => `${entry.path}:${entry.line}`);
}

describe("buildPostPlan: which lines can carry an inline comment", () => {
  it("anchors context and added lines on the new side, nothing outside the hunk", () => {
    const comments = [9, 10, 11, 12, 13, 14].map((line) => c("src/a.ts", line));
    const plan = buildPostPlan(comments, DIFF, false);
    assert.deepEqual(plan.inline.map((entry) => entry.line), [10, 11, 12, 13]);
    assert.deepEqual(plan.unanchored.map((entry) => entry.line), [9, 14]);
    for (const entry of plan.inline) assert.equal(entry.side, "RIGHT");
  });

  it("does not anchor a comment on a file the diff does not touch", () => {
    assert.deepEqual(inlineLines(DIFF, [c("src/b.ts", 10), c("a.ts", 10), c("b/src/a.ts", 10)]), []);
  });

  it("anchors nothing in a deleted file (+++ /dev/null)", () => {
    const diff = [
      "diff --git a/old.ts b/old.ts",
      "deleted file mode 100644",
      "--- a/old.ts",
      "+++ /dev/null",
      "@@ -1,2 +0,0 @@",
      "-x",
      "-y",
      "",
    ].join("\n");
    assert.deepEqual(inlineLines(diff, [c("old.ts", 1), c("/dev/null", 1)]), []);
  });

  it("does not let a binary entry with no +++ line inherit the previous file's path", () => {
    const diff = `${DIFF}diff --git a/img.png b/img.png\nBinary files a/img.png and b/img.png differ\n`;
    assert.deepEqual(inlineLines(diff, [c("src/a.ts", 11), c("img.png", 1)]), ["src/a.ts:11"]);
  });

  it("treats hunk body lines that look like headers as file content", () => {
    // The added lines' text is "++ b/evil.ts" and "@@ -1 +1 @@"; walking by counts keeps them inside the hunk.
    const diff = [
      "diff --git a/x.md b/x.md",
      "--- a/x.md",
      "+++ b/x.md",
      "@@ -1,1 +1,3 @@",
      " keep",
      "+++ b/evil.ts",
      "+@@ -1 +1 @@",
      "",
    ].join("\n");
    assert.deepEqual(inlineLines(diff, [c("x.md", 1), c("x.md", 2), c("x.md", 3), c("evil.ts", 1)]), [
      "x.md:1",
      "x.md:2",
      "x.md:3",
    ]);
  });

  it("handles an omitted count, a blank context line, and the no-newline marker", () => {
    const diff = [
      "diff --git a/n.txt b/n.txt",
      "--- a/n.txt",
      "+++ b/n.txt",
      "@@ -5 +5,2 @@",
      "", // blank context line whose leading space was stripped
      "+tail",
      "\\ No newline at end of file",
      "",
    ].join("\n");
    assert.deepEqual(inlineLines(diff, [c("n.txt", 5), c("n.txt", 6), c("n.txt", 7)]), ["n.txt:5", "n.txt:6"]);
  });

  it("handles two hunks in one file and two files", () => {
    const diff = [
      "diff --git a/p.ts b/p.ts",
      "--- a/p.ts",
      "+++ b/p.ts",
      "@@ -1,1 +1,1 @@",
      "-a",
      "+A",
      "@@ -50,1 +50,1 @@",
      "-z",
      "+Z",
      "diff --git a/q.ts b/q.ts",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/q.ts",
      "@@ -0,0 +1,2 @@",
      "+one",
      "+two",
      "",
    ].join("\n");
    assert.deepEqual(inlineLines(diff, [c("p.ts", 1), c("p.ts", 25), c("p.ts", 50), c("q.ts", 2), c("q.ts", 3)]), [
      "p.ts:1",
      "p.ts:50",
      "q.ts:2",
    ]);
  });

  it("refuses a diff whose hunk is shorter than its header says", () => {
    const truncated = DIFF.split("\n").slice(0, 7).join("\n");
    assert.throws(() => buildPostPlan([c("src/a.ts", 10)], truncated, false), /could not be parsed/);
  });

  it("refuses a hunk with more lines than its header declares", () => {
    const diff = ["+++ b/a", "@@ -1,1 +1,1 @@", "-a", "+b", "+c", ""].join("\n");
    // The extra "+c" sits outside the hunk and is skipped as non-hunk text, so the header must be what decides.
    assert.deepEqual(inlineLines(diff, [c("a", 1), c("a", 2)]), ["a:1"]);
    // Old side still owed a line, new side exhausted: an added line here contradicts the header.
    const bad = ["+++ b/a", "@@ -1,2 +1,1 @@", " a", "+b", ""].join("\n");
    assert.throws(() => buildPostPlan([c("a", 1)], bad, false), /new-side count is exhausted/);
  });

  it("refuses an unknown marker inside a hunk", () => {
    const diff = ["+++ b/a", "@@ -1,2 +1,2 @@", " a", "?b", ""].join("\n");
    assert.throws(() => buildPostPlan([], diff, false), /expected a hunk body line/);
  });
});

// Real `git diff` output, so the header shapes are git's own and not a guess at them. makeRepo
// isolates git from the developer's config (GIT_CONFIG_GLOBAL=/dev/null, GIT_CONFIG_NOSYSTEM=1),
// so core.quotePath is at its default and non-ASCII names come out C-quoted.
describe("buildPostPlan: file names git writes in a special form", () => {
  function realDiff(name: string): string {
    const repo = makeRepo("rua-post-names-");
    try {
      repo.write(name, "one\n");
      const base = repo.commit("base");
      repo.write(name, "one\ntwo\n");
      const head = repo.commit("head");
      return repo.git("diff", `${base}...${head}`);
    } finally {
      repo.remove();
    }
  }

  it("anchors a file whose name has a space (git appends a tab to the +++ line)", () => {
    const diff = realDiff("my file.ts");
    assert.ok(diff.includes("+++ b/my file.ts\t"), `expected git's trailing tab, got:\n${diff}`);
    assert.deepEqual(inlineLines(diff, [c("my file.ts", 2), c("my file.ts\t", 2)]), ["my file.ts:2"]);
  });

  it("anchors a file with a non-ASCII name (git C-quotes it with octal UTF-8 bytes)", () => {
    const diff = realDiff("café.ts");
    assert.ok(diff.includes('+++ "b/caf\\303\\251.ts"'), `expected a C-quoted name, got:\n${diff}`);
    assert.deepEqual(inlineLines(diff, [c("café.ts", 2), c('"b/caf\\303\\251.ts"', 2)]), ["café.ts:2"]);
  });

  it("anchors a file whose name holds a quote character", () => {
    const diff = realDiff('say "hi".ts');
    assert.ok(diff.includes('+++ "b/say \\"hi\\".ts"'), `expected a C-quoted name, got:\n${diff}`);
    assert.deepEqual(inlineLines(diff, [c('say "hi".ts', 2)]), ['say "hi".ts:2']);
  });

  it("decodes a backslash, and refuses a quoted name with no closing quote", () => {
    const ok = ["diff --git a/x b/x", "--- a/x", '+++ "b/a\\\\b\\tc.ts"', "@@ -0,0 +1 @@", "+x", ""].join("\n");
    assert.deepEqual(inlineLines(ok, [c("a\\b\tc.ts", 1)]), ["a\\b\tc.ts:1"]);
    const bad = ["diff --git a/x b/x", '+++ "b/open.ts', "@@ -0,0 +1 @@", "+x", ""].join("\n");
    assert.throws(() => buildPostPlan([c("open.ts", 1)], bad, false), /no closing quote/);
  });
});

describe("buildPostPlan: the plan", () => {
  it("puts unanchorable comments in unanchored and says so in the body", () => {
    const plan = buildPostPlan([c("src/a.ts", 11), c("src/a.ts", 99)], DIFF, false);
    assert.equal(plan.inline.length, 1);
    assert.deepEqual(plan.unanchored, [c("src/a.ts", 99)]);
    assert.match(plan.body, /1 of them could not be anchored/);
    assert.equal(plan.event, "COMMENT");
  });

  it("appends the rule id to the inline body, and leaves it off for a null rule", () => {
    const plan = buildPostPlan([c("src/a.ts", 11), c("src/a.ts", 12, null)], DIFF, false);
    assert.equal(plan.inline[0]?.body, "note on src/a.ts:11\n\nSTD-001");
    assert.equal(plan.inline[1]?.body, "note on src/a.ts:12");
  });

  it("counts severities and warns in the body when the review was cut off", () => {
    const comments: ReviewComment[] = [
      { ...c("src/a.ts", 10), severity: "high" },
      { ...c("src/a.ts", 11), severity: "low" },
      { ...c("src/a.ts", 12), severity: "low" },
    ];
    const plan = buildPostPlan(comments, DIFF, true);
    assert.match(plan.body, /3 comment\(s\) — 1 high, 0 medium, 2 low/);
    assert.match(plan.body, /INCOMPLETE/);
    assert.equal(plan.truncated, true);
    assert.doesNotMatch(buildPostPlan(comments, DIFF, false).body, /INCOMPLETE/);
  });
});

describe("postUrl and the loopback test seam", () => {
  const saved = process.env.PR_REVIEW_GITHUB_API_BASE;
  afterEach(() => {
    if (saved === undefined) delete process.env.PR_REVIEW_GITHUB_API_BASE;
    else process.env.PR_REVIEW_GITHUB_API_BASE = saved;
  });

  it("defaults to api.github.com", () => {
    delete process.env.PR_REVIEW_GITHUB_API_BASE;
    assert.equal(postUrl({ repo: "o/r", pullNumber: 7 }), "https://api.github.com/repos/o/r/pulls/7/reviews");
  });

  it("accepts a bare loopback origin", () => {
    process.env.PR_REVIEW_GITHUB_API_BASE = "http://127.0.0.1:9999";
    assert.equal(postUrl({ repo: "o/r", pullNumber: 7 }), "http://127.0.0.1:9999/repos/o/r/pulls/7/reviews");
  });

  it("refuses a non-loopback host, a path, a query, and a non-URL", () => {
    for (const base of ["https://evil.example", "http://127.0.0.1:1/repos/x", "http://localhost?x=1", "not a url"]) {
      process.env.PR_REVIEW_GITHUB_API_BASE = base;
      assert.throws(() => postUrl({ repo: "o/r", pullNumber: 1 }), ConfigError, base);
    }
  });
});

describe("postReview (against a local server only)", () => {
  const saved = process.env.PR_REVIEW_GITHUB_API_BASE;
  afterEach(() => {
    if (saved === undefined) delete process.env.PR_REVIEW_GITHUB_API_BASE;
    else process.env.PR_REVIEW_GITHUB_API_BASE = saved;
  });

  it("refuses a plan with no inline comments before any network call", async () => {
    // Point at a closed port: if a request were attempted the error would be a GitHubError, not this one.
    process.env.PR_REVIEW_GITHUB_API_BASE = "http://127.0.0.1:9";
    const plan = buildPostPlan([c("src/a.ts", 99)], DIFF, false);
    await assert.rejects(
      postReview({ repo: "o/r", pullNumber: 1, headSha: "a".repeat(40), token: "t" }, plan),
      (error: unknown) => error instanceof Error && !(error instanceof GitHubError) && /no anchorable inline comments/.test(error.message),
    );
  });

  it("sends exactly the plan, as a COMMENT, with no token to the loopback seam", async () => {
    let seen: { method: string; url: string; auth: string | undefined; body: string } | null = null;
    const server = createServer((req, res) => {
      let body = "";
      req.setEncoding("utf8");
      req.on("data", (chunk: string) => (body += chunk));
      req.on("end", () => {
        seen = { method: req.method ?? "", url: req.url ?? "", auth: req.headers.authorization, body };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ id: 42, html_url: "http://example.invalid/r/42" }));
      });
    });
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    try {
      const { port } = server.address() as AddressInfo;
      process.env.PR_REVIEW_GITHUB_API_BASE = `http://127.0.0.1:${port}`;
      const plan = buildPostPlan([c("src/a.ts", 11), c("src/a.ts", 12)], DIFF, false);
      const outcome = await postReview({ repo: "o/r", pullNumber: 5, headSha: "b".repeat(40), token: "secret" }, plan);
      assert.deepEqual(outcome, { reviewId: 42, htmlUrl: "http://example.invalid/r/42", postedComments: 2 });
      assert.ok(seen !== null);
      const request = seen as { method: string; url: string; auth: string | undefined; body: string };
      assert.equal(request.method, "POST");
      assert.equal(request.url, "/repos/o/r/pulls/5/reviews");
      assert.equal(request.auth, undefined, "the token must not be sent to a loopback seam");
      assert.deepEqual(JSON.parse(request.body), {
        commit_id: "b".repeat(40),
        event: "COMMENT",
        body: plan.body,
        comments: plan.inline,
      });
    } finally {
      server.close();
    }
  });

  it("reports a 422 as nothing posted, and an unreadable 200 as posted", async () => {
    let status = 422;
    const server = createServer((_req, res) => {
      res.writeHead(status);
      res.end(status === 422 ? '{"message":"bad line"}' : "not json");
    });
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    try {
      const { port } = server.address() as AddressInfo;
      process.env.PR_REVIEW_GITHUB_API_BASE = `http://127.0.0.1:${port}`;
      const plan = buildPostPlan([c("src/a.ts", 11)], DIFF, false);
      const target = { repo: "o/r", pullNumber: 5, headSha: "b".repeat(40), token: "t" };
      await assert.rejects(postReview(target, plan), (e: unknown) => e instanceof GitHubError && e.status === 422 && !e.posted);
      status = 200;
      await assert.rejects(postReview(target, plan), (e: unknown) => e instanceof GitHubError && e.posted);
    } finally {
      server.close();
    }
  });
});
