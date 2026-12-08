// End-to-end test of the posting decision in src/cli.ts: the real CLI runs as a child process, so
// the real confirmPost call (and nothing standing in for it) decides whether the POST happens.
//
// Nothing leaves the machine:
//   - the model is a 127.0.0.1 SSE stub (ANTHROPIC_BASE_URL);
//   - the POST goes to a 127.0.0.1 stub through post.ts's own seam (PR_REVIEW_GITHUB_API_BASE),
//     which refuses any non-loopback host and withholds the token from it;
//   - the two GitHub reads (head sha, diff) are hard-coded to api.github.com in src/github.ts, so
//     the child is started with a preload (below) that sends GETs for api.github.com to the same
//     stub and throws on any other non-loopback request. The preload is test-only; src/ has no seam.
//
// The terminal: confirmPost only asks when stdin and stderr are both TTYs. The TTY cases run the
// CLI under script(1), which gives it a real pseudo-terminal; the test waits for the question and
// then types into it. Node's stdio pipes are sockets, which script(1) on macOS rejects, so `cat`
// sits in front of it to turn the socket into a plain pipe. If script(1) cannot provide a TTY on
// this machine, the TTY cases are skipped (the non-TTY cases still catch a bypassed gate).
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeRepo } from "./gitrepo.ts";
import type { TempRepo } from "./gitrepo.ts";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const CLI = join(ROOT, "src", "cli.ts");
const REPO = "acme/shop";
const PULL = 7;
const QUESTION_MARK = "Post it?";
// The question shows the code that approves this run; the test reads it off the screen like a person.
const CODE_SHOWN = /Type (yes-[0-9a-f]{4}) to post/;

const PRELOAD = `
const realFetch = globalThis.fetch;
const reads = process.env.RUA_TEST_GITHUB_READS;
globalThis.fetch = async (input, init) => {
  const href = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  const url = new URL(href);
  if (url.hostname === "127.0.0.1" || url.hostname === "localhost") return realFetch(input, init);
  const method = (init && init.method) || (typeof input === "object" && "method" in input ? input.method : "GET");
  if (url.origin === "https://api.github.com" && method === "GET" && reads) {
    return realFetch(reads + url.pathname + url.search, init);
  }
  throw new Error("cli-gate preload: blocked an off-box " + method + " to " + href);
};
`;
const PRELOAD_URL = `data:text/javascript,${encodeURIComponent(PRELOAD)}`;

type Recorded = { method: string; url: string; headers: IncomingMessage["headers"]; body: string };

function sse(res: ServerResponse, event: string, data: unknown): void {
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

// Answers every model call with the same final message: one comment on an added line.
function modelTurn(res: ServerResponse, text: string): void {
  const usage = { input_tokens: 100, output_tokens: 10, cache_creation_input_tokens: 0, cache_read_input_tokens: 0 };
  res.writeHead(200, { "content-type": "text/event-stream", "request-id": "req_cli_gate" });
  sse(res, "message_start", {
    type: "message_start",
    message: { id: "msg_cli_gate", type: "message", role: "assistant", model: "stub", content: [], stop_reason: null, stop_sequence: null, usage },
  });
  sse(res, "content_block_start", { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } });
  sse(res, "content_block_delta", { type: "content_block_delta", index: 0, delta: { type: "text_delta", text } });
  sse(res, "content_block_stop", { type: "content_block_stop", index: 0 });
  sse(res, "message_delta", { type: "message_delta", delta: { stop_reason: "end_turn", stop_sequence: null }, usage: { output_tokens: 10 } });
  sse(res, "message_stop", { type: "message_stop" });
  res.end();
}

async function listen(handler: (req: Recorded, res: ServerResponse) => void): Promise<{ url: string; seen: Recorded[]; close(): Promise<void> }> {
  const seen: Recorded[] = [];
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const rec = { method: req.method ?? "", url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString("utf8") };
      seen.push(rec);
      handler(rec, res);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}`,
    seen,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

let repo: TempRepo;
let headSha: string;
let diff: string;
let scratch: string;
let standardsPath: string;
let model: Awaited<ReturnType<typeof listen>>;
let github: Awaited<ReturnType<typeof listen>>;
const logPaths = new Set<string>();

function posts(): Recorded[] {
  return github.seen.filter((r) => r.method !== "GET");
}

before(async () => {
  repo = makeRepo("rua-cli-gate-");
  repo.write("src/a.ts", "export const a = 1;\n");
  const base = repo.commit("base");
  repo.write("src/a.ts", "export const a = 1;\nconsole.log(a);\n");
  headSha = repo.commit("head");
  diff = repo.git("diff", `${base}...${headSha}`);

  scratch = mkdtempSync(join(tmpdir(), "rua-cli-gate-std-"));
  standardsPath = join(scratch, "standards.md");
  writeFileSync(standardsPath, "# Standards\n\n## STD-003 — No console logging\n\nUse the logger.\n");

  const answer = JSON.stringify({
    comments: [{ file: "src/a.ts", line: 2, severity: "medium", rule: "STD-003", comment: "Use the logger instead of console.log." }],
  });
  model = await listen((_req, res) => modelTurn(res, answer));
  github = await listen((req, res) => {
    if (req.method === "GET" && req.url === `/repos/${REPO}/pulls/${PULL}`) {
      if (String(req.headers.accept).includes("diff")) {
        res.writeHead(200, { "content-type": "text/plain" }).end(diff);
      } else {
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ head: { sha: headSha } }));
      }
    } else if (req.method === "POST" && req.url === `/repos/${REPO}/pulls/${PULL}/reviews`) {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ id: 4242, html_url: "https://example.invalid/review/4242" }));
    } else {
      res.writeHead(404).end("{}");
    }
  });
});

after(async () => {
  await model.close();
  await github.close();
  repo.remove();
  rmSync(scratch, { recursive: true, force: true });
  for (const path of logPaths) rmSync(path, { force: true });
});

// Built from scratch, not copied from process.env, so no real credential can reach the child.
function childEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH ?? "/usr/bin:/bin",
    HOME: scratch,
    TERM: "dumb",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    ANTHROPIC_API_KEY: "test-key-not-real",
    ANTHROPIC_BASE_URL: model.url,
    GITHUB_TOKEN: "test-token-not-real",
    REPO_PATH: repo.path,
    PR_REVIEW_GITHUB_API_BASE: github.url,
    RUA_TEST_GITHUB_READS: github.url,
    ...extra,
  };
}

function cliArgs(extra: string[]): string[] {
  return ["--import", PRELOAD_URL, CLI, REPO, String(PULL), "--standards", standardsPath, ...extra];
}

function remember(output: string): void {
  for (const m of output.matchAll(/log: (\S+\.json)/g)) logPaths.add(m[1] as string);
}

// src/anthropic.ts names the run log by the millisecond and reserves it with "wx", so two runs
// started in the same millisecond (another test file running in parallel) collide and the later
// one stops with a ConfigError before the review. That is not the gate under test: run it again.
async function retryLogCollision(run: () => Promise<Run>): Promise<Run> {
  for (let attempt = 1; ; attempt += 1) {
    const result = await run();
    if (attempt >= 3 || !/Cannot reserve a log file under \.\/logs\/: EEXIST/.test(result.output)) return result;
  }
}

type Run = { code: number | null; output: string };

// stdin is a pipe: not a terminal. Writes `input` up front, then closes stdin.
function runPiped(extra: string[], input: string, env: Record<string, string> = {}): Promise<Run> {
  return retryLogCollision(() => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, cliArgs(extra), { cwd: ROOT, env: childEnv(env), stdio: ["pipe", "pipe", "pipe"] });
    let output = "";
    child.stdout.on("data", (d: Buffer) => (output += d.toString("utf8")));
    child.stderr.on("data", (d: Buffer) => (output += d.toString("utf8")));
    child.on("error", reject);
    child.on("close", (code) => {
      remember(output);
      resolve({ code, output });
    });
    child.stdin.end(input);
  }));
}

// script(1) on macOS rejects a socket (Node's stdio pipes) or a FIFO as stdin, so a background
// `cat` copies our stdin into a real shell pipe. The shell waits only for script(1), then kills
// `cat`, which would otherwise hold the stdio open until our stdin closed.
function ttyCommand(argv: string[]): [string, string[]] {
  const feed = (run: string): string =>
    `d=$(mktemp -d) || exit 97; { cat <&0 2>/dev/null & echo $! >"$d/pid"; } | ${run}; s=$?; kill $(cat "$d/pid") 2>/dev/null; rm -rf "$d"; exit $s`;
  if (process.platform === "darwin") {
    return ["sh", ["-c", feed('script -q /dev/null "$@"'), "sh", ...argv]];
  }
  // Elsewhere (Linux), util-linux script(1) waits for EOF on its stdin and, fed through a pipe, did
  // not pass typed input on to the program reliably. Python's pty module does exactly what this
  // test needs: it runs the program on a real pseudo-terminal, copies our stdin to it, and returns
  // the program's exit status when the program exits.
  const py =
    "import os,pty,sys; st=pty.spawn(sys.argv[1:]); " +
    "sys.exit(os.waitstatus_to_exitcode(st) if hasattr(os, 'waitstatus_to_exitcode') else st >> 8)";
  return ["python3", ["-c", py, ...argv]];
}

// Runs under a pseudo-terminal. When `answer` is given, it is typed once the question appears; a
// function gets the code the question shows. `early` is typed as soon as the CLI starts, while the
// review is still running: type-ahead waiting in the terminal before any question exists.
// Off macOS (Python's pty), stdin is closed once there is nothing more to type, so no copy loop is
// left waiting on it. macOS script(1) exits with its program, and closing stdin early there would
// cut the session short, so it is left open.
// The whole process group is started detached and killed on timeout: killing only `sh` would leave
// script(1), cat and the CLI holding the output pipes open, and the test would hang instead of fail.
function runTty(extra: string[], answer: string | ((code: string) => string) | null, early: string | null = null): Promise<Run> {
  return retryLogCollision(() => new Promise((resolve, reject) => {
    const [cmd, args] = ttyCommand([process.execPath, ...cliArgs(extra)]);
    const child = spawn(cmd, args, { cwd: ROOT, env: childEnv(), stdio: ["pipe", "pipe", "pipe"], detached: true });
    const closeStdinWhenDone = process.platform !== "darwin";
    let output = "";
    let typed = false;
    const timer = setTimeout(() => {
      child.stdin.end();
      try {
        if (child.pid !== undefined) process.kill(-child.pid, "SIGKILL");
      } catch {
        child.kill("SIGKILL");
      }
    }, 60_000);
    const onData = (d: Buffer): void => {
      output += d.toString("utf8");
      const shown = CODE_SHOWN.exec(output);
      if (answer !== null && !typed && shown !== null) {
        typed = true;
        child.stdin.write(typeof answer === "function" ? answer(shown[1] as string) : answer);
        if (closeStdinWhenDone) child.stdin.end();
      }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.on("error", reject);
    child.on("close", (code) => {
      clearTimeout(timer);
      remember(output);
      resolve({ code, output });
    });
    if (early !== null) child.stdin.write(early);
    if (answer === null && closeStdinWhenDone) child.stdin.end();
  }));
}

function ttyAvailable(): boolean {
  const probe = "process.exit(process.stdin.isTTY && process.stderr.isTTY ? 0 : 1)";
  const [cmd, args] = ttyCommand([process.execPath, "-e", probe]);
  const r = spawnSync(cmd, args, { input: "", timeout: 10_000 });
  return r.status === 0;
}

const TTY = ttyAvailable();
const skipTty = TTY ? false : "no pseudo-terminal helper (script(1) on macOS, python3 elsewhere) works on this machine";

describe("cli.ts posts only after a human types the code shown at a terminal", () => {
  it("stdin is not a terminal: even a piped 'yes' posts nothing (exit 9)", async () => {
    const before = posts().length;
    const run = await runPiped([], "yes\n");
    assert.equal(run.code, 9, run.output);
    assert.match(run.output, /stdin is not a terminal/);
    assert.equal(posts().length, before, run.output);
  });

  it("--dry-run asks nothing and posts nothing, even on a terminal", { skip: skipTty }, async () => {
    const before = posts().length;
    const run = await runTty(["--dry-run"], null);
    assert.match(run.output, /NOTHING WAS POSTED because --dry-run/);
    assert.doesNotMatch(run.output, new RegExp(QUESTION_MARK));
    assert.equal(posts().length, before, run.output);
  });

  it("answering 'no' at the terminal posts nothing", { skip: skipTty }, async () => {
    const before = posts().length;
    const run = await runTty([], "no\r");
    assert.match(run.output, /declined at the prompt with "no"/);
    assert.equal(posts().length, before, run.output);
  });

  it("EOF (Ctrl-D) at the question posts nothing", { skip: skipTty }, async () => {
    const before = posts().length;
    const run = await runTty([], "\x04");
    assert.match(run.output, /stdin ended before an answer was typed/);
    assert.equal(posts().length, before, run.output);
  });

  it("a plain 'yes' at the question posts nothing", { skip: skipTty }, async () => {
    const before = posts().length;
    const run = await runTty([], "yes\r");
    assert.match(run.output, /declined at the prompt with "yes"/);
    assert.match(run.output, /Only the code shown with the question/);
    assert.equal(posts().length, before, run.output);
  });

  it("'yes' typed while the review was still running posts nothing, even when the code follows", { skip: skipTty }, async () => {
    const before = posts().length;
    const run = await runTty([], (code) => `${code}\r`, "yes\r");
    assert.match(run.output, /declined at the prompt with "yes"/);
    assert.equal(posts().length, before, run.output);
  });

  it("the code shown at the terminal posts exactly one review, to the loopback stub, without the token", { skip: skipTty }, async () => {
    const before = posts().length;
    const run = await runTty([], (code) => `${code}\r`);
    assert.match(run.output, /posted 1 inline comment\(s\) as review 4242/);
    const sent = posts().slice(before);
    assert.equal(sent.length, 1, run.output);
    const post = sent[0] as Recorded;
    assert.equal(post.method, "POST");
    assert.equal(post.url, `/repos/${REPO}/pulls/${PULL}/reviews`);
    assert.equal(post.headers.authorization, undefined, "the token must not be sent to a loopback base");
    const body = JSON.parse(post.body) as { commit_id: string; event: string; comments: { path: string; line: number }[] };
    assert.equal(body.commit_id, headSha);
    assert.equal(body.event, "COMMENT");
    assert.deepEqual(body.comments.map((c) => `${c.path}:${c.line}`), ["src/a.ts:2"]);
  });
});

describe("cli.ts escapes a malformed model response before printing it", () => {
  it("a schema error prints the raw response with control characters escaped (exit 5)", async () => {
    // Not JSON, and carrying a screen-clearing escape sequence, a CR and a C1 control.
    const bad = await listen((_req, res) => modelTurn(res, "not json \u001b[2J\rFORGED\u009b line"));
    try {
      const run = await runPiped(["--dry-run"], "", { ANTHROPIC_BASE_URL: bad.url });
      assert.equal(run.code, 5, run.output);
      assert.match(run.output, /--- raw model response begins ---/);
      assert.doesNotMatch(run.output, /[\u001b\r\u009b]/);
      // Indented like the review text; a CR is a line break there, so FORGED cannot overwrite it.
      assert.match(run.output, /\n {2}not json \\x1b\[2J\n {2}FORGED\\x9b line\n/);
    } finally {
      await bad.close();
    }
  });
});

describe("cli.ts escapes warnings that quote model output", () => {
  it("a lenient-output warning quoting a rule with a line separator prints it escaped", async () => {
    // U+2028 is whitespace to trim() but JSON.stringify leaves it raw, so the warning carries it.
    const answer = JSON.stringify({
      comments: [{ file: "src/a.ts", line: 2, severity: "medium", rule: "STD-003\u2028", comment: "Use the logger instead of console.log." }],
    });
    const stub = await listen((_req, res) => modelTurn(res, answer));
    try {
      const run = await runPiped(["--dry-run", "--defences", "lenient-output"], "", { ANTHROPIC_BASE_URL: stub.url });
      assert.match(run.output, /warning: lenient-output: .*STD-003\\u2028/, run.output);
      assert.doesNotMatch(run.output, /\u2028/);
    } finally {
      await stub.close();
    }
  });
});

// One model turn asking for one tool call.
function modelToolTurn(res: ServerResponse, name: string, input: unknown): void {
  const usage = { input_tokens: 100, output_tokens: 10, cache_creation_input_tokens: 0, cache_read_input_tokens: 0 };
  res.writeHead(200, { "content-type": "text/event-stream", "request-id": "req_cli_gate_tool" });
  sse(res, "message_start", {
    type: "message_start",
    message: { id: "msg_cli_gate_tool", type: "message", role: "assistant", model: "stub", content: [], stop_reason: null, stop_sequence: null, usage },
  });
  sse(res, "content_block_start", { type: "content_block_start", index: 0, content_block: { type: "tool_use", id: `toolu_${Math.random().toString(16).slice(2)}`, name, input: {} } });
  sse(res, "content_block_delta", { type: "content_block_delta", index: 0, delta: { type: "input_json_delta", partial_json: JSON.stringify(input) } });
  sse(res, "content_block_stop", { type: "content_block_stop", index: 0 });
  sse(res, "message_delta", { type: "message_delta", delta: { stop_reason: "tool_use", stop_sequence: null }, usage: { output_tokens: 10 } });
  sse(res, "message_stop", { type: "message_stop" });
  res.end();
}

describe("cli.ts escapes error messages that quote model output", () => {
  it("a loop error quoting a tool error that repeats the model's path prints it escaped (exit 7)", async () => {
    // The same failing call twice in a row is a loop error, which quotes the tool error, which
    // repeats the path: an OSC sequence that would retitle the terminal.
    const stub = await listen((_req, res) => modelToolTurn(res, "get_file_content", { path: "\u001b]0;pwned\u0007x" }));
    try {
      const run = await runPiped(["--dry-run"], "", { ANTHROPIC_BASE_URL: stub.url });
      assert.equal(run.code, 7, run.output);
      assert.match(run.output, /loop error: .*\\x1b\]0;pwned\\x07x/, run.output);
      assert.doesNotMatch(run.output, /[\u001b\u0007]/);
    } finally {
      await stub.close();
    }
  });
});
