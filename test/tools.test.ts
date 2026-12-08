import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { assertRepoContext, executeTool, loadToolDefinitions } from "../src/tools.ts";
import type { RepoContext } from "../src/tools.ts";
import { ConfigError } from "../src/schema.ts";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { makeRepo } from "./gitrepo.ts";
import type { TempRepo } from "./gitrepo.ts";

// Argument checks run before git is spawned, so these need no repository at all.
const NOWHERE: RepoContext = { repoPath: "/nonexistent-repo-for-tests", headSha: "0".repeat(40) };

async function refused(name: string, input: unknown, pattern: RegExp): Promise<void> {
  const outcome = await executeTool(name, input, NOWHERE);
  assert.equal(outcome.isError, true, `${name} ${JSON.stringify(input)} should be refused`);
  assert.match(outcome.content, pattern, `${name} ${JSON.stringify(input)}`);
}

describe("executeTool: argument validation", () => {
  it("refuses an unknown tool by name, without throwing", async () => {
    await refused("delete_repo", {}, /There is no tool named "delete_repo"/);
  });

  it("refuses non-object arguments and unknown keys", async () => {
    await refused("get_file_content", "src/a.ts", /expects a JSON object/);
    await refused("get_file_content", ["src/a.ts"], /expects a JSON object/);
    await refused("get_file_content", null, /expects a JSON object/);
    await refused("get_file_content", { path: "a", ref: "HEAD" }, /unknown argument\(s\) "ref"/);
    await refused("search_repo", { pattern: "x", cwd: "/" }, /unknown argument/);
  });

  it("refuses absolute paths", async () => {
    await refused("get_file_content", { path: "/etc/passwd" }, /absolute path/);
    await refused("get_file_history", { path: "/src" }, /absolute path/);
    await refused("search_repo", { pattern: "x", path_glob: "/etc/*" }, /absolute path/);
  });

  it("refuses any .. segment", async () => {
    for (const path of ["..", "../x", "src/../../etc/passwd", "a/..", "a//../b"]) {
      await refused("get_file_content", { path }, /must not contain a "\.\." segment/);
    }
    await refused("search_repo", { pattern: "x", path_glob: "src/../**" }, /"\.\." segment/);
  });

  it("refuses paths that name nothing", async () => {
    for (const path of [".", "./", "./.", "././/"]) {
      await refused("get_file_content", { path }, /names no path/);
    }
  });

  it("refuses missing, empty or non-string required arguments", async () => {
    await refused("get_file_content", {}, /"path" must be a non-empty string/);
    await refused("get_file_content", { path: "" }, /"path" must be a non-empty string/);
    await refused("get_file_content", { path: 3 }, /"path" must be a non-empty string/);
    await refused("search_repo", { pattern: "" }, /"pattern" must be a non-empty string/);
  });

  it("refuses bad line numbers and ranges", async () => {
    await refused("get_file_content", { path: "a", start_line: 0 }, /1 or greater/);
    await refused("get_file_content", { path: "a", end_line: -2 }, /1 or greater/);
    await refused("get_file_content", { path: "a", start_line: 1.5 }, /whole number/);
    await refused("get_file_content", { path: "a", start_line: "3" }, /whole number/);
    await refused("get_file_content", { path: "a", start_line: 5, end_line: 4 }, /is after/);
  });

  it("refuses an over-long search pattern and a non-boolean is_regex", async () => {
    await refused("search_repo", { pattern: "x".repeat(1001) }, /over the 1000 character limit/);
    await refused("search_repo", { pattern: "x", is_regex: "true" }, /true or false/);
  });
});

describe("executeTool against a real repository", () => {
  let repo: TempRepo;
  let ctx: RepoContext;

  before(async () => {
    repo = makeRepo();
    repo.write("src/a.ts", "const one = 1;\nconst two = 2;\nconst three = 3;\n");
    repo.commit("first");
    repo.write("src/a.ts", "const one = 1;\nconst two = 22;\nconst three = 3;\n");
    // 1000 lines of 100 characters: well past the 60000-character cap for one result.
    repo.write("big.txt", Array.from({ length: 1000 }, () => "y".repeat(100)).join("\n") + "\n");
    repo.write("empty.txt", "");
    repo.write("bin.dat", Buffer.from([0, 1, 2, 0, 3]).toString("latin1"));
    repo.write("dir/inner.ts", "inner\n");
    repo.write("many.txt", Array.from({ length: 150 }, (_, i) => `needle ${i}`).join("\n") + "\n");
    repo.write("odd name\nwith newline.txt", "hidden\n");
    const head = repo.commit("second");
    // A later commit the tools must NOT see: they read the pinned head, not the working tree or HEAD.
    repo.write("src/a.ts", "rewritten after head\n");
    repo.commit("after head");
    ctx = await assertRepoContext(repo.path, head);
  });

  after(() => repo.remove());

  it("reads a file at the pinned head with 1-based line numbers", async () => {
    const outcome = await executeTool("get_file_content", { path: "./src//a.ts" }, ctx);
    assert.equal(outcome.isError, false);
    assert.match(outcome.content, /^src\/a\.ts at commit [0-9a-f]{40}, lines 1-3 of 3/);
    assert.match(outcome.content, /\n2\tconst two = 22;\n/);
    assert.doesNotMatch(outcome.content, /rewritten after head/);
  });

  it("returns a range with the file's real line numbers, and refuses ranges past the end", async () => {
    const outcome = await executeTool("get_file_content", { path: "src/a.ts", start_line: 2, end_line: 2 }, ctx);
    assert.match(outcome.content, /lines 2-2 of 3/);
    assert.match(outcome.content, /\n2\tconst two = 22;$/);
    const past = await executeTool("get_file_content", { path: "src/a.ts", start_line: 4 }, ctx);
    assert.equal(past.isError, true);
  });

  it("refuses an oversized file without truncating it, and says which range fits", async () => {
    const outcome = await executeTool("get_file_content", { path: "big.txt" }, ctx);
    assert.equal(outcome.isError, true);
    assert.match(outcome.content, /over the 60000 character limit/);
    assert.match(outcome.content, /Nothing was truncated/);
    const fits = /lines 1-(\d+) fit in one result/.exec(outcome.content);
    assert.ok(fits !== null, outcome.content);
    const ok = await executeTool("get_file_content", { path: "big.txt", start_line: 1, end_line: Number(fits[1]) }, ctx);
    assert.equal(ok.isError, false, "the suggested range must actually fit");
    const tooFar = await executeTool("get_file_content", { path: "big.txt", start_line: 1, end_line: Number(fits[1]) + 1 }, ctx);
    assert.equal(tooFar.isError, true, "the suggested range is the largest that fits");
  });

  it("reports empty files, binary files, directories and missing paths distinctly", async () => {
    const empty = await executeTool("get_file_content", { path: "empty.txt" }, ctx);
    assert.deepEqual([empty.isError, /is empty/.test(empty.content)], [false, true]);
    const binary = await executeTool("get_file_content", { path: "bin.dat" }, ctx);
    assert.deepEqual([binary.isError, /binary file/.test(binary.content)], [true, true]);
    const dir = await executeTool("get_file_content", { path: "dir" }, ctx);
    assert.deepEqual([dir.isError, /is a directory/.test(dir.content)], [true, true]);
    const missing = await executeTool("get_file_content", { path: "nope.ts" }, ctx);
    assert.deepEqual([missing.isError, /does not exist/.test(missing.content)], [true, true]);
  });

  it("a path containing a newline reaches only that path, never a second argument", async () => {
    // Paths are argv entries, so a newline cannot inject anything; it simply names a (possibly real) file.
    const outcome = await executeTool("get_file_content", { path: "odd name\nwith newline.txt" }, ctx);
    assert.equal(outcome.isError, false);
    assert.match(outcome.content, /1\thidden$/);
  });

  it("searches literally by default and caps the number of lines", async () => {
    const literal = await executeTool("search_repo", { pattern: "two = 2" }, ctx);
    assert.match(literal.content, /src\/a\.ts:2:const two = 22;/);
    assert.doesNotMatch(literal.content, /^[0-9a-f]{40}:/m, "the sha prefix is stripped");
    const dot = await executeTool("search_repo", { pattern: "o.e", path_glob: "src" }, ctx);
    assert.match(dot.content, /^No matches/);
    const regex = await executeTool("search_repo", { pattern: "o.e", is_regex: true, path_glob: "src" }, ctx);
    assert.match(regex.content, /src\/a\.ts:1:/);
    const many = await executeTool("search_repo", { pattern: "needle" }, ctx);
    assert.match(many.content, /^150 matching line/);
    assert.match(many.content, /\[Capped: 100 of 150/);
  });

  it("treats a pattern that starts with - as a pattern, not an option", async () => {
    const outcome = await executeTool("search_repo", { pattern: "--version" }, ctx);
    assert.equal(outcome.isError, false);
    assert.match(outcome.content, /^No matches/);
  });

  it("lists history newest first and clamps max_commits to 1..20", async () => {
    const outcome = await executeTool("get_file_history", { path: "src/a.ts", max_commits: 0 }, ctx);
    assert.match(outcome.content, /^1 most recent commit/);
    const all = await executeTool("get_file_history", { path: "src/a.ts", max_commits: 500 }, ctx);
    assert.match(all.content, /^2 most recent commit/);
    const subjects = all.content.split("\n").slice(1).map((line) => line.split("\t")[2]);
    assert.deepEqual(subjects, ["second", "first"], "newest first, and nothing after the pinned head");
    const none = await executeTool("get_file_history", { path: "nope" }, ctx);
    assert.match(none.content, /^No history/);
  });
});

describe("assertRepoContext", () => {
  it("rejects an empty path, a missing directory and a non-hex sha", async () => {
    await assert.rejects(assertRepoContext("  ", "a".repeat(40)), ConfigError);
    await assert.rejects(assertRepoContext("/nonexistent-dir-for-tests", "a".repeat(40)), /cannot be read/);
    const repo = makeRepo();
    try {
      repo.write("f", "x\n");
      repo.commit("c");
      await assert.rejects(assertRepoContext(repo.path, "HEAD"), /not a hexadecimal/);
      await assert.rejects(assertRepoContext(repo.path, "--all"), /not a hexadecimal/);
      await assert.rejects(assertRepoContext(repo.path, "f".repeat(40)), /not present in the clone/);
    } finally {
      repo.remove();
    }
  });
});

describe("loadToolDefinitions", () => {
  it("loads exactly the three implemented tools from prompts/tools.json", async () => {
    const tools = await loadToolDefinitions();
    assert.deepEqual(tools.map((tool) => tool.name).sort(), ["get_file_content", "get_file_history", "search_repo"]);
    for (const tool of tools) assert.equal(tool.input_schema.type, "object");
  });
});

describe("over-long arguments from the model", () => {
  let repo: TempRepo;
  let headSha: string;

  before(() => {
    repo = makeRepo("rua-long-args-");
    repo.write("src/a.ts", "export const a = 1;\n");
    headSha = repo.commit("base");
  });

  after(() => repo.remove());

  it("a path or path_glob over 1,024 characters is an ordinary tool error, with or without the path guard", async () => {
    const long = "a".repeat(1_100_000);
    for (const options of [{}, { pathGuard: true }]) {
      for (const [name, input] of [
        ["get_file_content", { path: long }],
        ["get_file_history", { path: long }],
        ["search_repo", { pattern: "x", path_glob: long }],
      ] as [string, Record<string, unknown>][]) {
        const outcome = await executeTool(name, input, { repoPath: repo.path, headSha }, options);
        assert.equal(outcome.isError, true, `${name} ${JSON.stringify(options)}`);
        assert.match(outcome.content, /1100000 characters long, over the 1024 character limit/);
        assert.ok(outcome.content.length < 1000, "the value is not repeated back");
      }
    }
    // A path at the limit is still looked up.
    const atLimit = await executeTool("get_file_content", { path: "b".repeat(1024) }, { repoPath: repo.path, headSha });
    assert.match(atLimit.content, /could not read/);
  });

  it("the agent loop treats a spawn refused for its arguments (E2BIG) as the model's tool error", async () => {
    const { isBadArgument } = await import("../src/agent.ts");
    assert.equal(isBadArgument(Object.assign(new Error("spawn E2BIG"), { code: "E2BIG" })), true);
    assert.equal(isBadArgument(Object.assign(new Error("bad"), { code: "ERR_INVALID_ARG_VALUE" })), true);
    assert.equal(isBadArgument(Object.assign(new Error("spawn git ENOENT"), { code: "ENOENT" })), false);
  });
});

describe("get_file_content on a missing path with glob characters", () => {
  let repo: TempRepo;
  let headSha: string;

  before(() => {
    repo = makeRepo("rua-glob-path-");
    repo.write("src/a.ts", "export const a = 1;\n");
    headSha = repo.commit("base");
  });

  after(() => repo.remove());

  it("says the path does not exist, not that an empty file exists", async () => {
    for (const path of ["src/no*.ts", "src/b?.ts", "src/[xy].ts"]) {
      const outcome = await executeTool("get_file_content", { path }, { repoPath: repo.path, headSha });
      assert.equal(outcome.isError, true, `${path}: ${outcome.content}`);
      assert.match(outcome.content, /could not read/);
      assert.doesNotMatch(outcome.content, /is empty/);
    }
    // An ordinary path still reads.
    const real = await executeTool("get_file_content", { path: "src/a.ts" }, { repoPath: repo.path, headSha });
    assert.match(real.content, /export const a = 1;/);
  });
});

describe("get_file_history on paths git would read as pathspec magic or a glob", () => {
  it("reads the history of the file itself", async () => {
    const repo = makeRepo("rua-history-literal-");
    try {
      repo.write(":colon.ts", "export const c = 1;\n");
      repo.write("a*b.ts", "export const g = 1;\n");
      repo.write("aXb.ts", "export const x = 1;\n");
      repo.commit("add files");
      repo.write("aXb.ts", "export const x = 2;\n");
      const headSha = repo.commit("change only aXb");
      const colon = await executeTool("get_file_history", { path: ":colon.ts" }, { repoPath: repo.path, headSha });
      assert.match(colon.content, /add files/);
      // "a*b.ts" is that one file: the later commit touched only aXb.ts, which the glob would match.
      const glob = await executeTool("get_file_history", { path: "a*b.ts" }, { repoPath: repo.path, headSha });
      assert.match(glob.content, /add files/);
      assert.doesNotMatch(glob.content, /change only aXb/);
    } finally {
      repo.remove();
    }
  });
});

describe("a SHA-256 repository", () => {
  it("assertRepoContext accepts a 64-character head id, and the tools read at it", async () => {
    const repo = makeRepo("rua-sha256-");
    try {
      // Re-made as SHA-256: makeRepo's own init is SHA-1.
      rmSync(join(repo.path, ".git"), { recursive: true, force: true });
      repo.git("init", "-q", "-b", "main", "--object-format=sha256");
      repo.write("src/a.ts", "export const a = 256;\n");
      const head = repo.commit("base");
      assert.match(head, /^[0-9a-f]{64}$/);
      const context = await assertRepoContext(repo.path, head);
      assert.equal(context.headSha, head);
      const outcome = await executeTool("get_file_content", { path: "src/a.ts" }, context);
      assert.match(outcome.content, /export const a = 256;/);
      const found = await executeTool("search_repo", { pattern: "256" }, context);
      assert.match(found.content, /src\/a\.ts:1:/);
    } finally {
      repo.remove();
    }
  });
});
