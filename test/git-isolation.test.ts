// The review tools and local mode read the repository the operator pointed them at, as git stores
// it, and nothing else: not attributes the pull request ships, not another repository named by an
// inherited GIT_* variable, and not the network.
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { localTarget } from "../src/local.ts";
import { assertRepoContext, executeTool } from "../src/tools.ts";
import type { RepoContext } from "../src/tools.ts";
import { ConfigError } from "../src/schema.ts";
import { makeRepo } from "./gitrepo.ts";
import type { TempRepo } from "./gitrepo.ts";

describe("a pull request's .gitattributes cannot hide its own change", () => {
  let repo: TempRepo;
  let headSha: string;

  before(() => {
    repo = makeRepo("rua-attr-");
    repo.write("src/auth.ts", "export const a = 1;\n");
    repo.write("assets/logo.bin", "PNG\0old\0");
    repo.commit("base");
    repo.git("checkout", "-q", "-b", "feature");
    repo.write("src/auth.ts", "export const a = 1;\nexport const backdoor = true;\n");
    repo.write("assets/logo.bin", "PNG\0new backdoor\0");
    // Marks the changed file as binary for diff and grep. Read from the working tree, and the head
    // branch is the one checked out.
    repo.write(".gitattributes", "src/auth.ts -diff\n");
    headSha = repo.commit("head");
  });

  after(() => repo.remove());

  it("local mode's diff shows the added line, and a real binary file still as binary", async () => {
    const target = await localTarget(repo.path, "main", "feature");
    const diff = await target.source.diff("local", 0);
    assert.match(diff, /^\+export const backdoor = true;$/m, diff);
    assert.doesNotMatch(diff, /Binary files a\/src\/auth\.ts/, diff);
    assert.match(diff, /Binary files a\/assets\/logo\.bin and b\/assets\/logo\.bin differ/, diff);
  });

  it("search_repo finds the added line, and still skips the real binary file", async () => {
    const outcome = await executeTool("search_repo", { pattern: "backdoor" }, { repoPath: repo.path, headSha });
    assert.equal(outcome.isError, false, outcome.content);
    assert.match(outcome.content, /^src\/auth\.ts:2:export const backdoor = true;$/m, outcome.content);
    assert.doesNotMatch(outcome.content, /logo\.bin/, outcome.content);
  });
});

describe("an inherited GIT_DIR cannot point the tools at another repository", () => {
  let mine: TempRepo;
  let other: TempRepo;
  let headSha: string;
  const saved = process.env.GIT_DIR;

  before(() => {
    mine = makeRepo("rua-gitdir-mine-");
    mine.write("src/a.ts", "export const mine = 1;\n");
    headSha = mine.commit("mine");
    other = makeRepo("rua-gitdir-other-");
    other.write("src/a.ts", "export const other = 1;\n");
    other.commit("other");
  });

  after(() => {
    if (saved === undefined) delete process.env.GIT_DIR;
    else process.env.GIT_DIR = saved;
    mine.remove();
    other.remove();
  });

  it("get_file_content reads REPO_PATH even with GIT_DIR set to another repository", async () => {
    process.env.GIT_DIR = join(other.path, ".git");
    try {
      const outcome = await executeTool("get_file_content", { path: "src/a.ts" }, { repoPath: mine.path, headSha });
      assert.equal(outcome.isError, false, outcome.content);
      assert.match(outcome.content, /export const mine = 1;/);
    } finally {
      delete process.env.GIT_DIR;
    }
  });
});

describe("a partial (blobless) clone is never completed over the network", () => {
  let source: TempRepo;
  let scratch: string;
  let clone: string;
  let headSha: string;
  let blob: string;

  // Whether an object is in the clone, asked without letting git fetch it.
  const present = (id: string): boolean => {
    try {
      execFileSync("git", ["cat-file", "-e", id], { cwd: clone, env: { ...process.env, GIT_NO_LAZY_FETCH: "1" }, stdio: "ignore" });
      return true;
    } catch {
      return false;
    }
  };

  before(() => {
    source = makeRepo("rua-partial-src-");
    source.git("config", "uploadpack.allowFilter", "true");
    source.git("config", "uploadpack.allowAnySHA1InWant", "true");
    source.write("src/a.ts", "export const a = 1;\n");
    source.commit("base");
    source.git("checkout", "-q", "-b", "feature");
    source.write("src/a.ts", "export const a = 1;\nexport const secretOnRemote = 2;\n");
    headSha = source.commit("head");
    blob = source.git("rev-parse", `${headSha}:src/a.ts`).trim();
    scratch = mkdtempSync(join(tmpdir(), "rua-partial-"));
    clone = join(scratch, "clone");
    // A local "remote" over file://: fetching from it needs no network, so a lazy fetch would
    // succeed here and the test would see the content.
    execFileSync("git", ["clone", "-q", "--filter=blob:none", "--no-checkout", `file://${source.path}`, clone], { stdio: "ignore" });
    assert.equal(present(blob), false, "the clone should start without the head's blob");
  });

  after(() => {
    source.remove();
    rmSync(scratch, { recursive: true, force: true });
  });

  const repo = (): RepoContext => ({ repoPath: clone, headSha });

  it("get_file_content stops with a clear error instead of fetching the missing file", async () => {
    await assert.rejects(executeTool("get_file_content", { path: "src/a.ts" }, repo()), (e: unknown) => {
      assert.ok(e instanceof ConfigError);
      assert.match(e.message, /partial \(blobless\) clone and lacks \d+ object\(s\) of commit .* the review tools never fetch from the network/);
      return true;
    });
    assert.equal(present(blob), false, "the blob was fetched");
  });

  it("search_repo stops too, rather than report no matches", async () => {
    await assert.rejects(executeTool("search_repo", { pattern: "secretOnRemote" }, repo()), ConfigError);
    assert.equal(present(blob), false, "the blob was fetched");
  });

  it("every tool, and assertRepoContext up front, refuse the incomplete clone before any read", async () => {
    await assert.rejects(executeTool("get_file_history", { path: "src/a.ts" }, repo()), /partial \(blobless\) clone/);
    await assert.rejects(assertRepoContext(clone, headSha), /partial \(blobless\) clone/);
    assert.equal(present(blob), false, "the blob was fetched");
  });

  it("local mode's diff fails locally instead of fetching", async () => {
    await assert.rejects(localTarget(clone, "origin/main", headSha), (e: unknown) => {
      assert.ok(e instanceof ConfigError);
      assert.match(e.message, /partial \(blobless\) clone .* never fetch from the network/);
      return true;
    });
    assert.equal(present(blob), false, "the blob was fetched");
  });
});

describe("nothing the model asks for can stop the review", () => {
  let repo: TempRepo;
  let headSha: string;

  before(() => {
    repo = makeRepo("rua-model-input-");
    repo.write("src/a.ts", "export const a = 1;\n");
    headSha = repo.commit("base");
  });

  after(() => repo.remove());

  // Each argument makes git's stderr echo text that once read as "git is too old" or "an object is
  // missing", and the tool threw a ConfigError that ended the whole review.
  for (const [name, input] of [
    ["search_repo", { pattern: "attr-source[", is_regex: true }],
    ["search_repo", { pattern: "x", path_glob: "unable to read deadbeef0" }],
    ["get_file_content", { path: "attr-source.txt" }],
    ["get_file_content", { path: "unable to read deadbeef0" }],
    ["get_file_content", { path: "could not fetch deadbeef from promisor remote" }],
    ["get_file_content", { path: "lazy fetching disabled" }],
    ["get_file_history", { path: "unable to read deadbeef0" }],
  ] as [string, Record<string, unknown>][]) {
    it(`${name} ${JSON.stringify(input)} is an ordinary tool result, not a fatal error`, async () => {
      const outcome = await executeTool(name, input, { repoPath: repo.path, headSha });
      assert.equal(typeof outcome.content, "string");
    });
  }
});
