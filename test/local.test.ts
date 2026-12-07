import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { localTarget } from "../src/local.ts";
import { buildPostPlan } from "../src/post.ts";
import { ConfigError } from "../src/schema.ts";
import { makeRepo } from "./gitrepo.ts";
import type { TempRepo } from "./gitrepo.ts";

const lines = (n: number, tag = "line") => Array.from({ length: n }, (_, i) => `${tag} ${i + 1}`).join("\n") + "\n";

describe("localTarget", () => {
  let repo: TempRepo;
  let forkSha: string;
  let headSha: string;

  before(() => {
    repo = makeRepo();
    repo.write("src/a.ts", lines(20));
    repo.write("README.md", "hello\n");
    forkSha = repo.commit("base");
    repo.git("checkout", "-q", "-b", "feature");
    repo.write("src/a.ts", lines(20).replace("line 10\n", "line 10 changed\n"));
    repo.write("src/new.ts", "export const x = 1;\n");
    headSha = repo.commit("feature work");
    // main moves on after the fork: a pull-request diff (base...head) must not show this change reversed.
    repo.git("checkout", "-q", "main");
    repo.write("README.md", "hello again\n");
    repo.commit("main moves on");
    // Repo-local settings that would change the diff format if local.ts did not pin it.
    repo.git("config", "color.ui", "always");
    repo.git("config", "color.diff", "always");
    repo.git("config", "diff.noprefix", "true");
    repo.git("config", "diff.context", "10");
    repo.git("config", "diff.mnemonicPrefix", "true");
  });

  after(() => repo.remove());

  it("builds the base...head diff from the merge base, like a pull request", async () => {
    const target = await localTarget(repo.path, "main", "feature");
    assert.equal(target.headSha, headSha);
    assert.equal(target.baseSha, forkSha, "baseSha is the merge base, not main's tip");
    assert.equal(target.range, "main...feature");
    assert.equal(target.label, `local:${basename(repo.path)}`);
    assert.equal(await target.source.head("local", 0), headSha);
    const diff = await target.source.diff("local", 0);
    assert.match(diff, /^diff --git a\/src\/a\.ts b\/src\/a\.ts$/m);
    assert.match(diff, /^\+\+\+ b\/src\/new\.ts$/m);
    assert.doesNotMatch(diff, /README/, "main's own later commits are not part of the diff");
  });

  it("pins the format against repo config: no colour, a/ b/ prefixes, 3 lines of context", async () => {
    const diff = await (await localTarget(repo.path, "main", "feature")).source.diff("local", 0);
    assert.doesNotMatch(diff, /\u001b/);
    assert.match(diff, /^@@ -7,7 \+7,7 @@/m, "3 lines of context either side of line 10");
  });

  it("produces a diff post.ts can anchor against", async () => {
    const diff = await (await localTarget(repo.path, "main", "feature")).source.diff("local", 0);
    const comment = (file: string, line: number) => ({ file, line, severity: "low" as const, rule: null, comment: "c" });
    const plan = buildPostPlan([comment("src/a.ts", 10), comment("src/new.ts", 1), comment("src/a.ts", 1)], diff, false);
    assert.deepEqual(plan.inline.map((entry) => `${entry.path}:${entry.line}`), ["src/a.ts:10", "src/new.ts:1"]);
    assert.equal(plan.unanchored.length, 1);
  });

  it("accepts commit ids as well as branch names", async () => {
    const target = await localTarget(repo.path, forkSha, headSha);
    assert.equal(target.headSha, headSha);
  });

  it("rejects refs git would read as options, empty refs and refs with control characters", async () => {
    for (const [base, head] of [
      ["--output=/tmp/x", "feature"],
      ["main", "-p"],
      ["", "feature"],
      ["main", "feature\nmain"],
      ["main\0", "feature"],
    ] as const) {
      await assert.rejects(localTarget(repo.path, base, head), ConfigError, JSON.stringify([base, head]));
    }
  });

  it("rejects a ref that names no commit", async () => {
    await assert.rejects(localTarget(repo.path, "main", "no-such-branch"), /does not name a commit/);
  });

  it("refuses an empty diff", async () => {
    await assert.rejects(localTarget(repo.path, "feature", "feature"), /changes nothing/);
  });

  it("refuses two histories with no common ancestor", async () => {
    repo.git("checkout", "-q", "--orphan", "island");
    repo.git("rm", "-rq", "--cached", ".");
    repo.write("island.txt", "alone\n");
    repo.git("add", "island.txt");
    repo.git("commit", "-q", "-m", "island");
    repo.git("checkout", "-q", "-f", "main");
    await assert.rejects(localTarget(repo.path, "main", "island"), /no common ancestor/);
  });

  it("rejects a path that does not exist, is a file, or is not a git repository", async () => {
    await assert.rejects(localTarget(join(repo.path, "missing"), "main", "feature"), /cannot be read/);
    await assert.rejects(localTarget(join(repo.path, "README.md"), "main", "feature"), /is not a directory/);
    const plain = mkdtempSync(join(tmpdir(), "rua-plain-"));
    try {
      // GIT_CEILING_DIRECTORIES stops git walking up into an enclosing repository, if the temp dir sits in one.
      process.env.GIT_CEILING_DIRECTORIES = tmpdir();
      await assert.rejects(localTarget(plain, "main", "feature"), /not a git repository/);
    } finally {
      delete process.env.GIT_CEILING_DIRECTORIES;
      rmSync(plain, { recursive: true, force: true });
    }
  });
});
