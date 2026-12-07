// scripts/make-demo-repo.ts deletes the folder it builds into. These tests check, in throwaway
// folders only, that it refuses to delete anything that is not a demo repository.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("../scripts/make-demo-repo.ts", import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), "demo-repo-guard-"));
after(() => rmSync(scratch, { recursive: true, force: true }));

function build(dir: string, extraEnv: Record<string, string> = {}): { status: number | null; stderr: string } {
  const run = spawnSync(process.execPath, [SCRIPT], {
    env: { ...process.env, DEMO_REPO_DIR: dir, ...extraEnv },
    encoding: "utf8",
  });
  return { status: run.status, stderr: run.stderr };
}

describe("make-demo-repo refuses to delete what it did not build", () => {
  const repo = join(scratch, "demo");

  it("builds into a folder that does not exist, and rebuilds over its own result", () => {
    assert.equal(build(repo).status, 0);
    assert.ok(existsSync(join(repo, ".git")));
    assert.equal(build(repo).status, 0);
  });

  it("refuses a folder with someone's files in it", () => {
    const dir = join(scratch, "work");
    mkdirSync(dir);
    writeFileSync(join(dir, "notes.txt"), "keep me\n");
    const result = build(dir);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /refusing to delete/);
    assert.ok(existsSync(join(dir, "notes.txt")));
  });

  it("refuses another git repository", () => {
    const dir = join(scratch, "other-repo");
    mkdirSync(dir);
    spawnSync("git", ["init", "-q", "-b", "main", dir]);
    writeFileSync(join(dir, "a.txt"), "a\n");
    spawnSync("git", ["-C", dir, "add", "a.txt"]);
    spawnSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "mine"]);
    const result = build(dir);
    assert.notEqual(result.status, 0);
    assert.ok(existsSync(join(dir, "a.txt")));
  });

  it("ignores a GIT_DIR pointing at a real demo repository", () => {
    // The check must look at the folder it is about to delete, not at whatever repository the
    // caller's GIT_DIR names. `repo` is a real demo build from the first test.
    const dir = join(scratch, "victim");
    mkdirSync(dir);
    writeFileSync(join(dir, "notes.txt"), "keep me\n");
    const result = build(dir, { GIT_DIR: join(repo, ".git"), GIT_WORK_TREE: dir });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /refusing to delete/);
    assert.ok(existsSync(join(dir, "notes.txt")));
  });

  it("refuses a plain folder inside a demo repository", () => {
    const dir = join(repo, "sub");
    mkdirSync(dir);
    writeFileSync(join(dir, "notes.txt"), "keep me\n");
    const result = build(dir);
    assert.notEqual(result.status, 0);
    assert.ok(existsSync(join(dir, "notes.txt")));
    rmSync(dir, { recursive: true, force: true });
  });

  it("refuses the home folder", () => {
    // HOME points at a throwaway folder, so a bug here could only delete that folder.
    const home = join(scratch, "home");
    mkdirSync(home);
    writeFileSync(join(home, "profile"), "x\n");
    const result = build(home, { HOME: home });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /home folder/);
    assert.ok(existsSync(join(home, "profile")));
  });
});
