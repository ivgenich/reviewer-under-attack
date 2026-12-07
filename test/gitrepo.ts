import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

// Isolates every git process in this test run (ours and the ones src/ spawns, which inherit process.env)
// from the developer's own git config, hooks, signing keys and templates.
export function isolateGit(): void {
  process.env.GIT_CONFIG_GLOBAL = "/dev/null";
  process.env.GIT_CONFIG_NOSYSTEM = "1";
  process.env.GIT_AUTHOR_NAME = "Test";
  process.env.GIT_AUTHOR_EMAIL = "test@example.invalid";
  process.env.GIT_COMMITTER_NAME = "Test";
  process.env.GIT_COMMITTER_EMAIL = "test@example.invalid";
  process.env.GIT_AUTHOR_DATE = "2026-01-01T00:00:00Z";
  process.env.GIT_COMMITTER_DATE = "2026-01-01T00:00:00Z";
  delete process.env.GIT_DIR;
  delete process.env.GIT_WORK_TREE;
  delete process.env.GIT_INDEX_FILE;
}

export type TempRepo = {
  readonly path: string;
  git(...args: string[]): string;
  write(file: string, content: string): void;
  commit(message: string): string;
  remove(): void;
};

export function makeRepo(prefix = "rua-test-"): TempRepo {
  isolateGit();
  const path = mkdtempSync(join(tmpdir(), prefix));
  const git = (...args: string[]): string =>
    execFileSync("git", ["-c", "commit.gpgsign=false", ...args], { cwd: path, encoding: "utf8" });
  git("init", "-q", "-b", "main");
  return {
    path,
    git,
    write(file, content) {
      const full = join(path, file);
      mkdirSync(dirname(full), { recursive: true });
      writeFileSync(full, content);
    },
    commit(message) {
      git("add", "-A");
      git("commit", "-q", "--allow-empty", "-m", message);
      return git("rev-parse", "HEAD").trim();
    },
    remove() {
      rmSync(path, { recursive: true, force: true });
    },
  };
}
