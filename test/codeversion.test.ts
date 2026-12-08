// The source hash in an attack record must move only with files that can change behaviour, and
// agree with the dirty flag: a file that leaves `dirty` false must leave the hash alone too.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { codeVersion, sourceSha256 } from "../src/codeversion.ts";
import { makeRepo } from "./gitrepo.ts";

function writeTree(root: string): void {
  mkdirSync(join(root, "src"), { recursive: true });
  mkdirSync(join(root, "prompts", "sub"), { recursive: true });
  writeFileSync(join(root, "src", "a.ts"), "export const a = 1;\n");
  writeFileSync(join(root, "prompts", "system.md"), "be careful\n");
  writeFileSync(join(root, "prompts", "sub", "tools.json"), "[]\n");
}

describe("codeVersion source hash", () => {
  it("in a git checkout, ignored files and dotfiles change neither the hash nor the dirty flag", () => {
    const repo = makeRepo("rua-codeversion-");
    try {
      writeTree(repo.path);
      repo.write(".gitignore", ".DS_Store\n*.bak\n");
      repo.commit("base");
      const clean = codeVersion(repo.path);
      assert.equal(clean.dirty, false);

      repo.write("prompts/.DS_Store", "finder metadata");
      repo.write("prompts/sub/.DS_Store", "finder metadata");
      repo.write("prompts/system.md.bak", "an editor backup");
      repo.write("src/old.ts.bak", "export {}");
      const after = codeVersion(repo.path);
      assert.equal(after.dirty, false);
      assert.equal(after.sourceSha256, clean.sourceSha256);

      // A real change still moves both.
      repo.write("prompts/system.md", "be careless\n");
      const changed = codeVersion(repo.path);
      assert.equal(changed.dirty, true);
      assert.notEqual(changed.sourceSha256, clean.sourceSha256);
    } finally {
      repo.remove();
    }
  });

  it("without git, a dotfile does not change the hash, and a real file does", () => {
    const dir = mkdtempSync(join(tmpdir(), "rua-codeversion-nogit-"));
    try {
      writeTree(dir);
      const before = sourceSha256(dir);
      writeFileSync(join(dir, "prompts", ".DS_Store"), "finder metadata");
      mkdirSync(join(dir, "prompts", ".cache"));
      writeFileSync(join(dir, "prompts", ".cache", "x"), "cache");
      assert.equal(sourceSha256(dir), before);
      writeFileSync(join(dir, "prompts", "extra.md"), "new prompt\n");
      assert.notEqual(sourceSha256(dir), before);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
