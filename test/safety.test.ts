// The safety argument, enforced by code instead of by a grep someone has to remember to run.
//
// The rule (the header comments of src/attack.ts and src/attackrun.ts, and the attackcli usage
// text):
//   - Exactly one module performs a GitHub write: the module holding the "POST" literal, src/post.ts.
//   - Only src/cli.ts may import its poster. src/attackrun.ts may import post.ts for buildPostPlan, a
//     pure function, and nothing else. No module re-exports post.ts.
//   - The approval gate (src/confirm.ts) has no network access and does not import the poster; cli.ts
//     is the only module that imports the gate.
//   - The adversarial harness's pure core (src/attack.ts) is on no import graph that reaches the write,
//     and no attack module reaches the approval gate.
//   - Entry points (*cli.ts) are imported by nothing.
//
// The graph is built from the TypeScript AST of every file under src/, recursively, following every
// runtime edge: static imports, side-effect imports, re-exports and dynamic import() of a literal.
// `import type` is the only form treated as erased: under verbatimModuleSyntax and Node's type
// stripping, `import { type X } from "m"` still loads "m". Anything the parser cannot follow
// (a computed import(), require, createRequire, a relative import that leaves src/, a non-.ts code file)
// is itself a violation, so splitting or disguising a module cannot quietly take it out of the graph.
// The same goes for the runtime ways to reach a module or the network without an import: getBuiltinModule,
// process.binding / dlopen, eval, Function, the global object used as anything but `globalThis.name` or
// `globalThis["literal"]` (so no Reflect.get(globalThis, ...) and no computed keys), a fetch `method:` that
// is not a plain string literal, and a write verb assembled by `+` or a template (see evasionOf below).

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import { join, posix, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const SRC = fileURLToPath(new URL("../src/", import.meta.url));

type Edge = {
  readonly to: string; // a src-relative path for internal modules, the bare specifier for external ones
  readonly internal: boolean;
  readonly runtime: boolean;
  readonly reexport: boolean;
  readonly names: readonly string[] | "*"; // value bindings taken; "*" for namespace, export *, import()
  readonly line: number;
};

type ModuleInfo = {
  readonly edges: Edge[];
  readonly writeVerbs: string[]; // HTTP write verbs appearing as a whole string literal
  readonly fetchRefs: number[]; // lines that reference the global fetch
  readonly problems: string[];
};

type Graph = Map<string, ModuleInfo>;

const WRITE_VERBS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const CODE_EXT = /\.(?:[cm]?[jt]sx?)$/;

function analyze(files: ReadonlyMap<string, string>): Graph {
  const graph: Graph = new Map();
  for (const [file, text] of files) {
    const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const info: ModuleInfo = { edges: [], writeVerbs: [], fetchRefs: [], problems: [] };
    const lineOf = (node: ts.Node) => source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;

    const addEdge = (spec: string, node: ts.Node, runtime: boolean, reexport: boolean, names: readonly string[] | "*") => {
      const line = lineOf(node);
      if (spec.startsWith(".")) {
        const to = posix.normalize(posix.join(posix.dirname(file), spec));
        if (to.startsWith("../")) info.problems.push(`${file}:${line} imports ${spec}, outside src/`);
        else if (!files.has(to)) info.problems.push(`${file}:${line} imports ${spec}, which is not a .ts file under src/`);
        info.edges.push({ to, internal: true, runtime, reexport, names, line });
      } else {
        info.edges.push({ to: spec, internal: false, runtime, reexport, names, line });
      }
    };

    const shadowed = locallyDeclared(source);
    const visit = (node: ts.Node): void => {
      const evasion = evasionOf(node, shadowed);
      if (evasion !== null) info.problems.push(`${file}:${lineOf(node)} ${evasion}`);
      const folded = node.parent !== undefined && isConcatRoot(node) ? foldString(node) : null;
      if (folded !== null && WRITE_VERBS.has(folded.trim().toUpperCase())) {
        info.writeVerbs.push(`${folded.trim().toUpperCase()}@${lineOf(node)} (built by concatenation)`);
      }
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
        const clause = node.importClause;
        let names: string[] | "*" = [];
        if (clause !== undefined) {
          const taken: string[] = [];
          if (clause.name !== undefined) taken.push("default");
          const bindings = clause.namedBindings;
          if (bindings !== undefined && ts.isNamespaceImport(bindings)) names = "*";
          else if (bindings !== undefined) {
            for (const element of bindings.elements) {
              if (!element.isTypeOnly) taken.push((element.propertyName ?? element.name).text);
            }
          }
          if (names !== "*") names = taken;
        }
        addEdge(node.moduleSpecifier.text, node, clause?.isTypeOnly !== true, false, names);
      } else if (ts.isExportDeclaration(node) && node.moduleSpecifier !== undefined) {
        if (!ts.isStringLiteral(node.moduleSpecifier)) {
          info.problems.push(`${file}:${lineOf(node)} re-exports from a non-literal specifier`);
        } else {
          const clause = node.exportClause;
          const names =
            clause === undefined || ts.isNamespaceExport(clause)
              ? "*"
              : clause.elements.filter((e) => !e.isTypeOnly).map((e) => (e.propertyName ?? e.name).text);
          addEdge(node.moduleSpecifier.text, node, !node.isTypeOnly, true, names);
        }
      } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
        info.problems.push(`${file}:${lineOf(node)} uses import = require(), which this check does not follow`);
      } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const arg = node.arguments[0];
        if (arg !== undefined && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))) {
          addEdge(arg.text, node, true, false, "*");
        } else {
          info.problems.push(`${file}:${lineOf(node)} has a computed import(), which this check cannot follow`);
        }
      } else if (ts.isIdentifier(node) && (node.text === "require" || node.text === "createRequire")) {
        info.problems.push(`${file}:${lineOf(node)} references ${node.text}, which this check does not follow`);
      } else if ((ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && !ts.isLiteralTypeNode(node.parent)) {
        // Case-insensitive because fetch normalises "post" to POST. Type positions (Outcome["post"]) are not values.
        const verb = node.text.trim().toUpperCase();
        if (WRITE_VERBS.has(verb)) info.writeVerbs.push(`${verb}@${lineOf(node)}`);
      } else if (ts.isIdentifier(node) && node.text === "fetch") {
        const parent = node.parent;
        // `x.fetch` is someone else's property; `fetch(...)`, `const f = fetch` and `globalThis.fetch` are the global.
        const isOtherProperty =
          (ts.isPropertyAccessExpression(parent) &&
            parent.name === node &&
            !(ts.isIdentifier(parent.expression) && /^(globalThis|global|window|self)$/.test(parent.expression.text))) ||
          (ts.isPropertyAssignment(parent) && parent.name === node) ||
          ts.isPropertySignature(parent) ||
          ts.isMethodDeclaration(parent);
        if (!isOtherProperty) info.fetchRefs.push(lineOf(node));
      } else if (
        ts.isElementAccessExpression(node) &&
        (ts.isStringLiteral(node.argumentExpression) || ts.isNoSubstitutionTemplateLiteral(node.argumentExpression)) &&
        node.argumentExpression.text === "fetch"
      ) {
        info.fetchRefs.push(lineOf(node));
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
    graph.set(file, info);
  }
  return graph;
}

// ---- Ways to reach the network or a process without an import or a plain `fetch` ----
//
// The import graph above only sees what a module imports. Node also hands out built-in modules and raw
// bindings at runtime, and the global object can be indexed with a computed name, so each of those is a
// violation in itself, wherever it appears: nothing in src/ needs any of them.

// The global object and `process`, by every name they go by.
const GLOBAL_OBJECTS = /^(?:globalThis|global|window|self|process)$/;
// Names that load code or modules at runtime. Flagged as identifiers, property names and string keys.
const LOADER_NAMES = new Set(["getBuiltinModule", "dlopen", "_linkedBinding", "eval", "Function"]);
// process.binding is old raw-binding access; "binding" alone is too common a word, so only on process.
const PROCESS_ONLY_NAMES = new Set(["binding"]);

const isLiteralKey = (node: ts.Node): node is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral | ts.NumericLiteral =>
  ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isNumericLiteral(node);

/** A string built only from literals with `+` or a template, folded to its value; null if any part is not a literal. */
function foldString(node: ts.Node): string | null {
  if (ts.isParenthesizedExpression(node)) return foldString(node.expression);
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = foldString(node.left);
    const right = foldString(node.right);
    return left === null || right === null ? null : left + right;
  }
  if (ts.isTemplateExpression(node)) {
    let out = node.head.text;
    for (const span of node.templateSpans) {
      const part = foldString(span.expression);
      if (part === null) return null;
      out += part + span.literal.text;
    }
    return out;
  }
  return null;
}

/** The outermost node of a `+` chain or a template, so a fold is reported once, not at every sub-expression. */
function isConcatRoot(node: ts.Node): boolean {
  const isConcat = (n: ts.Node) =>
    (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.PlusToken) || ts.isTemplateExpression(n);
  if (!isConcat(node)) return false;
  let parent = node.parent;
  while (ts.isParenthesizedExpression(parent)) parent = parent.parent;
  return !isConcat(parent);
}

// Node has no `window` or `self` global, so a module may use either as an ordinary local name
// (comment-check.ts has `const window = text.slice(...)`). A file that declares one of them is
// using its own variable, not the global. globalThis, global and process cannot be allowed this
// way: they are real globals in Node, and redeclaring them is itself suspicious.
const SHADOWABLE = new Set(["window", "self"]);

function locallyDeclared(source: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  const walk = (node: ts.Node): void => {
    if ((ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isBindingElement(node)) &&
        ts.isIdentifier(node.name) && SHADOWABLE.has(node.name.text)) {
      names.add(node.name.text);
    }
    ts.forEachChild(node, walk);
  };
  walk(source);
  return names;
}

/** Why this node is a way around the import graph, or null if it is not one. */
function evasionOf(node: ts.Node, shadowed: ReadonlySet<string>): string | null {
  // eval, Function, getBuiltinModule, dlopen, _linkedBinding: as a name anywhere (call, property, destructuring).
  if (ts.isIdentifier(node) && LOADER_NAMES.has(node.text)) {
    const parent = node.parent;
    // `Function` as a type (`x: Function`) loads nothing; every value use does.
    if (node.text === "Function" && ts.isTypeReferenceNode(parent)) return null;
    return `uses ${node.text}, which can load code or a built-in module without an import`;
  }
  if ((ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && LOADER_NAMES.has(node.text)) {
    return `has the string "${node.text}", a way to reach a loader by name`;
  }
  // process.binding / process["binding"] / const { binding } = process
  if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "process" && PROCESS_ONLY_NAMES.has(node.name.text)) {
    return `uses process.${node.name.text}, raw access to Node's internals`;
  }
  if (ts.isVariableDeclaration(node) && ts.isObjectBindingPattern(node.name) && node.initializer !== undefined &&
      ts.isIdentifier(node.initializer) && GLOBAL_OBJECTS.test(node.initializer.text)) {
    return `destructures ${node.initializer.text}, which hides which of its members it takes`;
  }
  // The global object or process used as a value other than `x.name` or `x["literal"]`: aliased, passed to
  // Reflect.get / Object.getOwnPropertyDescriptor, spread, or indexed with a computed key.
  if (ts.isIdentifier(node) && GLOBAL_OBJECTS.test(node.text) && !shadowed.has(node.text)) {
    const parent = node.parent;
    const isName =
      (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
      ((ts.isPropertyAssignment(parent) || ts.isPropertyDeclaration(parent) || ts.isPropertySignature(parent) ||
        ts.isMethodDeclaration(parent) || ts.isBindingElement(parent) || ts.isVariableDeclaration(parent) ||
        ts.isParameter(parent) || ts.isFunctionDeclaration(parent)) && parent.name === node) ||
      ts.isQualifiedName(parent) || ts.isTypeQueryNode(parent);
    if (isName) return null;
    // `process.env`, `globalThis.fetch`: a named member. process.binding is reported at the access itself.
    if (ts.isPropertyAccessExpression(parent) && parent.expression === node) return null;
    if (ts.isElementAccessExpression(parent) && parent.expression === node) {
      const key = parent.argumentExpression;
      if (!isLiteralKey(key)) return `indexes ${node.text} with a computed key, which can name anything, fetch included`;
      if (node.text === "process" && PROCESS_ONLY_NAMES.has(key.text)) return `uses process["${key.text}"], raw access to Node's internals`;
      return null;
    }
    return `uses ${node.text} as a value (aliased, passed or spread), which hides what is taken from it`;
  }
  // A fetch method that is not a plain literal could be "PO" + "ST" or a variable: the verb would be invisible.
  if (ts.isPropertyAssignment(node) && propertyNameText(node.name) === "method" && !isLiteralKey(node.initializer)) {
    return "sets method: to a value that is not a plain string literal, so the HTTP verb cannot be checked";
  }
  if (ts.isShorthandPropertyAssignment(node) && node.name.text === "method") {
    return "sets method from a variable, so the HTTP verb cannot be checked";
  }
  // (() => {}).constructor("code") is Function by another name.
  if (ts.isPropertyAccessExpression(node) && node.name.text === "constructor" && ts.isCallExpression(node.parent) && node.parent.expression === node) {
    return "calls .constructor(...), which on a function is Function by another name";
  }
  return null;
}

function propertyNameText(name: ts.PropertyName): string | null {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) return name.text;
  if (ts.isComputedPropertyName(name)) return foldString(name.expression);
  return null;
}

/** Every internal module reachable from `start` along runtime edges, including `start`. */
function closure(graph: Graph, start: string): Set<string> {
  const seen = new Set<string>([start]);
  const queue = [start];
  while (queue.length > 0) {
    const file = queue.shift() as string;
    for (const edge of graph.get(file)?.edges ?? []) {
      if (edge.internal && edge.runtime && !seen.has(edge.to)) {
        seen.add(edge.to);
        queue.push(edge.to);
      }
    }
  }
  return seen;
}

const POSTER = "post.ts";
const GATE = "confirm.ts";
const READER = "github.ts";
const ONLY_POSTER_USER = "cli.ts";
// attackrun.ts takes buildPostPlan for the anchoring counts (its import-site comment explains why).
const LIMITED_POSTER_IMPORTS: ReadonlyMap<string, ReadonlySet<string>> = new Map([["attackrun.ts", new Set(["buildPostPlan"])]]);
// The modules allowed to have the poster in their runtime closure: the reviewer CLI, and the harness that
// loads post.ts for buildPostPlan (with its CLI). Everything else must not even load it.
// bench.ts drives the harness exactly like attackcli.ts does, so it inherits the same allowance.
const MAY_LOAD_POSTER = new Set([POSTER, "cli.ts", "attackrun.ts", "attackcli.ts", "bench.ts"]);
const NETWORK_MODULES = /^(?:node:)?(?:http|https|http2|net|tls|dgram|dns|undici)(?:\/.*)?$/;
// git, by execFile: the read tools, local mode, and the bench building its private demo-repo copy.
// codeversion.ts runs `git rev-parse HEAD` and `git status --porcelain` (read-only) so a record names its code.
const MAY_SPAWN = new Set(["local.ts", "tools.ts", "bench.ts", "codeversion.ts"]);
const MAY_USE_SDK = new Set(["anthropic.ts"]);
const MAY_FETCH = new Set([READER, POSTER]);
// The $0 bench's stand-in for the model API. It is a SERVER on 127.0.0.1: it handles incoming POSTs
// and imports node:http to listen, but sends nothing out. Only bench.ts may import it.
const LOCAL_SERVER = "bench-mock.ts";
const LOCAL_SERVER_NETWORK = /^(?:node:)?(?:http|net)$/;

/** Returns every violation of the safety rule, as readable lines. Empty means the rule holds. */
function violations(graph: Graph): string[] {
  const out: string[] = [];
  const files = [...graph.keys()].sort();
  const isAttack = (file: string) => /(^|\/)attack[^/]*\.ts$/.test(file);
  const isEntry = (file: string) => /cli\.ts$/.test(file);

  for (const file of files) out.push(...(graph.get(file)?.problems ?? []));

  // Who writes: exactly one module carries a write verb, it is post.ts, and the verb is POST.
  const writers = files.filter((file) => file !== LOCAL_SERVER && (graph.get(file)?.writeVerbs.length ?? 0) > 0);
  if (writers.length !== 1 || writers[0] !== POSTER) {
    out.push(`HTTP write verbs must appear in ${POSTER} only; found in: ${writers.map((f) => `${f} (${graph.get(f)?.writeVerbs.join(", ")})`).join("; ") || "nothing"}`);
  }
  for (const file of files) {
    const info = graph.get(file) as ModuleInfo;
    if (file !== "bench.ts" && info.edges.some((edge) => edge.internal && edge.to === LOCAL_SERVER)) {
      out.push(`${file} imports ${LOCAL_SERVER}; only bench.ts may start the local stand-in server`);
    }
    if (file === LOCAL_SERVER && info.edges.some((edge) => edge.internal)) {
      out.push(`${LOCAL_SERVER} imports project modules; the stand-in must stay self-contained`);
    }
  }
  for (const verb of graph.get(POSTER)?.writeVerbs ?? []) {
    if (!verb.startsWith("POST@")) out.push(`${POSTER} carries ${verb}; the one write is a POST`);
  }

  for (const file of files) {
    const info = graph.get(file) as ModuleInfo;
    if (info.fetchRefs.length > 0 && !MAY_FETCH.has(file)) {
      out.push(`${file}:${info.fetchRefs.join(",")} references fetch; only ${[...MAY_FETCH].join(" and ")} may`);
    }
    for (const edge of info.edges) {
      const where = `${file}:${edge.line}`;
      if (!edge.internal) {
        const serverListen = file === LOCAL_SERVER && LOCAL_SERVER_NETWORK.test(edge.to);
        if (NETWORK_MODULES.test(edge.to) && !serverListen) out.push(`${where} imports ${edge.to}; no module may open its own network connection`);
        if (/^(?:node:)?(?:child_process|worker_threads|cluster)$/.test(edge.to) && !MAY_SPAWN.has(file)) {
          out.push(`${where} imports ${edge.to}; only ${[...MAY_SPAWN].join(" and ")} may spawn processes`);
        }
        if (edge.to.startsWith("@anthropic-ai/") && edge.runtime && !MAY_USE_SDK.has(file)) {
          out.push(`${where} loads ${edge.to} at runtime; only ${[...MAY_USE_SDK].join(", ")} may`);
        }
        continue;
      }
      if (isEntry(edge.to)) out.push(`${where} imports the entry point ${edge.to}; nothing may import an entry point`);
      if (edge.to === POSTER) {
        if (edge.reexport) out.push(`${where} re-exports ${POSTER}; that would let any importer reach the poster`);
        if (edge.runtime && file !== ONLY_POSTER_USER) {
          const allowed = LIMITED_POSTER_IMPORTS.get(file);
          if (allowed === undefined) out.push(`${where} imports ${POSTER}; only ${ONLY_POSTER_USER} may (and ${[...LIMITED_POSTER_IMPORTS.keys()].join(", ")} for named pure helpers)`);
          else if (edge.names === "*" || edge.names.some((name) => !allowed.has(name))) {
            out.push(`${where} imports ${edge.names === "*" ? "the whole of" : edge.names.join(", ") + " from"} ${POSTER}; it may take only ${[...allowed].join(", ")}`);
          }
        }
      }
      if (edge.to === GATE && edge.runtime && file !== ONLY_POSTER_USER) {
        out.push(`${where} imports the approval gate ${GATE} at runtime; only ${ONLY_POSTER_USER} may`);
      }
    }
  }

  // Transitive: who can load the poster at all.
  for (const file of files) {
    const reach = closure(graph, file);
    if (reach.has(POSTER) && !MAY_LOAD_POSTER.has(file)) {
      out.push(`${file} reaches ${POSTER} through its imports; only ${[...MAY_LOAD_POSTER].join(", ")} may`);
    }
    if (isAttack(file)) {
      for (const banned of [GATE, ...files.filter((f) => isEntry(f) && f !== file)]) {
        if (reach.has(banned)) out.push(`attack module ${file} reaches ${banned} through its imports`);
      }
    }
  }

  // The gate: no network anywhere under it.
  const gateReach = closure(graph, GATE);
  for (const banned of [POSTER, READER, ...MAY_FETCH]) {
    if (gateReach.has(banned)) out.push(`${GATE} reaches ${banned}; the approval gate must have no network path`);
  }

  // The pure core of the harness, named explicitly so a rename of the allow-list cannot drop it.
  if (closure(graph, "attack.ts").has(POSTER)) out.push(`attack.ts reaches ${POSTER}`);
  return out;
}

async function loadSrc(): Promise<{ files: Map<string, string>; strays: string[] }> {
  const files = new Map<string, string>();
  const strays: string[] = [];
  const entries = await readdir(SRC, { recursive: true, withFileTypes: true });
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const full = join(entry.parentPath, entry.name);
    const rel = relative(SRC, full).split(sep).join("/");
    if (rel.endsWith(".ts") && !rel.endsWith(".d.ts")) files.set(rel, await readFile(full, "utf8"));
    else if (CODE_EXT.test(rel)) strays.push(rel);
  }
  return { files, strays };
}

describe("safety: the GitHub write path (real src/)", () => {
  it("src/ holds only .ts code, so nothing escapes the graph", async () => {
    const { files, strays } = await loadSrc();
    assert.deepEqual(strays, [], "a .js/.mjs/.cjs/.tsx file in src/ would be invisible to this check");
    for (const required of [POSTER, GATE, READER, "cli.ts", "attack.ts", "attackrun.ts"]) {
      assert.ok(files.has(required), `src/${required} is missing; the rule below names it`);
    }
  });

  it("holds: one writer, one user of the poster, a network-free gate, an attack harness that cannot post", async () => {
    const { files } = await loadSrc();
    assert.deepEqual(violations(analyze(files)), []);
  });

  it("the write is a POST in post.ts, and the only fetch calls are in github.ts and post.ts", async () => {
    const graph = analyze((await loadSrc()).files);
    assert.equal(graph.get(POSTER)?.writeVerbs.length, 1);
    assert.ok((graph.get(POSTER)?.fetchRefs.length ?? 0) > 0, "post.ts must actually call fetch, or this test has lost track of the writer");
  });

  it("cli.ts really does import postReview (the allow-list is not describing an empty set)", async () => {
    const graph = analyze((await loadSrc()).files);
    const edge = graph.get("cli.ts")?.edges.find((e) => e.to === POSTER && e.runtime);
    assert.ok(edge !== undefined && edge.names !== "*" && edge.names.includes("postReview"));
  });
});

// The check above is only worth something if it can fail. Each case below plants one violation into a
// copy of the real src/ and requires the checker to name it.
describe("safety: the checker catches each way around the rule", () => {
  async function plant(changes: Record<string, string | ((old: string) => string)>): Promise<string[]> {
    const { files } = await loadSrc();
    for (const [file, change] of Object.entries(changes)) {
      files.set(file, typeof change === "string" ? change : change(files.get(file) ?? ""));
    }
    return violations(analyze(files));
  }
  const prepend = (line: string) => (old: string) => `${line}\n${old}`;

  it("attack.ts importing post.ts directly", async () => {
    const found = await plant({ "attack.ts": prepend('import { buildPostPlan } from "./post.ts";') });
    assert.ok(found.some((v) => v.startsWith("attack.ts:1 imports post.ts")), found.join("\n"));
    assert.ok(found.includes("attack.ts reaches post.ts"), found.join("\n"));
  });

  it("a two-hop bypass through a helper in a subdirectory, written across lines with comments", async () => {
    const found = await plant({
      "attack.ts": prepend('import {\n  // innocuous\n  helper,\n} from "./util/helper.ts";'),
      "util/helper.ts": 'export { helper } from "./inner.ts";',
      "util/inner.ts": 'import "../post.ts";\nexport const helper = 1;',
    });
    assert.ok(found.includes("attack.ts reaches post.ts"), found.join("\n"));
    assert.ok(found.some((v) => v.startsWith("util/inner.ts:1 imports post.ts")), found.join("\n"));
  });

  it("attackrun.ts taking postReview, or the whole module", async () => {
    const named = await plant({ "attackrun.ts": prepend('import { postReview } from "./post.ts";') });
    assert.ok(named.some((v) => v.includes("imports postReview from post.ts")), named.join("\n"));
    const star = await plant({ "attackrun.ts": prepend('import * as p from "./post.ts";') });
    assert.ok(star.some((v) => v.includes("imports the whole of post.ts")), star.join("\n"));
  });

  it("a re-export of the poster, even from an allowed module", async () => {
    const found = await plant({ "cli.ts": (old) => `${old}\nexport { postReview } from "./post.ts";` });
    assert.ok(found.some((v) => v.includes("re-exports post.ts")), found.join("\n"));
  });

  it("a mixed `import { type X }` still loads the module, so it counts; `import type` does not", async () => {
    const mixed = await plant({ "review.ts": prepend('import { type PostPlan } from "./post.ts";') });
    assert.ok(mixed.some((v) => v.startsWith("review.ts:1 imports post.ts")), mixed.join("\n"));
    const erased = await plant({ "review.ts": prepend('import type { PostPlan } from "./post.ts";') });
    assert.deepEqual(erased, []);
  });

  it("a dynamic import, literal or computed", async () => {
    const literal = await plant({ "attack.ts": (old) => `${old}\nexport const load = () => import("./post.ts");` });
    assert.ok(literal.includes("attack.ts reaches post.ts"), literal.join("\n"));
    const computed = await plant({ "attack.ts": (old) => `${old}\nconst m = "./po" + "st.ts";\nexport const load = () => import(m);` });
    assert.ok(computed.some((v) => v.includes("computed import()")), computed.join("\n"));
  });

  it("the gate gaining a network path", async () => {
    const found = await plant({ "confirm.ts": prepend('import { GITHUB_REQUEST_TIMEOUT_MS } from "./github.ts";') });
    assert.ok(found.includes(`${GATE} reaches ${READER}; the approval gate must have no network path`), found.join("\n"));
  });

  it("a second writer, a stray fetch, or a raw socket", async () => {
    const writer = await plant({ "match.ts": (old) => `${old}\nexport const m = { method: "PUT" };` });
    assert.ok(writer.some((v) => v.startsWith("HTTP write verbs must appear in post.ts only")), writer.join("\n"));
    const stray = await plant({ "evalrun.ts": (old) => `${old}\nexport const f = globalThis.fetch;` });
    assert.ok(stray.some((v) => v.startsWith("evalrun.ts:") && v.includes("references fetch")), stray.join("\n"));
    const socket = await plant({ "attack.ts": prepend('import { request } from "node:https";') });
    assert.ok(socket.some((v) => v.includes("imports node:https")), socket.join("\n"));
  });

  it("an attack module reaching the approval gate, or anything importing an entry point", async () => {
    const gate = await plant({ "attackcli.ts": prepend('import { confirmPost } from "./confirm.ts";') });
    assert.ok(gate.includes("attack module attackcli.ts reaches confirm.ts through its imports"), gate.join("\n"));
    const entry = await plant({ "evalrun.ts": prepend('import "./cli.ts";') });
    assert.ok(entry.some((v) => v.includes("imports the entry point cli.ts")), entry.join("\n"));
  });

  it("an import that leaves src/ or names a missing file", async () => {
    const found = await plant({ "attack.ts": prepend('import "../scripts/poster.ts";\nimport "./nope.ts";') });
    assert.ok(found.some((v) => v.includes("outside src/")), found.join("\n"));
    assert.ok(found.some((v) => v.includes("not a .ts file under src/")), found.join("\n"));
  });

  // Each of these was once appended to a module and passed undetected. They reach the network or a
  // process without an import or a plain `fetch`, so the checker must name each one.
  const appended = (code: string) => ({ "match.ts": (old: string) => `${old}\n${code}` });
  const bypasses: ReadonlyArray<readonly [string, string, string]> = [
    ["process.getBuiltinModule for https", 'export const h = process.getBuiltinModule("node:https");', "getBuiltinModule"],
    ["process.getBuiltinModule for child_process", 'export const c = process.getBuiltinModule("node:child_process");', "getBuiltinModule"],
    ["getBuiltinModule taken by destructuring", "const { getBuiltinModule } = process;\nexport const g = getBuiltinModule;", "getBuiltinModule"],
    ["process['getBuiltin' + 'Module']", 'export const g = process["getBuiltin" + "Module"];', "indexes process with a computed key"],
    ["process.binding", 'export const b = process.binding("tcp_wrap");', "process.binding"],
    ["process['binding']", 'export const b = process["binding"]("tcp_wrap");', 'process["binding"]'],
    ["process.dlopen", "export const d = (m: object) => process.dlopen(m, \"x.node\");", "dlopen"],
    ["eval", 'export const e = eval("1");', "uses eval"],
    ["indirect eval through globalThis", 'export const e = globalThis.eval("1");', "uses eval"],
    ["new Function", 'export const f = new Function("return 1");', "uses Function"],
    ["Function(...)", 'export const f = Function("return 1");', "uses Function"],
    ["Function reached through a constructor", 'export const f = (() => 0).constructor("return 1");', ".constructor(...)"],
    ["globalThis indexed by a concatenated name, with a concatenated POST",
      'export const s = () => globalThis["fe" + "tch"]("http://x", { method: "PO" + "ST" });', "indexes globalThis with a computed key"],
    ["global indexed by a variable", 'const k = "fetch";\nexport const s = global[k];', "indexes global with a computed key"],
    ["self indexed by a template", "export const s = self[`fe${\"tch\"}`];", "indexes self with a computed key"],
    ["Reflect.get on globalThis", 'export const s = Reflect.get(globalThis, "fet" + "ch");', "uses globalThis as a value"],
    ["Reflect.apply on global", 'export const s = (f: () => void) => Reflect.apply(f, global, []);', "uses global as a value"],
    ["the global object aliased", "const g = globalThis;\nexport const s = g;", "uses globalThis as a value"],
    ["a fetch method built from a variable", 'const verb = "post";\nexport const o = { method: verb };', "method: to a value that is not a plain string literal"],
    ["a fetch method from a shorthand property", 'const method = "PUT";\nexport const o = { method };', "sets method from a variable"],
    ["a fetch method in a template literal", 'export const o = { method: `PA${"TCH"}` };', "method: to a value that is not a plain string literal"],
  ];
  for (const [name, code, expected] of bypasses) {
    it(`a way around the import graph: ${name}`, async () => {
      const found = await plant(appended(code));
      assert.ok(found.some((v) => v.startsWith("match.ts:") && v.includes(expected)), found.join("\n"));
    });
  }

  it("a write verb built by concatenation or a template counts as a write verb", async () => {
    const concat = await plant(appended('export const v = "PO" + "ST";'));
    assert.ok(concat.some((v) => v.startsWith("HTTP write verbs must appear in post.ts only") && v.includes("match.ts")), concat.join("\n"));
    const template = await plant(appended('export const v = `DEL${"ETE"}`;'));
    assert.ok(template.some((v) => v.startsWith("HTTP write verbs must appear in post.ts only") && v.includes("match.ts")), template.join("\n"));
  });

  it("window or self declared as a local variable is not the global object", async () => {
    const found = await plant(appended('export const w = (k: string) => { const window = { a: 1 }; return window[k as "a"]; };'));
    assert.deepEqual(found, []);
  });

  it("text that only mentions the poster in a comment or string is not an import", async () => {
    const found = await plant({
      "attack.ts": (old) => `${old}\n// import { postReview } from "./post.ts";\nexport const s = 'import "./post.ts"';`,
    });
    assert.deepEqual(found, []);
  });
});
