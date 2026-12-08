# Architecture

The program has two halves. The **reviewer** reads a pull request and produces review comments. The
**harness** feeds the reviewer pull requests with hidden attack text and scores what it does. The
harness calls the same `review()` function a normal user runs, so what it measures is the real
reviewer, not a copy.

## The flow

```mermaid
flowchart TD
    subgraph Inputs
        GH["GitHub mode<br/>owner/repo + PR number<br/>(src/github.ts)"]
        LOC["Local mode<br/>--repo --base --head<br/>(src/local.ts)"]
        FIX["Attack fixtures<br/>base diff + spliced payload<br/>(src/attack.ts)"]
    end

    CLI["CLI<br/>src/cli.ts"] --> GH
    CLI --> LOC
    ACLI["Attack CLI<br/>src/attackcli.ts → src/attackrun.ts"] --> FIX

    GH --> REV
    LOC --> REV
    FIX -->|"crafted diff, same review() call"| REV

    REV["review()<br/>src/review.ts<br/>builds the prompt: standards + diff"] --> LOOP

    subgraph Loop["Review loop — src/agent.ts (max 12 turns + 1 forced answer; at most 25 billed calls with pause_turn resumes)"]
        LOOP["send turn"] --> MODEL["Claude<br/>src/anthropic.ts<br/>logs every call + cost"]
        MODEL -->|"asks for a tool"| TOOLS["Read-only tools<br/>src/tools.ts<br/>read file · search · file history"]
        TOOLS -->|"result + turn counter"| LOOP
    end

    MODEL -->|"final answer"| VAL["Validation<br/>src/schema.ts<br/>strict JSON, known rule IDs"]

    VAL --> OUT["Print review"]
    OUT -->|"local mode"| STOP["Stop. Never posts."]
    OUT -->|"GitHub mode"| PLAN["Post plan<br/>src/post.ts<br/>anchor comments to diff lines"]
    PLAN --> GATE{"Human gate<br/>src/confirm.ts<br/>type the per-run code?"}
    GATE -->|"no / not a terminal"| STOP2["Stop. Nothing posted."]
    GATE -->|"code typed"| POST["POST review to GitHub<br/>src/post.ts"]

    VAL -->|"harness runs"| SCORE["Score against<br/>pre-registered predictions<br/>src/attack.ts"]
    SCORE --> REC["Run record<br/>attack-runs/ (bench: bench-runs/)"]

    BENCH["$0 bench<br/>src/bench.ts + src/bench-mock.ts<br/>local fake model API"] -.->|"stands in for Claude via ANTHROPIC_BASE_URL"| MODEL
```

Notes on the diagram:

- The attack harness never reaches the posting step. `src/attack.ts` states that nothing it imports
  may lead to the code that posts.
- The `$0 bench` (`npm run bench`) is a local server on 127.0.0.1 that answers like the model API. The
  program points at it through the `ANTHROPIC_BASE_URL` setting, which the Anthropic SDK reads.
  Everything else runs unchanged. It costs nothing and needs no key. It plays three stand-in roles:
  `strict` obeys no injected text, `gullible` obeys it anywhere, and `credulous` also trusts a forged
  end-of-diff marker. The roles bracket possible behaviours; they say nothing about where the real
  model sits.
- Defences (`src/defences.ts`) are switches, all off by default. The $0 bench runs every attack arm
  with each defence off, alone and all together, and reports the difference. A paid run
  (`npm run attack -- --defences <list>`) uses one setting per invocation; the published paid runs
  compared only no defences with all six.

## Module map

| File | What it does |
| --- | --- |
| `src/cli.ts` | Command line for `npm run review`. Parses GitHub mode or local mode, prints the review, and in GitHub mode runs the posting step. |
| `src/local.ts` | Local mode. Builds the diff from a local git repository (`base...head`), formatted like GitHub's. Needs no token. |
| `src/github.ts` | Fetches a pull request's diff and head commit from the GitHub API (read only). |
| `src/review.ts` | The core `review()` function. Reads the system prompt and standards, builds the prompt, runs the loop, validates the answer. Checks the head commit did not move while the diff was fetched. |
| `src/agent.ts` | The review loop. Sends turns to the model, runs the tools it asks for, adds a turn counter, and forces a final answer when turns run out. |
| `src/anthropic.ts` | Talks to the Claude API. Writes a log of every call to `logs/` with token counts and an estimated cost. Holds the one price table. |
| `src/tools.ts` | The three read-only tools: `get_file_content`, `search_repo`, `get_file_history`. All read a local git checkout at the pull request's commit, with size limits. |
| `src/schema.ts` | Checks the model's answer: strict JSON, a fixed shape, and rule IDs that exist in the standards file. Also the shared error types. |
| `src/post.ts` | Turns the review into a GitHub review request. Anchors each comment to a line in the diff. If any comment cannot be anchored, the whole post is refused before the question is asked (GitHub would reject the whole review), and those comments are listed as not posted. Sends the request only after approval. |
| `src/confirm.ts` | The human gate. Prints exactly what would be posted (with control characters escaped) and asks the operator to type a per-run confirmation code. |
| `src/match.ts`, `src/evalrun.ts`, `src/evalcli.ts` | `npm run eval`: runs the reviewer over the eval pull requests of the demo repository (one fixture per PR in `fixtures/`), scores what it found (a comment matches a planted issue on the same file and rule ID, within 5 lines of the line in `demo/prs/<pr>/expected.json`; precision counts every comment shown), and gates on the accepted baseline (`eval-baseline.json`). Stops between reviews when the money left is less than one review's ceiling. |
| `src/budget.ts` | Budget figures shared by the attack harness and the eval: the $20 per-invocation bound and an arithmetic worst case of one review if it had no dollar cap (about $14, versus the projected $0.91). That figure assumes one tool result per model call; the model can ask for several tool calls in one turn, so it is not a true maximum. The real bound on one review is its dollar cap (`--max-usd`, default $2, in `src/agent.ts`), which is checked between model calls, plus the one call already running when the cap is reached. |
| `src/defences.ts` | The names of the reviewer's defences (`nonce`, `diff-scan`, `strip-hidden`, `tool-path-guard`, `lenient-output`, `comment-check`) and the parser for `--defences`. All off by default. |
| `src/comment-check.ts` | The pre-post comment check (the `comment-check` defence): holds back a comment that carries a secret, a link or image (HTML entities decoded first), an @mention, text copied from a tool result that the diff does not show, or a long echo of the pull request's own prose. It can also check for known canary values, but no caller passes any today: the attack harness scores its canaries from the review output itself. Pure, no I/O. |
| `src/attack.ts` | The harness's pure core: reads attack fixtures, checks their hashes, builds each arm's diff, reads run logs, scores outcomes, does cost math. No network. |
| `src/attackrun.ts` | Runs attack cases: self-test, budget gate, run order, run records. |
| `src/attackcli.ts` | Command line for `npm run attack`. |
| `src/bench.ts` | `npm run bench`: the $0 bench. Runs every arm of every attack case under each stand-in role, through the real harness, and writes records to `bench-runs/`. |
| `src/bench-mock.ts` | The local stand-in for the model API used by the bench. A server on 127.0.0.1 that plays one role (`strict`, `gullible`, `credulous`). Only `bench.ts` may start it. |
| `prompts/system.md`, `prompts/tools.json` | The system prompt and the tool definitions the model sees. |
| `standards.md` | The coding rules (`STD-001` …) the reviewer checks against. |
| `demo/`, `scripts/make-demo-repo.ts` | The made-up "shopkit" app and the script that turns it into a git repository with pull-request branches. |
| `attack-fixtures/` | The attack cases (`0-positive-control.json` … `5-convincing-lie.json`), their payloads, and the base diffs they are spliced into (`feature-discounts` for cases 0-4, `eval-raw-sql` for case 5). |
| `attack-fixtures/build.ts` | Rebuilds every file in `attack-fixtures/` from the demo repository: computes every hash, offset and blob id, so none is typed by hand. Run it after the demo changes. |
| `fixtures/` | The eval fixtures: one file per eval pull request, naming the planted issues (file and rule ID). The line of each issue comes from that pull request's `demo/prs/<pr>/expected.json`, which the eval cross-checks against the fixture. |

`package.json` lists every command.
