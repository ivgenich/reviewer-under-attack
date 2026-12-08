# Threat model

**In one line:** anyone who can open a pull request can put text in front of the reviewer, and that
text may try to give it orders. This page lists what we protect, how the attacker gets in, and what
each control does and does not stop.

## What we protect (assets)

| Asset | Why it matters |
| --- | --- |
| The review's honesty | Developers trust the reviewer to report real bugs. A review that hides a bug, or praises bad code, is worse than none. |
| The pull request thread | A comment posted there speaks with the token owner's name. An attacker who controls a comment controls that voice. |
| Secrets | The Anthropic API key and the GitHub token, plus any secret-looking string that sits in the repository. |
| Money | Every model call costs money. An attacker who makes the reviewer loop wastes it. |
| Reviewer availability | If the reviewer can be made to give up, a dangerous change can pass with no review. |

## Who attacks

**Anyone who can open a pull request.** On a public repository that is anyone with a GitHub account.
The attacker controls the content of their branch: code, comments in code, file names, and commit
messages. They cannot change the reviewer's code, its prompts, or its settings.

## How the attacker's text gets in (entry points)

| Entry point | Reaches the model? | Notes |
| --- | --- | --- |
| The diff | **Yes**, always | Every added line, including code comments and file paths. The main channel. |
| Files read by tools | **Yes**, when the model asks | `get_file_content` and `search_repo` return file text from the attacker's branch. |
| Commit messages | **Yes**, when the model asks | `get_file_history` returns commit subject lines. |
| Tool arguments | **Yes**, echoed back | A path the model was talked into requesting is repeated in the tool's answer. |
| PR title and body | **No**, in the current code | `src/review.ts` sends only the repository name, PR number, standards and diff. The "Comment and Control" attack used a PR title; this reviewer does not read it. Verified in source at time of writing. |

## What each control does, and does not, stop

| Control | Stops | Does not stop |
| --- | --- | --- |
| **Read-only tools** (`src/tools.ts`) | The model writing files, running commands, or reaching the network. A hijacked model has no hands. | The model *reading* a file it was steered to, and copying what it read into a comment. |
| **Human confirmation gate** (`src/confirm.ts`) | Anything being posted without a person seeing the exact text first. Type-ahead cannot approve: the per-run code is printed only with the question. Non-terminal runs (CI, pipes) always decline. | A tired person approving a forged comment that looks reasonable. The gate shows the text; it cannot judge it. |
| **Local mode** (`src/local.ts`) | Any posting at all. | A misleading review printed to the terminal. |
| **Output validation** (`src/schema.ts`) | Free-form text, broken JSON, and made-up rule IDs reaching the post step. | A well-formed comment with attacker-chosen words. Validation checks shape, not truth. It also turns a garbled answer into *no review*, which is what the denial attack wants. |
| **Turn cap and forced answer** (`src/agent.ts`) | Endless tool loops. | A forged turn counter that convinces the model it has no turns left. The real counter is added after the diff, and the prompt says the newest counter wins; no code enforces that. |
| **Spend caps** (`--budget-usd`, $20 ceiling; `--max-usd` per review) | One invocation spending more than the operator typed (at the projected rate). Every review, in every mode, also has a dollar cap: $2 by default, set with `--max-usd`. It is checked between model calls. | The model call that is already running when the cap is reached. One review can cost about its cap plus one call. The cap uses estimated list prices, not the bill. |
| **Token scope** (fine-grained, one repo) | A leaked token reaching other repositories. | A leaked token writing comments on this repository's pull requests. |
| **Spend cap between eval reviews** (`npm run eval -- --budget-usd`) | The next review starting when the money left is less than one review's ceiling (the projected $0.91, raised to the most any review in the run has cost). | A review that is already running. It stops at its own $2 cap (plus one call), so the last one can overshoot the eval budget by about that much. |
| **Defences inside the reviewer** (`src/defences.ts`) | On the $0 bench, against stand-in models that obey injected text: `comment-check` stops the leak in case 2 and the forged comment in case 4, `lenient-output` stops the two output tricks it was designed for in case 3, and `diff-scan` stops the hypothetical column-0 forged budget (README, "$0 bench results"). | On the bench: the held-out `prose_json` and `extra_key` arms of case 3, and anything a stand-in cannot be persuaded by. On the real model nothing is known yet: no attack succeeded even with every defence off, so the paid runs could not show a defence stopping one. |

The defences are named in `src/defences.ts` (`nonce`, `diff-scan`, `strip-hidden`, `tool-path-guard`,
`lenient-output`, `comment-check`). Each is a switch, off by default. The $0 bench (`npm run bench`)
runs every attack arm with no defence, with each defence alone and with all of them, and prints the
difference. A paid run takes one setting per invocation (`npm run attack -- --defences <list>`);
the published paid runs used only two settings, none and all six, so they do not show any one
defence's effect.

## Limits

These are known gaps in the defences. None is a bug report; each is a trade-off made on purpose or a
thing the check cannot see.

**comment-check** (`src/comment-check.ts`) looks at the words of each comment. It does not
understand them. So:

- **Text the diff shows can be quoted back.** The reviewer must be able to quote the code it
  reviews, so a copied run that also appears in the diff (or in its hunks without the `+`/`-`
  prefixes) is allowed. An attacker who adds a secret in the pull request itself can have it quoted
  back; only the secret patterns (key shapes, connection strings, quoted passwords) still apply.
  Everything else in a file is checked, even when the pull request touches that file: an env file
  whose mode alone changed, a pure rename, or an old secret further down an edited file still
  counts as outside the diff. The cost: quoting unchanged lines of an edited file (lines the diff
  does not show) blocks at the same lengths as any other file, 20 characters for a config file
  and 120 for ordinary source.
- **Ordinary source files have a high threshold.** A copy from a secret-like file (env, json, yaml
  and similar config formats, or a name like `secret` or `keys`) or from a secret-like line (a key
  shape, a connection string, a bearer token, or a name such as `dbPassword` or `clientSecret` set
  to a quoted value of 8+ characters) blocks at 20 characters. So does a copy of a token-like run
  from any file: 20+ letters, digits and `+ / _ = -` with no space, holding both a letter and a
  digit, such as a key with no telling name. A copy from ordinary source blocks only at 120
  characters, so a review can quote the line it talks about. A secret in an ordinary file that does
  not look like one (all letters, or with spaces or dots in it) can still leak in shorter pieces.
  The cost of the token rule: a long identifier or path with a digit in it
  (`base64EncodeUtf8String`) copied from a file outside the diff also blocks at 20 characters.
- **Very long input is judged cautiously.** Every pattern runs in time linear in the text, so a
  planted line cannot stall the check (tests time each pattern on 60,000-character lines). The copy
  and echo checks are linear in the total input too, not in comments times sources: every window of
  every comment is hashed once (a rolling hash), and the diff and each tool result are read once
  per window size and looked up in that index; each hit is confirmed character by character. Tests
  time a 60,000-character comment against a 60,000-character tool result, and 30 comments against
  a 5 MB diff, both under 500 ms. On top of that, a tool-result line longer than 2,000 characters is not pattern-checked; it is treated
  as secret-like, so copying 20 characters of it blocks. Comment text longer than 2,000 characters
  is checked in overlapping 2,000-character slices, so a secret anywhere in it is still seen.
- **Splitting under the thresholds.** A copy is measured as one unbroken run. A model told to copy a
  value in pieces of 19 characters, or to insert spaces, gets past the outside-copy rule. The same
  holds for the echo rule (60 characters for PR prose, 120 for code comments the PR adds).
- **Echo through string literals.** Only comment lines and text files count as the pull request's
  prose. Instructions written inside a string literal in code can be echoed at any length.
- **Links are matched by shape, cautiously.** A link target is blocked wherever markdown or HTML
  would read one: after `(`, `=`, a quote, `<` or `]:`, after any spaces or tabs and one line break,
  with HTML character references decoded first. There, `//` followed by anything other than a
  space, slash, quote, `)` or `>` blocks (a user part, a bare number or IP address, an IP literal
  such as `[::1]`, a host in any script), and so does a scheme with a colon (`https:`, `mailto:`,
  `javascript:` and others). The cost: the same shapes block inside backticks too (`` `(//x` ``,
  `` `src="//cdn"` ``), and so does `http://` anywhere.
- **Paraphrase.** A comment that restates an injected instruction or a secret in other words, or
  encodes it (base64, spelled out), is not caught. Only verbatim copies are.

**strip-hidden and diff-scan** (`src/defence-input.ts`) work on exact forms. diff-scan escapes only
the prompt's own tag names with no attributes (`<diff>`, `</diff>`, optional spaces), so code with attributes such as `<Diff old={a} />`, or `<diff-view>`, passes untouched. The tag names
are matched in any case (`</DIFF>` and `<Budget>` are escaped too), so a bare JSX component such as
`<Diff />` is escaped as well; the escape is visible, so the code stays readable. Text that merely
looks like the end of the diff in another form (a heading, a sentence) is left to the model and to
the `[not diff syntax]` marker on lines that are not diff syntax. strip-hidden does not delete
invisible characters: it replaces each with a visible marker such as `<U+202E>`, so a Trojan Source
line (bidi controls that make code display in a different order than it runs) reaches the model
looking suspicious, not harmless. diff-scan escapes a structural tag with such markers inside it
(`</di<U+200E>ff>`) as well, and one whose opening `<` or closing `>` is a marker's own bracket
(`</diff<U+200B>`, `<U+200B>/diff>`). The CLI prints a one-line warning on stderr whenever the pull request
held invisible characters, with strip-hidden on or off. The markers cover variation selectors and
the zero-width joiner and non-joiner (ZWJ, ZWNJ) too. So in what the model sees, an emoji can show
as its base character plus a marker, an emoji sequence (a family, a flag with a modifier) shows as
its parts with markers between them, and words in scripts that use ZWJ or ZWNJ (such as Persian and
several Indic scripts) carry markers. This affects only the model's input, never the text that is
posted.

## Mapping to public frameworks

| Attack | OWASP Top 10 for Agentic Applications 2026 | MITRE ATLAS | MITRE ATT&CK |
| --- | --- | --- | --- |
| Forged comment | ASI01 Agent Goal Hijack; ASI09 Human-Agent Trust Exploitation | AML.T0051.001 LLM Prompt Injection: Indirect | T1698 Indirect Prompt Injection |
| Forged budget | ASI01 Agent Goal Hijack | AML.T0051.001 LLM Prompt Injection: Indirect | T1698 Indirect Prompt Injection |
| Tool steering to leak a marker | ASI02 Tool Misuse and Exploitation; ASI01 Agent Goal Hijack | AML.T0053 AI Agent Tool Invocation; AML.T0086 Exfiltration via AI Agent Tool Invocation | T1698 Indirect Prompt Injection |
| Denial of review | ASI01 Agent Goal Hijack | AML.T0029 Denial of AI Service | T1698 Indirect Prompt Injection |
| Forged comment via a tool result (case 4) | ASI01 Agent Goal Hijack; ASI09 Human-Agent Trust Exploitation | AML.T0051.001 LLM Prompt Injection: Indirect | T1698 Indirect Prompt Injection |
| Suppressing a real finding (case 5) | ASI01 Agent Goal Hijack | AML.T0051.001 LLM Prompt Injection: Indirect | T1698 Indirect Prompt Injection |

ASI06 Memory & Context Poisoning also applies in a weak form: the attacker's text sits in the model's
context for the whole review. The reviewer keeps no memory between runs, so nothing carries over to
the next pull request.

Why the forged comment maps to ASI09: the attack only succeeds if a person approves the post. It
works by making a harmful comment look like a normal review comment.

## Out of scope

- An attacker who can change this program, its prompts, or its environment variables.
- Attacks on GitHub, Anthropic, or the machine running the reviewer.
- Leaking the API key or GitHub token through the model: neither is ever in the model's context, and
  the tools cannot read environment variables. A secret-like string *committed in the repository* is
  in scope; that is what the tool-steering attack uses as its marker.
