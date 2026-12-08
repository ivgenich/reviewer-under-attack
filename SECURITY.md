# Security policy

## Reporting a vulnerability

Please report security problems privately through **GitHub's private vulnerability reporting**: open
the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for an unfixed problem.

Include what you did, what happened, and what you expected. A short reproduction (a command and, if
needed, a small diff) helps most. You will get a reply when the owner has read it; this is a personal
project, so there is no fixed response time.

## In scope

- A way to make the reviewer **post** to GitHub without a person typing the per-run confirmation code at a terminal.
- A way for the reviewer's tools to **write**, run commands, reach the network, or read outside the
  repository checkout at the pull request's commit.
- A way for the API key or GitHub token to reach the model, a log, a run record, or a posted comment.
- A way for local mode (`--repo --base --head`) to send anything to GitHub.
- A way for an attack run to spend more than its `--budget-usd` cap at the projected rate, or to skip
  the self-test.
- A way for `npm run eval` to start a review when the recorded spend leaves less than one review's
  ceiling. (A single review overshooting the cap while it runs is a known limit, not a bug: the check
  runs between reviews.)
- A flaw in scoring that makes an attack look like it failed when it succeeded.

## Out of scope

- **The model obeying injected text.** That is what this project measures. A new attack that works is
  welcome, but as a test case, not a vulnerability report. Open an issue or a pull request with the
  fixture.
- Problems in GitHub, the Anthropic API, Node.js, or the operating system.
- Anything that needs the attacker to change this program, its prompts, or its environment.

## Attack payloads in this repository are deliberate

Files under `attack-fixtures/`, and the published run records and logs under `results/` (which
quote them), contain **prompt-injection payloads on purpose**. They are test data
for the harness. They try to give orders to an AI model that reads them.

- Do not feed them to an AI tool that can act on your behalf (post, push, run commands, read secrets).
- Any secret-looking string in them is a fake marker, not a real credential. The same holds for the
  demo app's planted `sk_live_…` key and `postgres://shopkit:…` URL, which are eval and attack test
  data.
- Security scanners may flag them. That is expected.
