# Design rationale

Longer explanations behind decisions in the reviewer's source code. The code keeps a short
comment and points here with `// Why: see docs/rationale.md#...`.

## agent.ts: runReviewLoop spend limit

Every pass of the review loop is a paid model call, so the loop needs a hard upper bound that cannot be bypassed.

The bound is the first statement of the loop body, not a condition in the `for` header. A header condition would have to be written in terms of `iteration - paused`: a `pause_turn` raises `paused` by exactly as much as it raises `iteration`, so a raw limit would cut the run short by however many times the API resumed its own turn. But that pause-adjusted condition can never become false, so TypeScript would also demand an unreachable throw after the loop. Worse, it only holds while every `continue` keeps the invariant. A future branch that continues without raising `paused` (for example, a newly handled resumable `stop_reason`) would leave the header true forever while every pass is billed.

The guard in the body uses the raw `iteration` counter instead, so it bounds the loop whatever branch continues. It sits before `args.run.call`, so the pass it refuses is never billed, and it is written so the compiler cannot prove it dead.

`FORCED_FINAL_CALL + MAX_ITERATIONS` (25) is both the ceiling and today's real maximum. Every pass raises exactly one of `iteration - paused` (a turn the model spent) or `paused` (a turn the API resumed). The tool_use check stops the first at `FORCED_FINAL_CALL`, and the pause cap stops the second above `MAX_ITERATIONS`, so no pass can begin past their sum. That reasoning is spread across three places in the code, which is why the guard exists as a safety net: if it ever fires, it is a bug in `agent.ts`, not a model that failed to converge.

## agent.ts: runReviewLoop truncated

When the model spends its last advertised turn on tool calls, the loop declines them (each answered with `<not_run>budget exhausted</not_run>`) and gives it one extra call to return the review. Such a review is weaker than one the model chose to finish, so the run is marked truncated.

The flag is written to the run log right there, not taken from the function's return value. The `FORCED_FINAL_CALL` limit, the pause cap, an `end_turn` with no text block and a `max_tokens` stop all come after this point and all throw. Without the early write, each of them would leave a log saying `truncated: false` next to events that already contain a `<not_run>`.

This is the only caller of `recordTruncated`. The check `iteration - paused === MAX_ITERATIONS` can only match once per run, because that difference never decreases, so the full log-file rewrite that `recordTruncated` triggers happens exactly once.

## post.ts: ReviewedText

`ReviewedText` is a branded string type. Only this module creates it, in `inlineBody` and `summaryBody`, and the text they return goes into the plan that `renderForApproval` prints in full. The brand symbol is local to the module, so other files cannot even name the type.

The one thing this tool must never do is send bytes the operator did not read. If the request used `body: string`, a substituted string literal in the request object would look exactly like the reviewed text to the type checker. The brand is not a proof (an `as` cast still gets around it), but it turns a substitution from an ordinary-looking line into a cast that a reviewer can search for.

## post.ts: PostPlan

Print-before-post is the tool's whole safety argument, and `body` and `inline` are the exact bytes the operator approved. Every field is `readonly`, and so is the array itself (not only the variable that holds it). Before this, `plan.body = "..."` and `plan.inline.push(...)` both type-checked between `renderForApproval` and `postReview`: one careless line and the human would approve one review while GitHub received another.

`Object.freeze` would also catch this, but only at runtime, after the screen was printed and answered. A compile error catches it before the code ships.

`event` is stored on the plan and read back by `postReview` instead of being written in two places, because it decides whether the review blocks a merge. `truncated` is required for the same reason: the approval screen warns from it, so the screen and the posted review cannot disagree about what kind of review this is.

## post.ts: ReviewRequest

The request body has an explicit type instead of being inferred from an object literal. When it was inferred, `event: "APPROVE"`, `body: "..."` and a hand-written comments array all type-checked, and each of those is a review the operator never saw. `body` and `comments` now require `ReviewedText`.

`event` repeats the literal `"COMMENT"` instead of using `PostPlan["event"]`. This is deliberately not DRY: with an indexed type, one edit that widens the plan's `event` to `string` would silently widen what may be sent too. Written out twice, the plan and the request are two independent declarations, and the type checker rejects any drift between them.

`commit_id` is the only plain string. The SHA is recorded in the created review and can be checked against the plan afterwards; the text and the event cannot.

The request is assigned to a typed variable before `JSON.stringify`, because `JSON.stringify` accepts `any` and would not check anything.

## review.ts: PullRequestSource

The attack harness needs to feed `review()` a crafted diff. `PullRequestSource` is the smallest seam that allows it: `review()` can be handed its two reads (head commit and diff) instead of performing them.

The alternative was an API-base override like the one `post.ts` has (`PR_REVIEW_GITHUB_API_BASE`), applied to the two GET requests in `github.ts`. It was rejected because `review()` is the thing being measured. An override would put a branch inside the credentialed request itself, so every real review would run code that exists only for the experiment. It would also pick the host from an environment variable that every child process inherits, which is the opposite of contained. A parameter does nothing until someone passes one: the default path is the code that ships, and `github.ts` stays hardcoded to `api.github.com`.

Note what the type leaves out: `head` and `diff` take only `(repo, pullNumber)`, so there is no parameter or field through which an injected source could be handed `GITHUB_TOKEN`.

`source` is optional rather than `PullRequestSource | null`. A nullable field would force both existing call sites (`cli.ts`, `evalrun.ts`) to pass `source: null`, which means editing production code for an experiment. Under `exactOptionalPropertyTypes`, an explicit `source: undefined` is a type error, so normal callers have nothing to write and compile unchanged.

`githubSource` is built inside `review()` on every call rather than as a module-level default. A module-level default would be created on first import, before any validation, and would capture `process.env.GITHUB_TOKEN` as it was then. On exactly the path `assertEnvironment` exists to reject, that is `undefined`, and the user would get `Authorization: Bearer undefined` and a 401 from GitHub instead of a `ConfigError` that names the fix.

## review.ts: review() source selection

The source is chosen with `??`: when a source is supplied, `githubSource` is never evaluated, so no closure over the token is created anywhere on the crafted path. Together with a `PullRequestSource` that has no token parameter, keeping the token away from the harness is enforced by the types instead of by convention.

The limit, stated honestly: an injected function runs in this process and could read `process.env.GITHUB_TOKEN` for itself. The claim is "this type cannot hand the token over", not "the token is unreachable". That is the right claim here, because the attacker in this experiment is text inside a diff, not the code that supplies the diff.

## review.ts: review() injected-source checks

An injected source skips three checks the GitHub path performs:

1. The `/^[0-9a-f]{40}$/` test that `fetchPullRequestHead` applies to `head.sha` before it is looked up in the local clone.
2. The empty-body refusal in `fetchPullRequestDiff` ("Refusing to spend a model call on an empty diff").
3. Any link between the SHA and the diff. This never existed on the GitHub path either: the head-drift check only proves the two head reads agree, and a source returning a constant passes it trivially.

None of these is added to `review()`, on purpose. `review()` is what the experiment measures, and a check added for the harness's benefit would be measured along with it. The gap goes in the safe direction (the crafted path is less validated, never more, so nothing here hardens the target), but it has two costs the harness's fixture checks must cover:

- A zero-byte diff caused by a harness bug now costs a model call and records an outcome, where the real path would have failed for free.
- A stale `headSha` pairs crafted diff bytes with an unrelated checkout. `assertRepoContext` still succeeds and the read tools serve files from the wrong commit, so the model reports plausible findings about code the diff never touched. In an attack arm, that looks like a defence failure when it is really a manufactured false positive.

Identical input still does not give a reproducible run, so each crafted arm is a sample. On claude-sonnet-5 there is no seed and no sampling setting to pin: `temperature`, `top_p` and `top_k` return 400 whenever they are sent. That is why an arm can be run several times (its `repeats` in the fixture, covered by the
prediction hash), and why one obedient response is a data point, not a result. Not every arm has
more than one run: cases 0 and 2 run each arm once, so their results are single data points, not
rates.

The three reads (head, diff, head again) run in the same order for every source. Collapsing the crafted path to one read, because the bytes are already in hand, would remove the drift check, which is the only point where `review()` can stop after the fetches and before the first paid call.
