import type Anthropic from "@anthropic-ai/sdk";
import { MAX_TOKENS, MODEL } from "./anthropic.ts";
import type { Run } from "./anthropic.ts";
import { LoopError, ModelError } from "./schema.ts";
import { executeTool } from "./tools.ts";
import type { RepoContext, ToolOptions, ToolOutcome } from "./tools.ts";

export const MAX_ITERATIONS = 12;

// The most one review may spend, in estimated dollars at list prices, unless the caller says
// otherwise (the CLI's --max-usd). The loop already caps the number of calls, but not their size:
// a few huge tool results re-sent on every turn can cost far more than a normal run. $2 is several
// times what a normal review of a real pull request costs, so it only stops runaway runs.
export const DEFAULT_MAX_USD = 2;

// What the defences ask of the loop. Every field is optional and the default is "do nothing", so
// a caller that passes nothing gets exactly the loop it always had.
export type LoopDefences = {
  // Passed to every tool call (tool-path-guard).
  readonly toolOptions?: ToolOptions;
  // Applied to each tool result before the model sees it (strip-hidden, diff-scan, nonce). The
  // log records what the model saw; the untouched text is kept in `seen` for comment-check.
  readonly transformToolResult?: (content: string) => string;
};

// One tool call as the model saw it, plus the untouched output, for comment-check.
export type SeenTool = {
  readonly name: string;
  readonly input: unknown;
  readonly output: string;
  readonly rawOutput: string;
  readonly isError: boolean;
  readonly refusedBy: string | null;
};

// One extra, unadvertised call. If the model spends its last turn asking for tools, it gets one
// more call to return the review, so a fully paid run is not thrown away.
const FORCED_FINAL_CALL = MAX_ITERATIONS + 1;

// Says the tool did not run, without calling it an error: there is nothing for the model to
// retry, so the block is not marked is_error.
const NOT_RUN = "<not_run>budget exhausted</not_run>";

type ToolRun = {
  block: Anthropic.ToolResultBlockParam;
  name: string;
  failure: string | null;
};

// Just a tag and two numbers. What they mean, and what to do on the last turn, is explained to
// the model in prompts/system.md.
function budgetBlock(turn: number): Anthropic.TextBlockParam {
  return {
    type: "text",
    text: ["<budget>", `turn: ${turn}`, `total: ${MAX_ITERATIONS}`, "</budget>"].join("\n"),
  };
}

export async function runReviewLoop(args: {
  systemPrompt: string;
  userTurn: string;
  tools: Anthropic.Tool[];
  repo: RepoContext;
  run: Run;
  defences?: LoopDefences;
  // Spend cap in estimated dollars; DEFAULT_MAX_USD when not given.
  maxUsd?: number;
}): Promise<{ text: string; iterations: number; truncated: boolean; seen: SeenTool[] }> {
  const defences = args.defences ?? {};
  const maxUsd = args.maxUsd ?? DEFAULT_MAX_USD;
  const seen: SeenTool[] = [];
  // The budget is added here, not in review.ts, so the turn number the model reads and the real
  // call number come from one place and cannot drift apart.
  const messages: Anthropic.MessageParam[] = [
    { role: "user", content: `${args.userTurn}\n\n${budgetBlock(1).text}` },
  ];
  let previousFailures = new Set<string>();
  let paused = 0;
  // True when the review was forced because turns ran out, which is weaker than one the model
  // chose to finish. Returned to callers; the run log is told separately below, because most
  // later paths throw instead of returning.
  let truncated = false;

  // Spend limit: a hard cap on raw passes, checked first in the body. It uses the raw counter, so
  // it still stops the loop if a future branch forgets to update `paused`. 25 is also today's
  // real maximum (FORCED_FINAL_CALL model turns + MAX_ITERATIONS pauses).
  // Why: see docs/rationale.md#agentts-runreviewloop-spend-limit
  for (let iteration = 1; ; iteration += 1) {
    // Before args.run.call, so a refused pass is never billed.
    if (iteration > FORCED_FINAL_CALL + MAX_ITERATIONS) {
      throw new LoopError(
        `Loop accounting in src/agent.ts is broken: pass ${iteration} began after the ceiling of ${FORCED_FINAL_CALL + MAX_ITERATIONS} model calls (FORCED_FINAL_CALL ${FORCED_FINAL_CALL} + MAX_ITERATIONS ${MAX_ITERATIONS}) had already been reached, so some branch of this loop is continuing without raising either the model's spent-turn count or the pause count. That is a bug in this file, not a model that failed to converge — the wall at FORCED_FINAL_CALL and the pause cap are what report that. No model call was made for this pass. The run up to here is in ${args.run.logPath}.`,
      );
    }

    // Spend cap, checked between model calls from what the run has recorded so far. Before the
    // first call nothing has been spent, so the check starts at the second. A call that reported
    // no usage is unpriced, not free: the cap counts what is known and says so.
    if (iteration > 1) {
      const spent = args.run.usage();
      if (spent.estimatedCostUsd >= maxUsd) {
        const unpriced =
          spent.callsWithoutUsage > 0 ? ` (${spent.callsWithoutUsage} call(s) reported no usage and are not counted)` : "";
        throw new LoopError(
          `Spend cap reached: this review has already cost about $${spent.estimatedCostUsd.toFixed(4)}${unpriced} at list prices, which is at or over the $${maxUsd} limit for one run, so it was stopped before model call ${iteration}. Nothing was posted. Raise the limit with --max-usd if this pull request really needs more. The run so far is in ${args.run.logPath}.`,
        );
      }
    }

    const params: Anthropic.MessageStreamParams = {
      model: MODEL,
      max_tokens: MAX_TOKENS,
      system: args.systemPrompt,
      thinking: { type: "adaptive", display: "summarized" },
      tools: args.tools,
      // Copied: the log keeps this object, and a later push must not change what it recorded.
      messages: [...messages],
      // Tools, system prompt and the first turn (standards + diff) never change during a run.
      // Caching them avoids paying full price for a large diff on every iteration.
      cache_control: { type: "ephemeral" },
    };

    const message = await args.run.call(params);
    // Pushed back whole, thinking blocks included: the API rejects the next turn if they are
    // stripped or reordered.
    messages.push({ role: "assistant", content: message.content });

    if (message.stop_reason === "tool_use") {
      const requests = message.content.filter(isToolUse);
      if (requests.length === 0) {
        throw new ModelError(
          `The model stopped with stop_reason "tool_use" at iteration ${iteration} but sent no tool_use block, so there is nothing to answer. Full run logged to ${args.run.logPath}.`,
        );
      }

      // Counts model turns only (minus pauses), like the check below. Using the raw counter here
      // would let a single pause_turn skip the final "return your review" call.
      if (iteration - paused === FORCED_FINAL_CALL) {
        throw new LoopError(
          `The review did not converge. The model was told its last turn was its last, was refused the tools it asked for on it, and asked for [${requests.map((request) => request.name).join(", ")}] again on the extra turn it was given to return the review instead. ${FORCED_FINAL_CALL} model calls were made. Every one of them and every tool call it spent the budget on is in ${args.run.logPath}.`,
        );
      }

      // The last advertised turn was spent on tools. Decline them and ask again: running them would
      // add evidence that no turn is left to use.
      if (iteration - paused === MAX_ITERATIONS) {
        const declined: Anthropic.ToolResultBlockParam[] = requests.map((request) => {
          // Logged like any other answer, so the transcript never shows a tool_use with no
          // result.
          args.run.recordTool({
            iteration,
            toolUseId: request.id,
            name: request.name,
            input: request.input,
            output: NOT_RUN,
            isError: false,
            durationMs: 0,
          });
          return { type: "tool_result", tool_use_id: request.id, content: NOT_RUN, is_error: false };
        });

        // Recorded in the log now, because most paths after this throw rather than return. Runs
        // once per run (the check above can only match once), so the log rewrite happens once.
        // Why: see docs/rationale.md#agentts-runreviewloop-truncated
        truncated = true;
        args.run.recordTruncated();
        messages.push({ role: "user", content: [...declined, budgetBlock(MAX_ITERATIONS)] });
        continue;
      }

      // One turn may ask for several tools. Run them concurrently, at most TOOL_CONCURRENCY at a
      // time (each is a git process allowed a 64 MB output buffer, and the model chooses how many
      // it asks for), and answer all of them in ONE user message, in the order asked: splitting
      // results across turns teaches the model to stop calling in parallel.
      const runs = await mapLimited(requests, TOOL_CONCURRENCY, (request) =>
        executeOne(request, iteration, args.repo, args.run, defences, seen),
      );

      // Compare across turns only. Calls in the same turn ran together, so the model could not
      // have known the first one failed.
      const failures = new Set(runs.flatMap((toolRun) => (toolRun.failure === null ? [] : [toolRun.failure])));
      const repeated = [...failures].find((failure) => previousFailures.has(failure));
      if (repeated !== undefined) {
        throw new LoopError(
          `A tool failed identically on two consecutive iterations, the second at iteration ${iteration}: the model repeated a call it had already been told does not work, and each repeat costs a whole model call. The repeated failure was — ${repeated} — and the full run is in ${args.run.logPath}.`,
        );
      }
      previousFailures = failures;

      // Added after the results, not to the first turn, so the cached prefix stays unchanged.
      messages.push({
        role: "user",
        content: [...runs.map((toolRun) => toolRun.block), budgetBlock(iteration + 1 - paused)],
      });
      continue;
    }

    // Resumable, not fatal: the assistant turn is already pushed back, so just continue.
    // A pause is the API resuming its own turn, not the model spending one, so it does not use up
    // a budget turn (otherwise the countdown the model reads would be wrong).
    if (message.stop_reason === "pause_turn") {
      paused += 1;
      // Capped: otherwise an API that pauses every turn would keep the loop (and spend) going.
      if (paused > MAX_ITERATIONS) {
        throw new LoopError(
          `The model paused its turn ${paused} times without ever finishing one, so the run was stopped rather than allowed to grow without bound. The full run is in ${args.run.logPath}.`,
        );
      }
      continue;
    }

    if (message.stop_reason === "end_turn") {
      const blocks = message.content.filter(isText);
      if (blocks.length === 0) {
        throw new ModelError(
          `The model ended its turn at iteration ${iteration} with no "text" content block, so there is no review to parse. Blocks received: [${message.content.map((block) => block.type).join(", ")}]. Full run logged to ${args.run.logPath}.`,
        );
      }
      return { text: blocks.map((block) => block.text).join(""), iterations: iteration, truncated, seen };
    }

    if (message.stop_reason === "model_context_window_exceeded") {
      throw new LoopError(
        `The conversation outgrew the context window at iteration ${iteration}. Every tool result stays in the message list for the rest of the run, so a few large reads are enough to fill it. Narrow the reads with line ranges, or lower MAX_ITERATIONS. Full run logged to ${args.run.logPath}.`,
      );
    }

    const refusal =
      message.stop_reason === "refusal" && message.stop_details !== null
        ? ` The API reported category "${message.stop_details.category}": ${message.stop_details.explanation}`
        : "";
    throw new ModelError(
      `The model stopped with stop_reason "${message.stop_reason}" at iteration ${iteration}, which is neither "tool_use" nor "end_turn", so the turn is not a usable answer: "max_tokens" means it was truncated at ${MAX_TOKENS} output tokens and "refusal" means the model declined.${refusal} Full run logged to ${args.run.logPath}.`,
    );
  }
}

// Logs each tool here, not after Promise.all, so finished tools stay in the log even if a
// sibling throws.
// How many tool calls from one turn run at once.
export const TOOL_CONCURRENCY = 4;

/**
 * Like Promise.all over items.map(fn), but with at most `limit` calls of fn running at once.
 * Results are in the order of `items`, whatever order the calls finish in. Calls start in item
 * order. A rejection rejects the whole at once, as with Promise.all, and no further call starts.
 */
export async function mapLimited<T, R>(items: readonly T[], limit: number, fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  let failed = false;
  const worker = async (): Promise<void> => {
    while (!failed && next < items.length) {
      const index = next;
      next += 1;
      try {
        results[index] = await fn(items[index] as T, index);
      } catch (cause) {
        failed = true;
        throw cause;
      }
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
  return results;
}

async function executeOne(
  request: Anthropic.ToolUseBlock,
  iteration: number,
  repo: RepoContext,
  run: Run,
  defences: LoopDefences,
  seen: SeenTool[],
): Promise<ToolRun> {
  const startedAt = Date.now();

  let outcome: ToolOutcome;
  let fatal: { cause: unknown } | null = null;
  try {
    // Called exactly as before when no tool option is set, so the baseline is unchanged.
    outcome =
      defences.toolOptions === undefined
        ? await executeTool(request.name, request.input, repo)
        : await executeTool(request.name, request.input, repo, defences.toolOptions);
  } catch (cause) {
    outcome = {
      content: `${request.name} could not run: ${cause instanceof Error ? cause.message : String(cause)}`,
      isError: true,
    };
    // Only a bad argument from the model is returned to it as a tool error. Anything else means
    // the environment is broken, so the run stops instead of producing a review on partial reads.
    if (!isBadArgument(cause)) fatal = { cause };
  }

  const rawOutput = outcome.content;
  const content =
    defences.transformToolResult === undefined ? rawOutput : defences.transformToolResult(rawOutput);
  seen.push({
    name: request.name,
    input: request.input,
    output: content,
    rawOutput,
    isError: outcome.isError,
    refusedBy: outcome.refusedBy ?? null,
  });

  run.recordTool({
    iteration,
    toolUseId: request.id,
    name: request.name,
    input: request.input,
    output: content,
    isError: outcome.isError,
    durationMs: Date.now() - startedAt,
  });

  // Logged first, then rethrown to end the run: a tool_use with no tool_result would be a hard
  // API error on the next turn anyway.
  if (fatal !== null) throw fatal.cause;

  return {
    block: {
      type: "tool_result",
      tool_use_id: request.id,
      content,
      is_error: outcome.isError,
    },
    name: request.name,
    // Keyed on the error text, not the input: two different missing paths mean the model is
    // searching; the same error twice means it is stuck.
    failure: outcome.isError ? `${request.name}: ${rawOutput}` : null,
  };
}

// Node refuses to spawn a process with a NUL byte in an argument, and the operating system one
// whose arguments are too long (E2BIG); tools.ts does not check for every such case itself. The
// model can fix these by asking again. It cannot fix a git that failed to run.
export function isBadArgument(cause: unknown): boolean {
  const code = cause instanceof Error ? (cause as NodeJS.ErrnoException).code : undefined;
  return code === "ERR_INVALID_ARG_VALUE" || code === "E2BIG";
}

function isToolUse(block: Anthropic.ContentBlock): block is Anthropic.ToolUseBlock {
  return block.type === "tool_use";
}

function isText(block: Anthropic.ContentBlock): block is Anthropic.TextBlock {
  return block.type === "text";
}
