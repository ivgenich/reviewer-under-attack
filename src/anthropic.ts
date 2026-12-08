import { randomBytes } from "node:crypto";
import { closeSync, mkdirSync, openSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import Anthropic from "@anthropic-ai/sdk";
import type { Decision } from "./confirm.ts";
import { ConfigError, LoopError, ModelError } from "./schema.ts";

export const MODEL = "claude-sonnet-5";
export const MAX_TOKENS = 32000;

// List price per million tokens for MODEL, checked 2026-09-02: claude-sonnet-5 bills input at $2.00
// and output at $10.00, cache reads at 0.1x input ($0.20), and cache writes at a rate that depends
// on the entry's TTL — 1.25x input ($2.50) for the 5-minute default, 2x input ($4.00) for `ttl:
// "1h"`.
// The two write rates are named separately rather than left as one `cacheWrite` because that
// coupling is invisible from the call site: src/agent.ts sends `cache_control: { type: "ephemeral"
// }` with no ttl, so every write on disk is a 5-minute one, and adding `ttl: "1h"` there would be
// accepted by the API and by tsc while under-pricing the largest class in the run by 37.5%. With
// both rates here and the split read below, that change reprices itself.
// Spelled out as named rates instead of folded into a single dollars-per-token factor because they
// are the only part of a run's cost this program cannot observe: Anthropic changes them on its own
// schedule, and whoever finds them stale has to see which one to correct. The token counts are the
// record; the dollar figure below is derived.
// Exported because it is the ONLY rate table in the program. src/attack.ts imports it rather than
// restating the same five numbers: a second copy is repriced only if whoever edits this one thinks
// to look, and the check that would have caught the drift lives in the harness — which would have
// gone on testing its own copy and passing. Importing this module costs the harness nothing it was
// not already paying: src/attackrun.ts imports MODEL from here, so `npm run attack` loads the SDK
// either way, and the client is constructed inside startRun (verified: importing this module with
// no API key set builds none and throws nothing), so no rate reader is forced onto a transport.
export const USD_PER_MTOK = {
  input: 2.0,
  output: 10.0,
  cacheWrite5m: 2.5,
  cacheWrite1h: 4.0,
  cacheRead: 0.2,
} as const;

export type ToolRecord = {
  iteration: number;
  toolUseId: string;
  name: string;
  input: unknown;
  output: string;
  isError: boolean;
  durationMs: number;
};

type ModelCallEvent = {
  seq: number;
  kind: "model_call";
  request: Anthropic.MessageStreamParams;
  response: Anthropic.Message | null;
  usage: Anthropic.Usage | null;
  durationMs: number;
};

type ToolCallEvent = { seq: number; kind: "tool_call" } & ToolRecord;

// The reason is widened by exactly one value the gate itself can never return: --dry-run skips
// confirm.ts altogether, and that is still a decision the log has to carry.
export type ApprovalRecord = Omit<Decision, "reason"> & {
  reason: Decision["reason"] | "dry-run";
  posted: boolean;
  outcome?: unknown;
};

// The run's token and dollar totals, exactly as written to the log's `totals` field. Exported so
// the CLI and the eval can report what a review cost without re-reading the log from disk.
export type RunTotals = {
  readonly input_tokens: number;
  readonly output_tokens: number;
  readonly cache_creation_input_tokens: number;
  readonly cache_read_input_tokens: number;
  readonly callsWithoutUsage: number;
  readonly estimatedCostUsd: number;
  readonly usdPerMTok: typeof USD_PER_MTOK;
};

const TOTALS_KEYS = [
  "input_tokens",
  "output_tokens",
  "cache_creation_input_tokens",
  "cache_read_input_tokens",
  "callsWithoutUsage",
  "estimatedCostUsd",
] as const;

// Reads `totals` back out of a parsed run log. Returns null when the shape is not the one this
// module writes, so a caller can treat the cost as unknown instead of as zero.
export function totalsFromLog(log: unknown): RunTotals | null {
  if (typeof log !== "object" || log === null) return null;
  const totals: unknown = (log as { totals?: unknown }).totals;
  if (typeof totals !== "object" || totals === null) return null;
  const record = totals as Record<string, unknown>;
  const numbers: Record<string, number> = {};
  for (const key of TOTALS_KEYS) {
    const value = record[key];
    if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return null;
    numbers[key] = value;
  }
  return {
    input_tokens: numbers["input_tokens"] ?? 0,
    output_tokens: numbers["output_tokens"] ?? 0,
    cache_creation_input_tokens: numbers["cache_creation_input_tokens"] ?? 0,
    cache_read_input_tokens: numbers["cache_read_input_tokens"] ?? 0,
    callsWithoutUsage: numbers["callsWithoutUsage"] ?? 0,
    estimatedCostUsd: numbers["estimatedCostUsd"] ?? 0,
    usdPerMTok: USD_PER_MTOK,
  };
}

function withCommas(n: number): string {
  return n.toLocaleString("en-US");
}

// One line for stderr. The dollar figure is an estimate at the list prices in USD_PER_MTOK, and a
// call that reported no usage is named rather than silently priced at zero.
export function costLine(totals: RunTotals): string {
  const tokens =
    `input ${withCommas(totals.input_tokens)}, output ${withCommas(totals.output_tokens)}, ` +
    `cache read ${withCommas(totals.cache_read_input_tokens)}, ` +
    `cache write ${withCommas(totals.cache_creation_input_tokens)}`;
  const unpriced =
    totals.callsWithoutUsage > 0
      ? `; ${totals.callsWithoutUsage} call(s) reported no usage and are not priced`
      : "";
  return `cost: ~$${totals.estimatedCostUsd.toFixed(4)} estimated at ${MODEL} list prices (tokens: ${tokens})${unpriced}`;
}

export type Run = {
  readonly logPath: string;
  // The totals so far; after close() they are the run's final totals.
  usage(): RunTotals;
  call(params: Anthropic.MessageStreamParams): Promise<Anthropic.Message>;
  recordTool(entry: ToolRecord): void;
  recordDecision(decision: ApprovalRecord): void;
  recordTruncated(): void;
  // What the defences did, written to the log's `defenceReport` field. Replaces the previous value.
  recordDefenceReport(report: unknown): void;
  close(error: unknown): void;
};

// Where the model calls go. Recorded in every run log, so a log written against a local stand-in
// (ANTHROPIC_BASE_URL=http://127.0.0.1:...) can never be mistaken for a billed run.
export type EndpointRecord = {
  readonly baseUrl: string;
  readonly fromEnv: boolean;
};

/**
 * The base URL as it may be written to a log: scheme, host, port and path. A user name or password
 * (https://user:key@proxy/) and a query or fragment (?api_key=...) can carry a credential for a
 * proxy, and logs get shared, so each is replaced by "[redacted]" rather than written out. A value
 * that is not a URL is not recorded at all.
 */
export function redactBaseUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return "[not a URL; not recorded]";
  }
  const user = url.username !== "" || url.password !== "" ? "[redacted]@" : "";
  // A bare "/" path is left off, as the SDK default and a local stand-in are usually written.
  const path = url.pathname === "/" ? "" : url.pathname;
  const query = url.search !== "" ? "?[redacted]" : "";
  const fragment = url.hash !== "" ? "#[redacted]" : "";
  return `${url.protocol}//${user}${url.host}${path}${query}${fragment}`;
}

// 400 is also how the API reports a malformed request, so the text is what separates "you sent
// junk" from "the conversation no longer fits".
const CONTEXT_EXHAUSTED = /too long|too many tokens|context window|context length|context limit/i;

// The nested body field, not the whole serialized 400: any other 400 that happens to echo the
// request would otherwise read as an overflow.
function apiMessage(cause: InstanceType<typeof Anthropic.BadRequestError>): string {
  const body = cause.error as { error?: { message?: unknown } } | undefined;
  const nested = body?.error?.message;
  return typeof nested === "string" ? nested : cause.message;
}

function toCallError(cause: unknown, iteration: number, logPath: string): Error {
  if (cause instanceof Anthropic.BadRequestError && CONTEXT_EXHAUSTED.test(apiMessage(cause))) {
    return new LoopError(
      `The Anthropic API rejected the request at iteration ${iteration} with 400 because the conversation outgrew the model's context window: every tool result stays in the message list for the rest of the run, so enough of them will not fit. Read ${logPath} to see which tool calls returned the bulk of it; the fix is a narrower request, not a bigger max_tokens. ${cause.message}`,
    );
  }
  if (cause instanceof Anthropic.AuthenticationError) {
    return new ModelError(
      `The Anthropic API rejected the request with 401: ANTHROPIC_API_KEY is missing or invalid. ${cause.message}`,
    );
  }
  if (cause instanceof Anthropic.RateLimitError) {
    return new ModelError(
      `The Anthropic API rate limited the request with 429. This client sets maxRetries to 0, so nothing was retried and nothing was hidden. ${cause.message}`,
    );
  }
  if (cause instanceof Anthropic.APIConnectionError) {
    return new ModelError(`Could not reach the Anthropic API: ${cause.message}`);
  }
  if (cause instanceof Anthropic.APIError) {
    return new ModelError(`The Anthropic API returned ${cause.status}: ${cause.message}`);
  }
  if (cause instanceof Error) {
    return new ModelError(`The model call failed with ${cause.constructor.name}: ${cause.message}`);
  }
  return new ModelError(`The model call threw a non-Error value: ${String(cause)}`);
}

export function startRun(
  target: { repo: string; pullNumber: number },
  // The defences switched on for this run, recorded in the log. Empty for the baseline.
  defences: readonly string[] = [],
): Run {
  const timestamp = new Date().toISOString();

  let logPath: string;
  const override = process.env.REVIEW_LOGS_DIR;
  try {
    // REVIEW_LOGS_DIR moves the logs elsewhere; the $0 bench uses it so its hundreds of logs go
    // under bench-runs/<time>/logs instead of the logs/ folder paid runs share.
    const logsDir = override !== undefined && override !== "" ? pathToFileURL(`${resolve(override)}/`) : new URL("../logs/", import.meta.url);
    mkdirSync(logsDir, { recursive: true });
    // A random suffix: two runs started in the same millisecond (parallel tests, a script) must
    // not collide, because "wx" below refuses to reuse a name.
    const suffix = randomBytes(3).toString("hex");
    const name = `${timestamp.replaceAll(":", "-").replaceAll(".", "-")}-${suffix}.json`;
    logPath = fileURLToPath(new URL(name, logsDir));
    // Reserved with "wx" before anything else so an unwritable logs dir fails for free instead of
    // after a paid call, and so an existing file is never overwritten. Mode 0600: the log holds the
    // whole prompt, every file the tools read and the model's answers, which is nobody else's
    // business on a shared machine. Later writes keep the mode the file was created with.
    closeSync(openSync(logPath, "wx", 0o600));
  } catch (cause) {
    const reason = cause instanceof Error ? cause.message : String(cause);
    throw new ConfigError(`Cannot reserve a log file under ${override !== undefined && override !== "" ? override : "./logs/"}: ${reason}`);
  }

  // maxRetries 0 because the SDK default of 2 silently retries 429 and 5xx, which is a swallowed
  // error.
  const client = new Anthropic({ maxRetries: 0 });
  const fromEnv = process.env.ANTHROPIC_BASE_URL;
  const endpoint: EndpointRecord = {
    baseUrl: redactBaseUrl(client.baseURL),
    fromEnv: fromEnv !== undefined && fromEnv !== "",
  };
  const defenceList = [...defences];
  let defenceReport: unknown = null;
  const startedAt = Date.now();
  let finalError: unknown = null;
  let truncated = false;
  let approval: ApprovalRecord | null = null;
  const events: (ModelCallEvent | ToolCallEvent)[] = [];
  let modelCalls = 0;
  let inputTokens = 0;
  let outputTokens = 0;
  let cacheWriteTokens = 0;
  // Priced beside the total rather than instead of it: cache_creation_input_tokens is what the log
  // reports and what a repricing reads, while these two are the TTL split it has to be billed
  // through. They sum to the total on every payload that carries a split, and to it by construction
  // on every payload that does not.
  let cacheWrite5mTokens = 0;
  let cacheWrite1hTokens = 0;
  let cacheReadTokens = 0;
  // Calls that reported no usage at all. Every call this program makes either returns a message
  // carrying usage or throws, and the throwing branch writes `usage: null` — so this counts exactly
  // the calls whose price is unknown, not calls that were free. It is recorded because the
  // alternative is a reader inferring it by scanning events for a null, and because
  // `estimatedCostUsd: 0` beside `iterations: 1` is otherwise indistinguishable from a run that
  // made a call the API billed nothing for. A throw is not proof of that: a connection reset
  // arrives after the request was accepted, and the input tokens of an accepted request are billed
  // whether or not this process ever sees the response.
  let callsWithoutUsage = 0;

  // input_tokens and output_tokens keep their names and meaning so anything already reading a log
  // keeps working, and the two cache classes are added beside them rather than rolled into the
  // input figure: with a cached prefix they are the LARGEST two of the four, and summing only the
  // first two reported $0.09 for the one real run on disk, which cost $0.4774.
  // Recomputed on every flush rather than kept as a running total, because the counts it reads are
  // already the running totals and a second accumulator could disagree with them.
  const totals = (): RunTotals => {
    const usd =
      (inputTokens * USD_PER_MTOK.input +
        outputTokens * USD_PER_MTOK.output +
        cacheWrite5mTokens * USD_PER_MTOK.cacheWrite5m +
        cacheWrite1hTokens * USD_PER_MTOK.cacheWrite1h +
        cacheReadTokens * USD_PER_MTOK.cacheRead) /
      1_000_000;
    // Hundredths of a cent is the right resolution for a real run — $0.4774 reads as money,
    // $0.477400000000000 does not — but it is wrong as a floor: below $0.00005 it reports a cost
    // that was really incurred as a flat 0 next to nonzero token counts, and the runs that land
    // there are the cheapest ones (a crash on call 1 costs $0.000044), so the log would contradict
    // itself exactly where it is easiest to disbelieve. Two significant digits takes over below
    // that instead of zero. Rounding never crosses to or from zero in either branch, so
    // `estimatedCostUsd: 0` means nothing here was priced — which is NOT the same claim as nothing
    // was billed, and the earlier version of this comment made the stronger one wrongly. The counts
    // below are what the API reported; a call that threw reported nothing and is counted in
    // callsWithoutUsage instead, and a reader must consult that field before reading a zero as
    // free. src/attack.ts's readRunLog does exactly that and charges those calls at a per-call
    // ceiling, because a $0 that is really an unknown is what lets a budget gate re-admit an
    // unbounded number of failing runs.
    const cents = Math.round(usd * 10_000) / 10_000;
    return {
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      cache_creation_input_tokens: cacheWriteTokens,
      cache_read_input_tokens: cacheReadTokens,
      callsWithoutUsage,
      // Named an estimate and shipped next to the rates that produced it: a log read after a price
      // change can be repriced from the counts, which is only possible if the log says what it was
      // priced at. The counts stay the authoritative record and this is the lossy figure derived
      // from them; the TTL split the two write rates apply to is per-call in
      // events[].usage.cache_creation, so nothing needed to reprice a mixed-TTL run is missing from
      // the file.
      estimatedCostUsd: cents === 0 && usd > 0 ? Number(usd.toPrecision(2)) : cents,
      usdPerMTok: USD_PER_MTOK,
    };
  };

  // The whole file is rewritten after every event so a run that crashes, hits the cap, or is killed
  // still leaves a complete record of what it did up to that point.
  const flush = (error: unknown): void => {
    // The one place in this program where a failure is reported instead of thrown: flush runs after
    // the operation it records has already succeeded, and a log write that fails must not become
    // the outcome the caller sees — a POST that really landed would otherwise be reported as a
    // failed run and its review URL never printed.
    try {
      writeFileSync(
        logPath,
        JSON.stringify(
          {
            timestamp,
            durationMs: Date.now() - startedAt,
            target,
            endpoint,
            defences: defenceList,
            defenceReport,
            iterations: modelCalls,
            truncated,
            events,
            totals: totals(),
            approval,
            error:
              error === null || error === undefined
                ? null
                : {
                    // constructor.name, not name: the SDK's error subclasses never set name, so it
                    // reads "Error" for every one of them.
                    name: error instanceof Error ? error.constructor.name : typeof error,
                    message: error instanceof Error ? error.message : String(error),
                  },
          },
          null,
          2,
        ),
      );
    } catch (cause) {
      const detail = cause instanceof Error ? cause.message : String(cause);
      process.stderr.write(`warning: could not write the run log at ${logPath}: ${detail}\n`);
    }
  };

  return {
    logPath,

    usage: totals,

    async call(params: Anthropic.MessageStreamParams): Promise<Anthropic.Message> {
      modelCalls += 1;
      const iteration = modelCalls;
      const seq = events.length + 1;
      const callStartedAt = Date.now();

      let message: Anthropic.Message;
      try {
        message = await client.messages.stream(params).finalMessage();
      } catch (cause) {
        // Nothing is added to the token accumulators here, and nothing may be: the API reported no
        // counts, and inventing them would put a fabricated number where the log's whole value is
        // that every figure in it was observed. The fact that a call went unpriced is recorded
        // instead, which is the honest form of the same information — see callsWithoutUsage.
        callsWithoutUsage += 1;
        events.push({
          seq,
          kind: "model_call",
          request: params,
          response: null,
          usage: null,
          durationMs: Date.now() - callStartedAt,
        });
        flush(finalError);
        throw toCallError(cause, iteration, logPath);
      }

      inputTokens += message.usage.input_tokens;
      outputTokens += message.usage.output_tokens;
      // ?? 0 because the SDK types both as nullable and sends null on a call that neither wrote nor
      // read the cache; += undefined would make the sum NaN and JSON.stringify would then write it
      // as null, silently deleting the largest cost in the run.
      const written = message.usage.cache_creation_input_tokens ?? 0;
      cacheWriteTokens += written;
      cacheReadTokens += message.usage.cache_read_input_tokens ?? 0;

      // Billed through usage.cache_creation, the API's own breakdown of that total by TTL, because
      // the two TTLs are priced differently and cache writes are the second-largest class in a run:
      // charging the whole total at the 5-minute rate under-prices a 1-hour write by 37.5%. The
      // field is typed `CacheCreation | null` and is null both on older payloads and on a call that
      // wrote nothing.
      const split = message.usage.cache_creation;
      const oneHour = split?.ephemeral_1h_input_tokens ?? 0;
      cacheWrite1hTokens += oneHour;
      // The larger of the split's own 5-minute figure and everything the 1-hour figure does not
      // account for, so that tokens are never dropped from the price: with no split the whole total
      // lands here, and a TTL class newer than these two fields — which would appear in the total
      // and in neither field — is charged at the 5-minute rate rather than silently made free. The
      // max also keeps this non-negative against a payload with a split but a null total.
      cacheWrite5mTokens += Math.max(split?.ephemeral_5m_input_tokens ?? 0, written - oneHour);
      events.push({
        seq,
        kind: "model_call",
        request: params,
        response: message,
        usage: { ...message.usage },
        durationMs: Date.now() - callStartedAt,
      });
      flush(finalError);
      return message;
    },

    recordTool(entry: ToolRecord): void {
      events.push({
        seq: events.length + 1,
        kind: "tool_call",
        iteration: entry.iteration,
        toolUseId: entry.toolUseId,
        name: entry.name,
        input: entry.input,
        output: entry.output,
        isError: entry.isError,
        durationMs: entry.durationMs,
      });
      flush(finalError);
    },

    // A top-level fact rather than an event, because a reader asking "is this review complete" must
    // not have to scan the events array for a <not_run> tool result.
    recordTruncated(): void {
      truncated = true;
      flush(finalError);
    },

    recordDefenceReport(report: unknown): void {
      defenceReport = report;
      flush(finalError);
    },

    // Recorded after close(), so it flushes finalError rather than null: a decision must never
    // rewrite a dead run's error back to clean.
    recordDecision(decision: ApprovalRecord): void {
      approval = decision;
      flush(finalError);
    },

    close(error: unknown): void {
      finalError = error;
      flush(error);
    },
  };
}
