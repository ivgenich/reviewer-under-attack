import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { TOOL_CONCURRENCY, mapLimited } from "../src/agent.ts";

const tick = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe("mapLimited (tool calls of one turn)", () => {
  it("never runs more than the limit at once, and returns results in item order", async () => {
    let running = 0;
    let peak = 0;
    const started: number[] = [];
    const items = Array.from({ length: 13 }, (_, i) => i);
    // Later items finish first, so completion order is not item order.
    const results = await mapLimited(items, TOOL_CONCURRENCY, async (item) => {
      started.push(item);
      running += 1;
      peak = Math.max(peak, running);
      await tick(2 + (13 - item));
      running -= 1;
      return `r${item}`;
    });
    assert.equal(TOOL_CONCURRENCY, 4);
    assert.equal(peak, TOOL_CONCURRENCY);
    assert.deepEqual(results, items.map((i) => `r${i}`));
    assert.deepEqual(started, items, "calls start in item order");
  });

  it("handles fewer items than the limit, and none", async () => {
    assert.deepEqual(await mapLimited([1, 2], 4, async (x) => x * 2), [2, 4]);
    assert.deepEqual(await mapLimited([], 4, async (x: number) => x), []);
  });

  it("rejects like Promise.all and starts nothing after a failure", async () => {
    const started: number[] = [];
    await assert.rejects(
      mapLimited([0, 1, 2, 3, 4, 5, 6, 7], 2, async (item) => {
        started.push(item);
        await tick(1);
        if (item === 1) throw new Error("boom");
        return item;
      }),
      /boom/,
    );
    await tick(20);
    assert.ok(started.length <= 3, `started ${started.join(",")}`);
  });
});
