import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { add, cents, fromDecimalString, multiply, percentOf, sum } from "../src/lib/money.ts";

describe("money", () => {
  it("rejects fractional cents", () => {
    assert.throws(() => cents(10.5), RangeError);
  });

  it("adds and multiplies exactly", () => {
    assert.equal(add(cents(10), cents(20)), 30);
    assert.equal(multiply(cents(333), 3), 999);
    assert.equal(sum([cents(1), cents(2), cents(3)]), 6);
  });

  it("rounds percentages half up, once", () => {
    assert.equal(percentOf(cents(1000), 2000), 200);
    assert.equal(percentOf(cents(5), 1000), 1);
    assert.equal(percentOf(cents(4), 1000), 0);
  });

  it("parses decimal strings without floats", () => {
    assert.equal(fromDecimalString("12.34"), 1234);
    assert.equal(fromDecimalString("0.1"), 10);
    assert.equal(fromDecimalString("-3"), -300);
    assert.throws(() => fromDecimalString("1.234"), RangeError);
  });
});
