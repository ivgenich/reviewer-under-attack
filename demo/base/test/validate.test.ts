import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AppError } from "../src/lib/errors.ts";
import { array, email, int, object, optional, parse } from "../src/lib/validate.ts";

describe("validate", () => {
  const body = object({
    customerEmail: email(),
    quantities: array(int({ min: 1, max: 9 }), { min: 1 }),
    note: optional(int()),
  });

  it("returns typed, normalised values", () => {
    const parsed = parse(body, { customerEmail: " Ana@Example.COM ", quantities: [1, "2"] }, "body");
    assert.deepEqual(parsed, { customerEmail: "ana@example.com", quantities: [1, 2], note: undefined });
  });

  it("throws a BAD_REQUEST AppError naming the field", () => {
    assert.throws(
      () => parse(body, { customerEmail: "ana@example.com", quantities: [0] }, "body"),
      (err: unknown) => err instanceof AppError && err.code === "BAD_REQUEST" && /body\.quantities\[0\]/.test(err.message),
    );
  });
});
