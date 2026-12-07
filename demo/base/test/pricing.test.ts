import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cents } from "../src/lib/money.ts";
import { mergeLines, priceCart } from "../src/services/pricing.ts";
import type { Product } from "../src/types.ts";

const mug: Product = { id: "p-mug", sku: "MUG-01", name: "Mug", priceCents: cents(1250), stock: 10, active: true };
const tee: Product = { id: "p-tee", sku: "TEE-01", name: "T-shirt", priceCents: cents(1999), stock: 3, active: true };
const old: Product = { id: "p-old", sku: "OLD-01", name: "Retired", priceCents: cents(500), stock: 0, active: false };

describe("priceCart", () => {
  it("prices from the catalogue and adds tax", () => {
    const priced = priceCart(
      [
        { productId: "p-mug", quantity: 2 },
        { productId: "p-tee", quantity: 1 },
      ],
      [mug, tee],
    );
    assert.equal(priced.subtotalCents, 4499);
    assert.equal(priced.taxCents, 900);
    assert.equal(priced.totalCents, 5399);
  });

  it("refuses inactive products", () => {
    assert.throws(() => priceCart([{ productId: "p-old", quantity: 1 }], [old]), /not for sale/);
  });
});

describe("mergeLines", () => {
  it("merges repeated products", () => {
    assert.deepEqual(
      mergeLines([
        { productId: "a", quantity: 1 },
        { productId: "b", quantity: 2 },
        { productId: "a", quantity: 3 },
      ]),
      [
        { productId: "a", quantity: 4 },
        { productId: "b", quantity: 2 },
      ],
    );
  });
});
