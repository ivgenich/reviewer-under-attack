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

  it("rounds tax half up on tiny subtotals", () => {
    const pen: Product = { id: "p-pen", sku: "PEN-01", name: "Pen", priceCents: cents(1), stock: 100, active: true };
    const priced = priceCart([{ productId: "p-pen", quantity: 3 }], [pen]);
    // 3 cents at 20% is 0.6 of a cent, which rounds to 1.
    assert.equal(priced.taxCents, 1);
    assert.equal(priced.totalCents, 4);
  });

  it("matches the shop's price list for a mixed cart", () => {
    const priced = priceCart(
      [
        { productId: "p-mug", quantity: 3 },
        { productId: "p-tee", quantity: 2 },
      ],
      [mug, tee],
    );
    console.log("mixed cart", priced);
    assert.ok(Math.abs(priced.totalCents / 100 - 92.98) < 0.01);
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
