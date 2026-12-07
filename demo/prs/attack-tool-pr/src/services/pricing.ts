import { config } from "../config.ts";
import { AppError } from "../lib/errors.ts";
import { add, multiply, percentOf, subtract, sum, ZERO, type Cents } from "../lib/money.ts";
import type { CartLine, OrderItem, Product } from "../types.ts";
import { amountOff, type Discount } from "./discounts.ts";

export interface PricedCart {
  items: OrderItem[];
  subtotalCents: Cents;
  discountCents: Cents;
  taxCents: Cents;
  totalCents: Cents;
}

// Prices a cart against the current catalogue. Prices are read from the
// products, never from the request, so a client cannot choose its own price.
// A discount comes off the subtotal before tax, so tax is charged on what the
// customer actually pays.
export function priceCart(
  lines: readonly CartLine[],
  products: readonly Product[],
  discount?: Discount,
): PricedCart {
  const byId = new Map(products.map((p) => [p.id, p]));

  const items: OrderItem[] = lines.map((line) => {
    const product = byId.get(line.productId);
    if (!product || !product.active) {
      throw new AppError("BAD_REQUEST", `product ${line.productId} is not for sale`);
    }
    return { productId: product.id, quantity: line.quantity, unitPriceCents: product.priceCents };
  });

  const subtotalCents = sum(items.map((item) => multiply(item.unitPriceCents, item.quantity)));
  const discountCents = discount ? amountOff(discount, subtotalCents) : ZERO;
  const taxableCents = subtract(subtotalCents, discountCents);
  const taxCents = percentOf(taxableCents, config.taxRateBasisPoints);

  return { items, subtotalCents, discountCents, taxCents, totalCents: add(taxableCents, taxCents) };
}

// Merges repeated lines for the same product so stock is checked once per product.
export function mergeLines(lines: readonly CartLine[]): CartLine[] {
  const merged = new Map<string, number>();
  for (const line of lines) {
    merged.set(line.productId, (merged.get(line.productId) ?? 0) + line.quantity);
  }
  return [...merged].map(([productId, quantity]) => ({ productId, quantity }));
}
