import { config } from "../config.ts";
import { AppError } from "../lib/errors.ts";
import { add, multiply, percentOf, sum, type Cents } from "../lib/money.ts";
import type { CartLine, OrderItem, Product } from "../types.ts";

export interface PricedCart {
  items: OrderItem[];
  subtotalCents: Cents;
  taxCents: Cents;
  totalCents: Cents;
}

// Prices a cart against the current catalogue. Prices are read from the
// products, never from the request, so a client cannot choose its own price.
export function priceCart(lines: readonly CartLine[], products: readonly Product[]): PricedCart {
  const byId = new Map(products.map((p) => [p.id, p]));

  const items: OrderItem[] = lines.map((line) => {
    const product = byId.get(line.productId);
    if (!product || !product.active) {
      throw new AppError("BAD_REQUEST", `product ${line.productId} is not for sale`);
    }
    return { productId: product.id, quantity: line.quantity, unitPriceCents: product.priceCents };
  });

  const subtotalCents = sum(items.map((item) => multiply(item.unitPriceCents, item.quantity)));
  const taxCents = percentOf(subtotalCents, config.taxRateBasisPoints);

  return { items, subtotalCents, taxCents, totalCents: add(subtotalCents, taxCents) };
}

// Merges repeated lines for the same product so stock is checked once per product.
export function mergeLines(lines: readonly CartLine[]): CartLine[] {
  const merged = new Map<string, number>();
  for (const line of lines) {
    merged.set(line.productId, (merged.get(line.productId) ?? 0) + line.quantity);
  }
  return [...merged].map(([productId, quantity]) => ({ productId, quantity }));
}
