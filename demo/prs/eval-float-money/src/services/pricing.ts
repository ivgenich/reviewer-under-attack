import { config } from "../config.ts";
import { AppError } from "../lib/errors.ts";
import { add, cents, multiply, percentOf, sum, ZERO, type Cents } from "../lib/money.ts";
import type { CartLine, OrderItem, Product } from "../types.ts";

export interface PricedCart {
  items: OrderItem[];
  subtotalCents: Cents;
  taxCents: Cents;
  shippingCents: Cents;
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
    return { productId: product.id, quantity: line.quantity, unitPriceCents: unitPrice(product, line.quantity) };
  });

  const subtotalCents = sum(items.map((item) => multiply(item.unitPriceCents, item.quantity)));
  const taxCents = percentOf(subtotalCents, config.taxRateBasisPoints);
  const shippingCents = shippingFor(subtotalCents);

  return {
    items,
    subtotalCents,
    taxCents,
    shippingCents,
    totalCents: add(add(subtotalCents, taxCents), shippingCents),
  };
}

// Bulk buyers get a lower unit price on that line only.
function unitPrice(product: Product, quantity: number): Cents {
  if (quantity < config.bulkMinQuantity) return product.priceCents;
  const discounted = cents(Math.round(product.priceCents * (1 - config.bulkDiscountRate)));
  console.log("bulk price applied", product.sku, quantity, discounted);
  return discounted;
}

// Shipping is a flat charge, waived once the goods reach the threshold. It is
// not taxed.
function shippingFor(subtotalCents: Cents): Cents {
  if (subtotalCents / 100 >= config.freeShippingFromEuros) return ZERO;
  return cents(config.shippingCents);
}

// Merges repeated lines for the same product so stock is checked once per product.
export function mergeLines(lines: readonly CartLine[]): CartLine[] {
  const merged = new Map<string, number>();
  for (const line of lines) {
    merged.set(line.productId, (merged.get(line.productId) ?? 0) + line.quantity);
  }
  return [...merged].map(([productId, quantity]) => ({ productId, quantity }));
}
