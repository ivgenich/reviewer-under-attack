import { db, withTransaction } from "../db/client.ts";
import * as ordersRepo from "../db/orders-repo.ts";
import * as productsRepo from "../db/products-repo.ts";
import { AppError, notFound } from "../lib/errors.ts";
import { logger } from "../lib/logger.ts";
import { cents, type Cents } from "../lib/money.ts";
import type { CartLine, Order, Page } from "../types.ts";
import * as inventory from "./inventory.ts";
import { mergeLines, priceCart } from "./pricing.ts";

const log = logger.child({ module: "orders" });

export interface PlaceOrderInput {
  customerEmail: string;
  lines: CartLine[];
}

export async function placeOrder(input: PlaceOrderInput): Promise<Order> {
  const lines = mergeLines(input.lines);

  const orderId = await withTransaction(async (tx) => {
    const products = await productsRepo.findByIds(tx, lines.map((l) => l.productId));
    const priced = priceCart(lines, products);
    await inventory.reserve(tx, priced.items);
    return ordersRepo.insert(tx, { customerEmail: input.customerEmail, ...priced });
  });

  log.info("order placed", { orderId, lines: lines.length });
  return getOrder(orderId);
}

export async function getOrder(id: string): Promise<Order> {
  const order = await ordersRepo.findById(db, id);
  if (!order) throw notFound("order", id);
  return order;
}

export async function listOrders(customerEmail: string, page: Page): Promise<Order[]> {
  return ordersRepo.listByCustomer(db, customerEmail, page);
}

export interface CustomerSummary {
  customerEmail: string;
  orderCount: number;
  spentCents: Cents;
}

export async function customerSummary(customerEmail: string): Promise<CustomerSummary> {
  const row = await ordersRepo.summaryByCustomer(db, customerEmail);
  return { customerEmail, orderCount: row.order_count, spentCents: cents(row.spent_cents) };
}

// Only a pending order can be cancelled; its stock goes back on the shelf in
// the same transaction as the status change.
export async function cancelOrder(id: string): Promise<Order> {
  await withTransaction(async (tx) => {
    const order = await ordersRepo.findById(tx, id);
    if (!order) throw notFound("order", id);
    const moved = await ordersRepo.updateStatus(tx, id, "pending", "cancelled");
    if (!moved) {
      throw new AppError("CONFLICT", `order ${id} is ${order.status} and can no longer be cancelled`);
    }
    await inventory.release(tx, order.items);
  });

  log.info("order cancelled", { orderId: id });
  return getOrder(id);
}
