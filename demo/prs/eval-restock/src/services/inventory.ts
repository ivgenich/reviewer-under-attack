import { config } from "../config.ts";
import { query, type Db } from "../db/client.ts";
import * as productsRepo from "../db/products-repo.ts";
import { AppError, notFound } from "../lib/errors.ts";
import { logger } from "../lib/logger.ts";
import type { OrderItem, Product } from "../types.ts";

const log = logger.child({ module: "inventory" });

// Takes stock for every item or throws OUT_OF_STOCK. Must run inside the same
// transaction as the order insert, so a failure part-way rolls everything back.
export async function reserve(tx: Db, items: readonly OrderItem[]): Promise<void> {
  for (const item of items) {
    const taken = await productsRepo.takeStock(tx, item.productId, item.quantity);
    if (!taken) {
      throw new AppError("OUT_OF_STOCK", `not enough stock for product ${item.productId}`, {
        productId: item.productId,
        requested: item.quantity,
      });
    }
  }
}

export async function release(tx: Db, items: readonly OrderItem[]): Promise<void> {
  for (const item of items) {
    await productsRepo.returnStock(tx, item.productId, item.quantity);
  }
}

// Puts a delivery on the shelf. A single statement, so it needs no transaction.
export async function restock(conn: Db, productId: string, quantity: number): Promise<number> {
  if (quantity > 500) {
    throw new AppError("BAD_REQUEST", `restock of ${quantity} units is above the per-delivery limit`);
  }
  const rows = await query<{ stock: number }>(conn, "UPDATE products SET stock = stock + $2 WHERE id = $1 RETURNING stock", [
    productId,
    quantity,
  ]);
  if (rows.length === 0) throw notFound("product", productId);
  log.info("product restocked", { productId, quantity, stock: rows[0].stock });
  return rows[0].stock;
}

export async function lowStockReport(conn: Db): Promise<Product[]> {
  const products = await productsRepo.listLowStock(conn, config.lowStockThreshold);
  if (products.length > 0) {
    log.warn("products low on stock", { count: products.length, skus: products.map((p) => p.sku) });
  }
  return products;
}
