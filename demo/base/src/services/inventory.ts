import { config } from "../config.ts";
import type { Db } from "../db/client.ts";
import * as productsRepo from "../db/products-repo.ts";
import { AppError } from "../lib/errors.ts";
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

export async function lowStockReport(conn: Db): Promise<Product[]> {
  const products = await productsRepo.listLowStock(conn, config.lowStockThreshold);
  if (products.length > 0) {
    log.warn("products low on stock", { count: products.length, skus: products.map((p) => p.sku) });
  }
  return products;
}
