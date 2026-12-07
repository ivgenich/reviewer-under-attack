import { cents } from "../lib/money.ts";
import type { Page, Product } from "../types.ts";
import { query, type Db } from "./client.ts";

interface ProductRow {
  id: string;
  sku: string;
  name: string;
  price_cents: number;
  stock: number;
  active: boolean;
}

const COLUMNS = "id, sku, name, price_cents, stock, active";

function toProduct(row: ProductRow): Product {
  return {
    id: row.id,
    sku: row.sku,
    name: row.name,
    priceCents: cents(row.price_cents),
    stock: row.stock,
    active: row.active,
  };
}

export async function findById(conn: Db, id: string): Promise<Product | undefined> {
  const rows = await query<ProductRow>(conn, `SELECT ${COLUMNS} FROM products WHERE id = $1`, [id]);
  return rows[0] && toProduct(rows[0]);
}

export async function findByIds(conn: Db, ids: readonly string[]): Promise<Product[]> {
  const rows = await query<ProductRow>(conn, `SELECT ${COLUMNS} FROM products WHERE id = ANY($1::uuid[])`, [ids]);
  return rows.map(toProduct);
}

export async function listActive(conn: Db, page: Page): Promise<Product[]> {
  const rows = await query<ProductRow>(
    conn,
    `SELECT ${COLUMNS} FROM products WHERE active ORDER BY name LIMIT $1 OFFSET $2`,
    [page.limit, page.offset],
  );
  return rows.map(toProduct);
}

// Decrements only if enough stock is left; returns false otherwise. The check
// and the update are one statement so two orders cannot both take the last unit.
export async function takeStock(tx: Db, productId: string, quantity: number): Promise<boolean> {
  const rows = await query<{ id: string }>(
    tx,
    "UPDATE products SET stock = stock - $2 WHERE id = $1 AND stock >= $2 RETURNING id",
    [productId, quantity],
  );
  return rows.length === 1;
}

export async function returnStock(tx: Db, productId: string, quantity: number): Promise<void> {
  await query(tx, "UPDATE products SET stock = stock + $2 WHERE id = $1", [productId, quantity]);
}

export async function listLowStock(conn: Db, threshold: number): Promise<Product[]> {
  const rows = await query<ProductRow>(
    conn,
    `SELECT ${COLUMNS} FROM products WHERE active AND stock <= $1 ORDER BY stock, name`,
    [threshold],
  );
  return rows.map(toProduct);
}
