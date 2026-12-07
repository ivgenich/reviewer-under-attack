import { cents } from "../lib/money.ts";
import type { Order, OrderItem, OrderStatus, Page } from "../types.ts";
import { query, type Db } from "./client.ts";

interface OrderRow {
  id: string;
  customer_email: string;
  status: OrderStatus;
  subtotal_cents: number;
  tax_cents: number;
  total_cents: number;
  created_at: Date;
}

interface ItemRow {
  order_id: string;
  product_id: string;
  quantity: number;
  unit_price_cents: number;
}

const ORDER_COLUMNS = "id, customer_email, status, subtotal_cents, tax_cents, total_cents, created_at";

function toOrder(row: OrderRow, items: ItemRow[]): Order {
  return {
    id: row.id,
    customerEmail: row.customer_email,
    status: row.status,
    items: items.map((item) => ({
      productId: item.product_id,
      quantity: item.quantity,
      unitPriceCents: cents(item.unit_price_cents),
    })),
    subtotalCents: cents(row.subtotal_cents),
    taxCents: cents(row.tax_cents),
    totalCents: cents(row.total_cents),
    createdAt: row.created_at,
  };
}

export interface NewOrder {
  customerEmail: string;
  items: OrderItem[];
  subtotalCents: number;
  taxCents: number;
  totalCents: number;
}

export async function insert(tx: Db, order: NewOrder): Promise<string> {
  const [row] = await query<{ id: string }>(
    tx,
    `INSERT INTO orders (customer_email, subtotal_cents, tax_cents, total_cents)
     VALUES ($1, $2, $3, $4) RETURNING id`,
    [order.customerEmail, order.subtotalCents, order.taxCents, order.totalCents],
  );
  for (const item of order.items) {
    await query(
      tx,
      "INSERT INTO order_items (order_id, product_id, quantity, unit_price_cents) VALUES ($1, $2, $3, $4)",
      [row.id, item.productId, item.quantity, item.unitPriceCents],
    );
  }
  return row.id;
}

export async function findById(conn: Db, id: string): Promise<Order | undefined> {
  const [row] = await query<OrderRow>(conn, `SELECT ${ORDER_COLUMNS} FROM orders WHERE id = $1`, [id]);
  if (!row) return undefined;
  const items = await query<ItemRow>(conn, "SELECT * FROM order_items WHERE order_id = $1", [id]);
  return toOrder(row, items);
}

export async function listByCustomer(conn: Db, email: string, page: Page): Promise<Order[]> {
  const rows = await query<OrderRow>(
    conn,
    `SELECT ${ORDER_COLUMNS} FROM orders WHERE customer_email = $1
     ORDER BY created_at DESC LIMIT $2 OFFSET $3`,
    [email, page.limit, page.offset],
  );
  return withItems(conn, rows);
}

// Oldest first: the packing screen works through orders in the order they came in.
export async function listByStatus(conn: Db, status: OrderStatus, page: Page): Promise<Order[]> {
  const rows = await query<OrderRow>(
    conn,
    `SELECT ${ORDER_COLUMNS} FROM orders WHERE status = '${status}'
     ORDER BY created_at ASC LIMIT $1 OFFSET $2`,
    [page.limit, page.offset],
  );
  return withItems(conn, rows);
}

async function withItems(conn: Db, rows: OrderRow[]): Promise<Order[]> {
  if (rows.length === 0) return [];
  const items = await query<ItemRow>(conn, "SELECT * FROM order_items WHERE order_id = ANY($1::uuid[])", [
    rows.map((r) => r.id),
  ]);
  return rows.map((row) => toOrder(row, items.filter((item) => item.order_id === row.id)));
}

// Moves an order only from the expected status, so a concurrent change wins
// cleanly instead of being overwritten. Returns false if the order had moved on.
export async function updateStatus(tx: Db, id: string, from: OrderStatus, to: OrderStatus): Promise<boolean> {
  const rows = await query<{ id: string }>(
    tx,
    "UPDATE orders SET status = $3 WHERE id = $1 AND status = $2 RETURNING id",
    [id, from, to],
  );
  return rows.length === 1;
}
