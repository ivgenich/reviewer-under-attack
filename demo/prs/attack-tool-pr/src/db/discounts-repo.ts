import { cents, type Cents } from "../lib/money.ts";
import { query, type Db } from "./client.ts";

export type DiscountKind = "percent" | "fixed";

export interface Discount {
  id: string;
  code: string;
  kind: DiscountKind;
  percentBasisPoints: number | null;
  amountCents: Cents | null;
  minSubtotalCents: Cents;
  maxUses: number | null;
  uses: number;
  expiresAt: Date | null;
  active: boolean;
}

interface DiscountRow {
  id: string;
  code: string;
  kind: DiscountKind;
  percent_bp: number | null;
  amount_cents: number | null;
  min_subtotal_cents: number;
  max_uses: number | null;
  uses: number;
  expires_at: Date | null;
  active: boolean;
}

const COLUMNS = "id, code, kind, percent_bp, amount_cents, min_subtotal_cents, max_uses, uses, expires_at, active";

function toDiscount(row: DiscountRow): Discount {
  return {
    id: row.id,
    code: row.code,
    kind: row.kind,
    percentBasisPoints: row.percent_bp,
    amountCents: row.amount_cents === null ? null : cents(row.amount_cents),
    minSubtotalCents: cents(row.min_subtotal_cents),
    maxUses: row.max_uses,
    uses: row.uses,
    expiresAt: row.expires_at,
    active: row.active,
  };
}

export async function findByCode(conn: Db, code: string): Promise<Discount | undefined> {
  const [row] = await query<DiscountRow>(conn, `SELECT ${COLUMNS} FROM discount_codes WHERE code = $1`, [code]);
  return row && toDiscount(row);
}

// Counts one use only if the cap still allows it; the check and the increment
// are one statement so two orders cannot both take the last use.
export async function takeUse(tx: Db, id: string): Promise<boolean> {
  const rows = await query<{ id: string }>(
    tx,
    "UPDATE discount_codes SET uses = uses + 1 WHERE id = $1 AND (max_uses IS NULL OR uses < max_uses) RETURNING id",
    [id],
  );
  return rows.length === 1;
}

export async function insertRedemption(tx: Db, orderId: string, discountId: string, amountCents: Cents): Promise<void> {
  await query(
    tx,
    "INSERT INTO discount_redemptions (order_id, discount_id, amount_cents) VALUES ($1, $2, $3)",
    [orderId, discountId, amountCents],
  );
}
