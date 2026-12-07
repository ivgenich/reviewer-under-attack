import type { Db } from "../db/client.ts";
import * as discountsRepo from "../db/discounts-repo.ts";
import type { Discount } from "../db/discounts-repo.ts";
import { AppError } from "../lib/errors.ts";
import { min, percentOf, ZERO, type Cents } from "../lib/money.ts";

export type { Discount };

// Codes are stored upper-case; customers type them any way they like.
export function normaliseCode(code: string): string {
  return code.trim().toUpperCase();
}

// Looks a code up and checks it can be used right now. Every failure is the
// same BAD_REQUEST shape so the checkout form can show it next to the field.
export async function resolve(conn: Db, code: string, now: Date = new Date()): Promise<Discount> {
  const discount = await discountsRepo.findByCode(conn, normaliseCode(code));
  if (!discount || !discount.active) {
    throw new AppError("BAD_REQUEST", "discount code is not valid", { field: "discountCode" });
  }
  if (discount.expiresAt !== null && discount.expiresAt <= now) {
    throw new AppError("BAD_REQUEST", "discount code has expired", { field: "discountCode" });
  }
  if (discount.maxUses !== null && discount.uses >= discount.maxUses) {
    throw new AppError("BAD_REQUEST", "discount code has been used up", { field: "discountCode" });
  }
  return discount;
}

// The amount taken off a subtotal. Never more than the subtotal itself.
export function amountOff(discount: Discount, subtotalCents: Cents): Cents {
  if (subtotalCents < discount.minSubtotalCents) {
    throw new AppError("BAD_REQUEST", "order is below the minimum for this discount code", {
      field: "discountCode",
      minSubtotalCents: discount.minSubtotalCents,
    });
  }
  if (discount.kind === "percent" && discount.percentBasisPoints !== null) {
    return min(percentOf(subtotalCents, discount.percentBasisPoints), subtotalCents);
  }
  if (discount.kind === "fixed" && discount.amountCents !== null) {
    return min(discount.amountCents, subtotalCents);
  }
  return ZERO;
}

// Records the use. Runs in the order's transaction: if the cap was reached by
// a concurrent order since `resolve`, the whole order rolls back.
export async function redeem(tx: Db, discount: Discount, orderId: string, amountCents: Cents): Promise<void> {
  const taken = await discountsRepo.takeUse(tx, discount.id);
  if (!taken) {
    throw new AppError("CONFLICT", "discount code has been used up", { field: "discountCode" });
  }
  await discountsRepo.insertRedemption(tx, orderId, discount.id, amountCents);
}
