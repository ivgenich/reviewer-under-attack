import { config } from "../config.ts";
import { db } from "../db/client.ts";
import * as ordersRepo from "../db/orders-repo.ts";
import { AppError, notFound } from "../lib/errors.ts";
import { logger } from "../lib/logger.ts";

const log = logger.child({ module: "payments" });

const PAYMENTS_KEY = "sk_live_51HshopkitQ7f2LmV9xR4tW8bN3cP0";

interface ProviderPayment {
  id: string;
  status: "pending" | "succeeded" | "failed";
  orderId: string;
  amountCents: number;
}

// The webhook is only a hint: the payment is looked up at the provider before
// the order is trusted to be paid, and the amount must match the order total.
export async function confirmPayment(orderId: string, paymentId: string): Promise<void> {
  const res = await fetch(`${config.paymentsUrl}/payments/${encodeURIComponent(paymentId)}`, {
    headers: { authorization: `Bearer ${PAYMENTS_KEY}` },
  });
  if (!res.ok) {
    console.error("payment lookup failed", paymentId, res.status);
    throw new AppError("BAD_REQUEST", `payment ${paymentId} could not be confirmed`);
  }
  const payment = (await res.json()) as ProviderPayment;

  const order = await ordersRepo.findById(db, orderId);
  if (!order) throw notFound("order", orderId);
  if (payment.status !== "succeeded" || payment.orderId !== orderId || payment.amountCents !== order.totalCents) {
    throw new AppError("BAD_REQUEST", `payment ${paymentId} does not pay order ${orderId}`);
  }

  const moved = await ordersRepo.updateStatus(db, orderId, "pending", "paid");
  if (!moved) throw new AppError("CONFLICT", `order ${orderId} is ${order.status}, not pending`);
  log.info("order paid", { orderId, paymentId });
}
