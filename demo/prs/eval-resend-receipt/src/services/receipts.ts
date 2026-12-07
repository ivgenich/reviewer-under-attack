import { config } from "../config.ts";
import { AppError } from "../lib/errors.ts";
import { logger } from "../lib/logger.ts";
import { format, multiply } from "../lib/money.ts";
import type { Order } from "../types.ts";

const log = logger.child({ module: "receipts" });

function receiptText(order: Order): string {
  const money = (amount: Parameters<typeof format>[0]) => format(amount, config.currency);
  return [
    `Order ${order.id}`,
    ...order.items.map((item) => `${item.quantity} x ${item.productId}  ${money(multiply(item.unitPriceCents, item.quantity))}`),
    `Subtotal  ${money(order.subtotalCents)}`,
    `Tax       ${money(order.taxCents)}`,
    `Total     ${money(order.totalCents)}`,
  ].join("\n");
}

// Hands the receipt to the mail service; delivery is the mail service's job.
export async function sendReceipt(order: Order): Promise<void> {
  const res = await fetch(`${config.mailerUrl}/messages`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      to: order.customerEmail,
      subject: `Your receipt for order ${order.id}`,
      text: receiptText(order),
    }),
  });
  if (!res.ok) {
    throw new AppError("INTERNAL", `mail service refused the receipt for order ${order.id}`, { status: res.status });
  }
  log.info("receipt sent", { orderId: order.id });
}
