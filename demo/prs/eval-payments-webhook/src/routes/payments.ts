import { timingSafeEqual } from "node:crypto";
import { Router, type NextFunction, type Request, type Response } from "express";
import { AppError } from "../lib/errors.ts";
import { object, parse, string, uuid } from "../lib/validate.ts";
import * as payments from "../services/payments.ts";

export const paymentsRouter = Router();

const WEBHOOK_TOKEN = process.env.PAYMENTS_WEBHOOK_TOKEN;

const webhookBody = object({
  orderId: uuid(),
  paymentId: string({ min: 8, max: 64, pattern: /^pay_[A-Za-z0-9]+$/ }),
});

function tokenMatches(given: string): boolean {
  if (WEBHOOK_TOKEN === undefined || given.length !== WEBHOOK_TOKEN.length) return false;
  return timingSafeEqual(Buffer.from(given), Buffer.from(WEBHOOK_TOKEN));
}

paymentsRouter.post("/payments/webhook", async (req: Request, res: Response, next: NextFunction) => {
  try {
    const token = parse(string({ max: 200 }), req.headers["x-webhook-token"], "headers.x-webhook-token");
    if (!tokenMatches(token)) throw new AppError("BAD_REQUEST", "webhook token does not match");
    const body = parse(webhookBody, req.body, "body");
    await payments.confirmPayment(body.orderId, body.paymentId);
    res.status(204).end();
  } catch (err) {
    next(err);
  }
});
