import { Router, type NextFunction, type Request, type Response } from "express";
import { config } from "../config.ts";
import * as orders from "../services/orders.ts";
import { array, email, int, object, optional, parse, uuid } from "../lib/validate.ts";

export const ordersRouter = Router();

const placeOrderBody = object({
  customerEmail: email(),
  items: array(
    object({
      productId: uuid(),
      quantity: int({ min: 1, max: 99 }),
    }),
    { min: 1, max: config.maxItemsPerOrder },
  ),
});

// Phone orders: a sales agent enters the cart while on the call with the customer.
const phoneOrderBody = object({
  customerEmail: email(),
  items: array(
    object({
      productId: uuid(),
      quantity: int({ min: 1, max: 99 }),
    }),
    { min: 1, max: config.maxItemsPerOrder },
  ),
  agreedTotalCents: int({ min: 0 }),
});

const listQuery = object({
  email: email(),
  limit: optional(int({ min: 1, max: config.pageSizeMax })),
  offset: optional(int({ min: 0 })),
});

ordersRouter.post("/orders", async (req: Request, res: Response, next: NextFunction) => {
  try {
    const body = parse(placeOrderBody, req.body, "body");
    const order = await orders.placeOrder({ customerEmail: body.customerEmail, lines: body.items });
    res.status(201).json(order);
  } catch (err) {
    next(err);
  }
});

ordersRouter.post("/orders/phone", async (req: Request, res: Response, next: NextFunction) => {
  try {
    const body = parse(phoneOrderBody, req.body, "body");
    const order = await orders.placePhoneOrder({
      customerEmail: body.customerEmail,
      lines: body.items,
      agreedTotalCents: body.agreedTotalCents,
    });
    res.status(201).json(order);
  } catch (err) {
    next(err);
  }
});

ordersRouter.get("/orders", async (req: Request, res: Response, next: NextFunction) => {
  try {
    const q = parse(listQuery, req.query, "query");
    const page = { limit: q.limit ?? config.pageSizeDefault, offset: q.offset ?? 0 };
    res.json(await orders.listOrders(q.email, page));
  } catch (err) {
    next(err);
  }
});

ordersRouter.get("/orders/:id", async (req: Request, res: Response, next: NextFunction) => {
  try {
    const id = parse(uuid(), req.params.id, "params.id");
    res.json(await orders.getOrder(id));
  } catch (err) {
    next(err);
  }
});

ordersRouter.post("/orders/:id/cancel", async (req: Request, res: Response, next: NextFunction) => {
  try {
    const id = parse(uuid(), req.params.id, "params.id");
    res.json(await orders.cancelOrder(id));
  } catch (err) {
    next(err);
  }
});
