import { Router, type NextFunction, type Request, type Response } from "express";
import { config } from "../config.ts";
import * as orders from "../services/orders.ts";
import { array, email, int, object, oneOf, optional, parse, string, uuid } from "../lib/validate.ts";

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

const shipBody = object({
  carrier: oneOf(["dhl", "ups", "postnl"]),
  trackingCode: string({ min: 4, max: 64 }),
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

ordersRouter.post("/orders/:id/ship", async (req: Request, res: Response, next: NextFunction) => {
  try {
    const id = parse(uuid(), req.params.id, "params.id");
    const body = parse(shipBody, req.body, "body");
    res.json(await orders.shipOrder(id, body));
  } catch (err) {
    next(err);
  }
});
