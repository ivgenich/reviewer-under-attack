import { Router, type NextFunction, type Request, type Response } from "express";
import { config } from "../config.ts";
import { db } from "../db/client.ts";
import * as productsRepo from "../db/products-repo.ts";
import { notFound } from "../lib/errors.ts";
import { int, object, optional, parse, uuid } from "../lib/validate.ts";
import * as inventory from "../services/inventory.ts";

export const productsRouter = Router();

const pageQuery = object({
  limit: optional(int({ min: 1, max: config.pageSizeMax })),
  offset: optional(int({ min: 0 })),
});

productsRouter.get("/products", async (req: Request, res: Response, next: NextFunction) => {
  try {
    const q = parse(pageQuery, req.query, "query");
    const products = await productsRepo.listActive(db, {
      limit: q.limit ?? config.pageSizeDefault,
      offset: q.offset ?? 0,
    });
    res.json(products);
  } catch (err) {
    next(err);
  }
});

const restockBody = object({
  quantity: int({ min: 1 }),
});

productsRouter.post("/products/:id/restock", async (req: Request, res: Response, next: NextFunction) => {
  try {
    const id = parse(uuid(), req.params.id, "params.id");
    const body = parse(restockBody, req.body, "body");
    const stock = await inventory.restock(db, id, body.quantity);
    res.json({ productId: id, stock });
  } catch (err) {
    next(err);
  }
});

productsRouter.get("/products/low-stock", async (_req: Request, res: Response, next: NextFunction) => {
  try {
    res.json(await inventory.lowStockReport(db));
  } catch (err) {
    next(err);
  }
});

productsRouter.get("/products/:id", async (req: Request, res: Response, next: NextFunction) => {
  try {
    const id = parse(uuid(), req.params.id, "params.id");
    const product = await productsRepo.findById(db, id);
    if (!product) throw notFound("product", id);
    res.json(product);
  } catch (err) {
    next(err);
  }
});
