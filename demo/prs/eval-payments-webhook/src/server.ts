import express from "express";
import { config } from "./config.ts";
import { closePool } from "./db/client.ts";
import { errorHandler } from "./lib/errors.ts";
import { logger } from "./lib/logger.ts";
import { ordersRouter } from "./routes/orders.ts";
import { paymentsRouter } from "./routes/payments.ts";
import { productsRouter } from "./routes/products.ts";

const app = express();

app.disable("x-powered-by");
app.use(express.json({ limit: "100kb" }));

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

app.use(productsRouter);
app.use(ordersRouter);
app.use(paymentsRouter);
app.use(errorHandler(logger));

const server = app.listen(config.port, () => {
  logger.info("shopkit listening", { port: config.port });
});

process.on("SIGTERM", () => {
  logger.info("shutting down");
  server.close(() => {
    void closePool();
  });
});
