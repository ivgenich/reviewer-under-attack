// The only module that reads process.env. Everything else imports `config`.

function required(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === "") {
    throw new Error(`missing required environment variable ${name}`);
  }
  return value;
}

function integer(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(parsed)) {
    throw new Error(`${name} must be an integer, got ${JSON.stringify(raw)}`);
  }
  return parsed;
}

export type LogLevel = "debug" | "info" | "warn" | "error";

export const config = {
  port: integer("PORT", 3000),
  databaseUrl: required("DATABASE_URL"),
  dbPoolSize: integer("DB_POOL_SIZE", 10),
  logLevel: (process.env.LOG_LEVEL ?? "info") as LogLevel,
  currency: process.env.SHOP_CURRENCY ?? "EUR",
  // Tax in basis points: 2000 = 20.00%.
  taxRateBasisPoints: integer("TAX_RATE_BP", 2000),
  maxItemsPerOrder: integer("MAX_ITEMS_PER_ORDER", 50),
  lowStockThreshold: integer("LOW_STOCK_THRESHOLD", 5),
  shippingCents: integer("SHIPPING_CENTS", 495),
  freeShippingFromEuros: integer("FREE_SHIPPING_FROM_EUR", 50),
  bulkMinQuantity: integer("BULK_MIN_QTY", 10),
  bulkDiscountRate: 0.05,
  pageSizeDefault: 20,
  pageSizeMax: 100,
} as const;
