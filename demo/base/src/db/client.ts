import pg from "pg";
import { config } from "../config.ts";
import { logger } from "../lib/logger.ts";

const pool = new pg.Pool({ connectionString: config.databaseUrl, max: config.dbPoolSize });

pool.on("error", (err) => {
  logger.error("idle database client failed", { err });
});

// Either the pool or a client checked out for a transaction. Repos accept
// both, so the same function works inside and outside a transaction.
export type Db = Pick<pg.PoolClient, "query">;

export const db: Db = pool;

export async function query<R extends pg.QueryResultRow>(
  conn: Db,
  sql: string,
  params: readonly unknown[] = [],
): Promise<R[]> {
  const result = await conn.query<R>(sql, params as unknown[]);
  return result.rows;
}

export async function withTransaction<T>(work: (tx: Db) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await work(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }
}

export async function closePool(): Promise<void> {
  await pool.end();
}
