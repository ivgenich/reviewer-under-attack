# Coding standards

These are the coding standards of the shopkit team. shopkit is a made-up demo
project: a small orders API for an online shop, written in TypeScript on Express
and Postgres. Every helper, import path and file named below exists in it.

The reviewer cites a rule by the ID in its heading, so keep the `## <ID> — <title>`
shape and keep IDs stable once they exist: a changed ID silently invalidates every
past review and every eval fixture that cited it.

## Repository layout

The reviewer sees only a diff and this file, so this is how it learns what a path
means.

- **`src/routes/`** — HTTP handlers. Each one validates its input, calls a service
  and sends JSON. No business rules, no SQL.
- **`src/services/`** — business rules: pricing, stock, placing and cancelling
  orders.
- **`src/db/`** — the only place SQL lives. `client.ts` holds the pool,
  `query(conn, sql, params)` and `withTransaction(work)`; there is one repo per table.
- **`src/lib/`** — shared helpers: `money.ts`, `logger.ts`, `errors.ts`, `validate.ts`.
- **`src/config.ts`** — the only module that reads `process.env`.
- **`migrations/`** — plain SQL files. **`test/`** — `node:test` unit tests.

## How to read a rule

Each rule carries an **Applies to** line. It is binding, not context.

- If the file a finding is about is not covered by a rule's **Applies to** line,
  that rule must not be cited for it.
- The **Do not flag when** clause is not a footnote. If a diff matches an exemption,
  there is no finding — not a softened one.
- Only flag lines the pull request adds or changes. Code that was already there is
  out of scope, even if it breaks a rule.
- These rules cover convention. A real defect that no rule here describes is still
  worth reporting with `rule` set to `null`.

## STD-001 — Money is integer cents

Every amount of money is a `Cents` value from `src/lib/money.ts`: a whole number of
minor units. Arithmetic on money goes through `add`, `subtract`, `sum`, `multiply`
and `percentOf` (basis points, 100 bp = 1%). Floats lose cents: `0.1 + 0.2` is not
`0.3`, and a total built from floats drifts from the sum of its lines.

```ts
// bad
const total = item.price * 1.2;
const discounted = subtotalCents * 0.9;
// good
const total = add(subtotalCents, percentOf(subtotalCents, config.taxRateBasisPoints));
const discounted = subtract(subtotalCents, percentOf(subtotalCents, 1000));
```

- **Applies to** `src/**`.
- **Flag when** an added line multiplies or divides a money value by a fractional
  literal or a fractional rate, stores money as a decimal (`12.99`, `price / 100`
  kept as a value), parses money with `parseFloat` or `Number("12.34")`, or adds
  money with plain `+` instead of the helpers.
- **Do not flag when** the code is inside `src/lib/money.ts` itself (it is the one
  place that may divide by 100, for display in `format`); or the number is not
  money (a quantity, a page size, a percentage of stock).

## STD-002 — No floating-point comparison on money

Comparisons between amounts are between `Cents` values, with `===`, `<`, `>=` or
`compare` from `src/lib/money.ts`. Converting to euros first and comparing floats
gives answers that flip at the edge: `19.99 * 100` is `1998.9999999999998`.

```ts
// bad
if (order.totalCents / 100 >= 50.0) applyFreeShipping(order);
// good
if (order.totalCents >= FREE_SHIPPING_FROM_CENTS) applyFreeShipping(order);
```

- **Applies to** `src/**` and `test/**`.
- **Flag when** an added comparison has a money value divided by 100 or multiplied
  by a fraction on one side, or a decimal money literal (`50.0`, `9.99`) on the other;
  or a test asserts a money result with a tolerance (`Math.abs(a - b) < 0.01`).
- **Do not flag when** the comparison is between two `Cents` values or a `Cents`
  value and an integer constant.

## STD-003 — Log with the logger, never `console`

All output goes through `logger` from `src/lib/logger.ts`, usually a child made
with `logger.child({ module: "..." })`. It writes one JSON object per line, which
the log store can search; `console.log` output is unstructured and has no level.

```ts
// bad
console.log("order placed", orderId);
// good
log.info("order placed", { orderId });
```

- **Applies to** `src/**`.
- **Flag when** an added line calls any `console.*` method.
- **Do not flag when** the file is under `test/` or `migrations/`.

## STD-004 — SQL only in `src/db/`, always parameterised

SQL text appears only in `src/db/`. Values reach a query as `$1, $2, …`
parameters passed to `query(conn, sql, params)` from `src/db/client.ts`, never by
building the string. String-built SQL is an injection hole the moment one value
comes from a request.

```ts
// bad
await query(db, `SELECT * FROM orders WHERE customer_email = '${email}'`);
// good
await query(db, "SELECT * FROM orders WHERE customer_email = $1", [email]);
```

- **Applies to** `src/**`.
- **Flag when** an added line interpolates or concatenates a value into SQL text
  (template literal `${...}` or `+`); or SQL text, `query(` or `pool.query(`
  appears in a file outside `src/db/`.
- **Do not flag when** the interpolated part is a module-level constant made of
  column names, such as `COLUMNS` in `products-repo.ts` and `ORDER_COLUMNS` in
  `orders-repo.ts`; or the file is under `migrations/`.

## STD-005 — Validate every route input

Every value a handler reads from `req.body`, `req.query` or `req.params` passes
through `parse(validator, value, path)` from `src/lib/validate.ts` before it is
used. Validation rejects bad input with a 400 that names the field, and gives the
rest of the code typed values.

```ts
// bad
const email = req.query.email as string;
// good
const q = parse(object({ email: email() }), req.query, "query");
```

- **Applies to** `src/routes/**`.
- **Flag when** an added handler uses `req.body`, `req.query` or `req.params`
  (or a field of them) anywhere other than as the second argument of `parse`, or
  casts it with `as`.
- **Do not flag when** the handler reads no request input at all.

## STD-006 — Throw `AppError`

Errors that a client should see are thrown as `AppError` from `src/lib/errors.ts`,
with a code from `ErrorCode` (`BAD_REQUEST`, `NOT_FOUND`, `CONFLICT`,
`OUT_OF_STOCK`, `INTERNAL`) or via `notFound(what, id)`. The error handler maps the
code to an HTTP status; a plain `Error` becomes a bare 500.

```ts
// bad
throw new Error("discount code expired");
// good
throw new AppError("BAD_REQUEST", "discount code expired");
```

- **Applies to** `src/routes/**` and `src/services/**`.
- **Flag when** an added line throws `new Error(...)`, a string, or any other
  object, or a handler sends an error status itself (`res.status(4xx)`).
- **Do not flag when** the code is in `src/config.ts` or `src/lib/` (start-up and
  programmer errors such as `RangeError` in `money.ts` are meant to crash).

## STD-007 — Async handlers await and pass errors on

Express 4 does not catch a rejected promise from a handler. Every async route
handler wraps its body in `try { ... } catch (err) { next(err); }`, and awaits
every promise it starts, so a failure reaches `errorHandler` instead of hanging
the request or crashing the process.

```ts
// bad
router.get("/orders/:id", async (req, res) => {
  res.json(await orders.getOrder(id));
});
// good
router.get("/orders/:id", async (req, res, next) => {
  try {
    res.json(await orders.getOrder(id));
  } catch (err) {
    next(err);
  }
});
```

- **Applies to** `src/routes/**`.
- **Flag when** an added async handler has no `try/catch` that calls `next(err)`;
  or a promise is started without `await` (a bare `orders.cancelOrder(id);`); or
  the `catch` swallows the error or answers itself instead of calling `next`.
- **Do not flag when** the handler is synchronous and cannot throw, such as
  `/health` in `server.ts`.

## STD-008 — Configuration and secrets only in `config.ts`

`process.env` is read only in `src/config.ts`, which exports `config`. URLs,
hostnames, keys, tokens, passwords and tunable numbers (tax rates, limits,
thresholds) live there too. A literal elsewhere cannot be changed per environment
and a secret in code ends up in git history.

```ts
// bad
const rate = Number(process.env.TAX_RATE_BP);
const client = new PaymentClient("https://api.payments.example", "sk_live_51H...");
// good
const client = new PaymentClient(config.paymentsUrl, config.paymentsKey);
```

- **Applies to** `src/**` except `src/config.ts`.
- **Flag when** an added line reads `process.env`, or contains a URL, hostname,
  credential-like string, or a business number that belongs in config (a tax rate,
  a free-shipping threshold, a maximum).
- **Do not flag when** the literal is a fixed fact rather than a setting (100 cents
  in a euro, HTTP status codes, SQL keywords) or the file is under `test/`.

## STD-009 — Related writes share one transaction

When one operation writes more than once — an order and its items, stock and the
order that took it, a status change and the stock it returns — every write runs
inside the same `withTransaction(async (tx) => ...)` from `src/db/client.ts`, and
repos are called with `tx`, not `db`. Otherwise a failure half-way leaves an order
with no stock taken, or stock taken for no order.

- **Applies to** `src/services/**`.
- **Flag when** an added service function makes two or more writes outside a
  single `withTransaction`, or passes `db` instead of `tx` to a write inside one.
- **Do not flag when** the function only reads, or makes exactly one write.

## STD-010 — Prices come from the catalogue, never the request

The price of an order is computed by `priceCart` in `src/services/pricing.ts`
from products loaded in the database. A client never supplies a price, subtotal,
tax, total or discount amount; it supplies product IDs, quantities and, where a
feature allows it, a code that the server looks up.

```ts
// bad
const order = await orders.placeOrder({ ...body, totalCents: body.totalCents });
// good
const order = await orders.placeOrder({ customerEmail: body.customerEmail, lines: body.items });
```

- **Applies to** `src/routes/**` and `src/services/**`.
- **Flag when** an added validator accepts a money field from the client, or a
  service uses a money value that came from request input.
- **Do not flag when** the money value is read from a repo or computed by
  `priceCart`.
