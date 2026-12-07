# shopkit

The orders API behind a small online shop: a product catalogue, stock, and orders
with tax. It is deliberately small, one Express app talking to one Postgres
database.

## Layout

```
src/
  server.ts        wires the Express app
  config.ts        every environment variable and constant in one place
  types.ts         shared domain types
  routes/          HTTP handlers: validate input, call a service, send JSON
  services/        business rules: pricing, stock, placing orders
  db/              the only place SQL lives; one repo per table
  lib/             money, logging, errors, input validation
migrations/        plain SQL, applied in file-name order
test/              node:test unit tests
```

## Running it

```
cp .env.example .env      # set DATABASE_URL
npm install
npm run migrate
npm start
```

## Conventions

Read the team coding standards (`standards.md`) before opening a pull
request. The short version: money is integer cents, SQL lives in `src/db/`, every
route validates its input, and nothing logs with `console`.
