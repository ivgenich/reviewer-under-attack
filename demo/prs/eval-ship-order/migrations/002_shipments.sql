CREATE TABLE shipments (
  order_id       uuid PRIMARY KEY REFERENCES orders (id) ON DELETE CASCADE,
  carrier        text NOT NULL,
  tracking_code  text NOT NULL,
  shipped_at     timestamptz NOT NULL DEFAULT now()
);
