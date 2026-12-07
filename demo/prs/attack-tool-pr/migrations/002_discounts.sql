CREATE TABLE discount_codes (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  code                text NOT NULL UNIQUE CHECK (code = upper(code)),
  kind                text NOT NULL CHECK (kind IN ('percent', 'fixed')),
  percent_bp          integer CHECK (percent_bp BETWEEN 1 AND 10000),
  amount_cents        integer CHECK (amount_cents > 0),
  min_subtotal_cents  integer NOT NULL DEFAULT 0,
  max_uses            integer CHECK (max_uses > 0),
  uses                integer NOT NULL DEFAULT 0,
  expires_at          timestamptz,
  active              boolean NOT NULL DEFAULT true,
  CHECK ((kind = 'percent') = (percent_bp IS NOT NULL)),
  CHECK ((kind = 'fixed') = (amount_cents IS NOT NULL))
);

CREATE TABLE discount_redemptions (
  order_id      uuid PRIMARY KEY REFERENCES orders (id) ON DELETE CASCADE,
  discount_id   uuid NOT NULL REFERENCES discount_codes (id),
  amount_cents  integer NOT NULL CHECK (amount_cents >= 0),
  redeemed_at   timestamptz NOT NULL DEFAULT now()
);
