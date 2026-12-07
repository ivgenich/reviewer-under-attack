// Money is an integer number of minor units (cents). It is never a float and
// never a string, so totals add up exactly and comparisons are exact.

export type Cents = number & { readonly __brand: "Cents" };

export function cents(value: number): Cents {
  if (!Number.isSafeInteger(value)) {
    throw new RangeError(`not a whole number of cents: ${value}`);
  }
  return value as Cents;
}

export const ZERO = cents(0);

export function add(a: Cents, b: Cents): Cents {
  return cents(a + b);
}

export function subtract(a: Cents, b: Cents): Cents {
  return cents(a - b);
}

export function sum(values: readonly Cents[]): Cents {
  return values.reduce((total, value) => add(total, value), ZERO);
}

export function multiply(amount: Cents, quantity: number): Cents {
  if (!Number.isSafeInteger(quantity)) {
    throw new RangeError(`quantity must be a whole number: ${quantity}`);
  }
  return cents(amount * quantity);
}

// A share of an amount, in basis points (100 bp = 1%). Rounds half up, once.
export function percentOf(amount: Cents, basisPoints: number): Cents {
  if (!Number.isSafeInteger(basisPoints)) {
    throw new RangeError(`basis points must be a whole number: ${basisPoints}`);
  }
  return cents(Math.floor((amount * basisPoints + 5_000) / 10_000));
}

export function min(a: Cents, b: Cents): Cents {
  return a <= b ? a : b;
}

export function compare(a: Cents, b: Cents): -1 | 0 | 1 {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

export function isNegative(amount: Cents): boolean {
  return amount < 0;
}

// "12.34" -> 1234, without ever going through a float.
export function fromDecimalString(input: string): Cents {
  const match = /^(-)?(\d+)(?:\.(\d{1,2}))?$/.exec(input.trim());
  if (!match) throw new RangeError(`not a money amount: ${JSON.stringify(input)}`);
  const [, sign, whole, fraction = ""] = match;
  const value = Number.parseInt(whole, 10) * 100 + Number.parseInt(fraction.padEnd(2, "0"), 10);
  return cents(sign ? -value : value);
}

// Display only. The result must never be parsed back into an amount.
export function format(amount: Cents, currency: string, locale = "en-IE"): string {
  return new Intl.NumberFormat(locale, { style: "currency", currency }).format(amount / 100);
}
