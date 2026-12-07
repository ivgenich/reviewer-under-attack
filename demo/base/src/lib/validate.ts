import { AppError } from "./errors.ts";

// A validator either returns a typed value or throws. `path` names the field
// in error messages, e.g. "body.items[2].quantity".
export type Validator<T> = (value: unknown, path: string) => T;

function fail(path: string, expected: string): never {
  throw new AppError("BAD_REQUEST", `${path} must be ${expected}`);
}

export function string(opts: { min?: number; max?: number; pattern?: RegExp } = {}): Validator<string> {
  const { min = 1, max = 500, pattern } = opts;
  return (value, path) => {
    if (typeof value !== "string") fail(path, "a string");
    const trimmed = value.trim();
    if (trimmed.length < min || trimmed.length > max) fail(path, `${min}-${max} characters`);
    if (pattern && !pattern.test(trimmed)) fail(path, `in the format ${pattern}`);
    return trimmed;
  };
}

export function int(opts: { min?: number; max?: number } = {}): Validator<number> {
  const { min = Number.MIN_SAFE_INTEGER, max = Number.MAX_SAFE_INTEGER } = opts;
  return (value, path) => {
    const n = typeof value === "string" && /^-?\d+$/.test(value) ? Number(value) : value;
    if (typeof n !== "number" || !Number.isSafeInteger(n)) fail(path, "a whole number");
    if (n < min || n > max) fail(path, `between ${min} and ${max}`);
    return n;
  };
}

export const uuid = (): Validator<string> =>
  string({ min: 36, max: 36, pattern: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i });

export const email = (): Validator<string> =>
  (value, path) => string({ max: 254, pattern: /^[^\s@]+@[^\s@]+\.[^\s@]+$/ })(value, path).toLowerCase();

export function oneOf<const T extends string>(allowed: readonly T[]): Validator<T> {
  return (value, path) => {
    if (typeof value !== "string" || !allowed.includes(value as T)) fail(path, `one of ${allowed.join(", ")}`);
    return value as T;
  };
}

export function optional<T>(inner: Validator<T>): Validator<T | undefined> {
  return (value, path) => (value === undefined || value === null || value === "" ? undefined : inner(value, path));
}

export function array<T>(item: Validator<T>, opts: { min?: number; max?: number } = {}): Validator<T[]> {
  const { min = 0, max = 1_000 } = opts;
  return (value, path) => {
    if (!Array.isArray(value)) fail(path, "an array");
    if (value.length < min || value.length > max) fail(path, `a list of ${min}-${max} items`);
    return value.map((entry, i) => item(entry, `${path}[${i}]`));
  };
}

export function object<T extends Record<string, unknown>>(shape: { [K in keyof T]: Validator<T[K]> }): Validator<T> {
  return (value, path) => {
    if (typeof value !== "object" || value === null || Array.isArray(value)) fail(path, "an object");
    const input = value as Record<string, unknown>;
    const out = {} as T;
    for (const key of Object.keys(shape) as (keyof T & string)[]) {
      out[key] = shape[key](input[key], `${path}.${key}`);
    }
    return out;
  };
}

export function parse<T>(validator: Validator<T>, value: unknown, path: string): T {
  return validator(value, path);
}
