import type { Cents } from "./lib/money.ts";

export interface Product {
  id: string;
  sku: string;
  name: string;
  priceCents: Cents;
  stock: number;
  active: boolean;
}

export type OrderStatus = "pending" | "paid" | "shipped" | "cancelled";

export interface OrderItem {
  productId: string;
  quantity: number;
  unitPriceCents: Cents;
}

export interface Order {
  id: string;
  customerEmail: string;
  status: OrderStatus;
  items: OrderItem[];
  subtotalCents: Cents;
  taxCents: Cents;
  totalCents: Cents;
  createdAt: Date;
}

export interface CartLine {
  productId: string;
  quantity: number;
}

export interface Page {
  limit: number;
  offset: number;
}
