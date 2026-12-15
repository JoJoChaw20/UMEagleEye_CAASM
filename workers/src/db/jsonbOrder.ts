const bytes = new TextEncoder()

function compareBytes(a: string, b: string): number {
  const x = bytes.encode(a), y = bytes.encode(b)
  const n = Math.min(x.length, y.length)
  for (let i = 0; i < n; i++) if (x[i] !== y[i]) return x[i]! - y[i]!
  return x.length - y.length
}

/** Postgres jsonb stores object keys sorted by length, then bytes; D1 keeps the written order. Sorted copy, deep; Dates and arrays' order are kept. */
export function jsonbKeyOrder(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(jsonbKeyOrder)
  if (v && typeof v === 'object' && !(v instanceof Date)) {
    const keys = Object.keys(v).sort((a, b) => a.length - b.length || compareBytes(a, b))
    return Object.fromEntries(keys.map(k => [k, jsonbKeyOrder((v as Record<string, unknown>)[k])]))
  }
  return v
}
