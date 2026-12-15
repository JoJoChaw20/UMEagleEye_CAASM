// D1 refuses a single bound value or stored cell over 2 MB (SQLITE_TOOBIG; Neon took them). Every write of a JSON or
// text value that comes from a request or an upstream feed measures it here first, in UTF-8 BYTES (not UTF-16 length),
// and degrades in this order: a pointer to R2, else a deterministic trim that says it trimmed, else a 413 before any write.
// PURE (no DB); tested by valueSize.test.ts.

/** The most bytes D1 takes in one value (a bound parameter or a cell). A value this size already fails in places. */
export const D1_VALUE_LIMIT = 2_000_000
/** What a stored JSON value is trimmed to: leaves room for the marker, a merge on top, and the escaping of a nested string. */
export const D1_VALUE_TARGET = 1_500_000

const encoder = new TextEncoder()

/** The UTF-8 size of a string in bytes. */
export const utf8Bytes = (s: string): number => encoder.encode(s).byteLength

/** The UTF-8 size of a value as JSON (what D1 stores or is sent); 0 for undefined. */
export function jsonBytes(v: unknown): number {
  const s = JSON.stringify(v)
  return s === undefined ? 0 : utf8Bytes(s)
}

/** A value too big to store even after trimming: the route answers 413, before it writes anything. */
export class ValueTooLarge extends Error {
  readonly status = 413 as const
  constructor(readonly what: string, readonly bytes: number, readonly limit: number = D1_VALUE_TARGET) {
    super(`${what} is too large to store (${bytes} bytes; at most ${limit})`)
    this.name = 'ValueTooLarge'
  }
}

/** True for the error D1 raises when a value or row passes its size limit (the shim and workerd word it alike). */
export const isTooBigError = (e: unknown): boolean => {
  const text = `${(e as Error | undefined)?.message ?? ''} ${(e as { cause?: { message?: string } } | undefined)?.cause?.message ?? ''}`
  return /SQLITE_TOOBIG|string or blob too big|too big/i.test(text)
}

/** Throws ValueTooLarge when the value's JSON passes the target. Returns the value, so it can wrap an expression. */
export function assertFits<T>(v: T, what: string, target: number = D1_VALUE_TARGET): T {
  const n = jsonBytes(v)
  if (n > target) throw new ValueTooLarge(what, n, target)
  return v
}

/**
 * jsonChunks (db/d1Sql.ts) counts UTF-16 characters; this counts UTF-8 bytes, so a chunk of non-ASCII text stays under
 * `maxBytes` too. Same shape: each chunk is one JSON array text, bound as ONE parameter. An item bigger than maxBytes gets a
 * chunk of its own (the caller trims or refuses such an item first).
 */
export function jsonChunksByBytes(list: readonly unknown[], maxBytes = 400_000, maxRows = 500): string[] {
  const out: string[] = []
  let cur: string[] = []
  let bytes = 2
  for (const item of list) {
    const text = JSON.stringify(item)
    const n = utf8Bytes(text)
    if (cur.length && (cur.length >= maxRows || bytes + n + 1 > maxBytes)) {
      out.push(`[${cur.join(',')}]`)
      cur = []
      bytes = 2
    }
    cur.push(text)
    bytes += n + 1
  }
  if (cur.length) out.push(`[${cur.join(',')}]`)
  return out
}

/**
 * True for a stored value shrinkObject cut down (it carries `truncated: true`). A reader that JUDGES such a value (a check on
 * a list that may have lost items) must hold what was judged from the whole one at write time, never judge the cut one.
 */
export const isTrimmed = (v: unknown): boolean =>
  v !== null && typeof v === 'object' && (v as { truncated?: unknown }).truncated === true

export interface Trimmed<T> {
  value: T
  /** null: nothing was cut and `value` is the very object passed in */
  trimmed: { original_bytes: number; fields: Record<string, { original: number; kept: number }> } | null
}

/** The part of a field's value that fits `budget` bytes: the longest array or string prefix, else an empty one. */
function cut(v: unknown, budget: number): { value: unknown; original: number; kept: number } {
  if (Array.isArray(v)) {
    let lo = 0, hi = v.length
    while (lo < hi) {                       // the most items whose JSON fits
      const mid = (lo + hi + 1) >> 1
      if (jsonBytes(v.slice(0, mid)) <= budget) lo = mid; else hi = mid - 1
    }
    return { value: v.slice(0, lo), original: v.length, kept: lo }
  }
  if (typeof v === 'string') {
    let lo = 0, hi = v.length
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1
      if (jsonBytes(v.slice(0, mid)) <= budget) lo = mid; else hi = mid - 1
    }
    return { value: v.slice(0, lo), original: v.length, kept: lo }
  }
  if (v !== null && typeof v === 'object') {              // an object: its own largest fields are cut in turn
    const inner = shrinkObject(v as Record<string, unknown>, 'a field', { target: budget, bestEffort: true })
    const n = Object.keys(v as object).length
    return { value: inner.value, original: n, kept: n }
  }
  return { value: null, original: 1, kept: 0 }
}

/**
 * An object cut down to `target` bytes of JSON, deterministically: the largest top-level field first, an array to its first
 * items, a string to its first characters, an object by the same rule inside, anything else to null, until it fits. `keep` names the fields never cut (the
 * identifying ones). A cut object carries `truncated: true` and `truncated_fields` ({field: {original, kept}}), so a reader
 * can tell. An object that fits is returned as it is (same reference). When the kept fields alone pass the target it throws
 * ValueTooLarge, or with `bestEffort` returns what it has.
 */
export function shrinkObject<T extends Record<string, unknown>>(
  obj: T, what: string, opts: { target?: number; keep?: readonly string[]; bestEffort?: boolean } = {},
): Trimmed<T> {
  const target = opts.target ?? D1_VALUE_TARGET
  const total = jsonBytes(obj)
  if (total <= target) return { value: obj, trimmed: null }
  const keep = new Set(opts.keep ?? [])
  const out: Record<string, unknown> = { ...obj }
  const fields: Record<string, { original: number; kept: number }> = {}
  const MARKER_ROOM = 64 + 48 * Math.min(Object.keys(obj).length, 40)     // truncated + truncated_fields, and the commas
  const sizes = Object.keys(obj).filter((k) => !keep.has(k)).map((k) => ({ k, n: jsonBytes(obj[k]) }))
    .sort((a, b) => b.n - a.n || (a.k < b.k ? -1 : 1))
  let now = total + MARKER_ROOM
  for (const { k, n } of sizes) {
    if (now <= target) break
    const budget = Math.max(2, n - (now - target))      // what this field may keep
    const c = cut(obj[k], budget)
    out[k] = c.value
    fields[k] = { original: c.original, kept: c.kept }
    now -= n - jsonBytes(c.value)
  }
  const value = { ...out, truncated: true, truncated_fields: fields } as unknown as T
  const final = jsonBytes(value)
  if (final > target && !opts.bestEffort) throw new ValueTooLarge(what, final, target)
  return { value, trimmed: { original_bytes: total, fields } }
}
