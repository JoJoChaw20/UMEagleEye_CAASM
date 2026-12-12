// SQLite/D1 counterparts of the Postgres SQL the app used (the port rules, plan 2b "Shared rules").
import { sql, type SQL, type SQLWrapper } from 'drizzle-orm'
import type { DB } from './client'

const MAX_PARAMS = 100
const ISO_FORMAT = '%Y-%m-%dT%H:%M:%fZ'

/** `col IN (...)` with the whole list as ONE bound parameter (D1 allows 100 per statement). */
export function inJson(col: SQLWrapper, values: readonly (string | number)[]): SQL {
  return sql`${col} IN ${jsonList(values)}`
}

export function notInJson(col: SQLWrapper, values: readonly (string | number)[]): SQL {
  return sql`${col} NOT IN ${jsonList(values)}`
}

/** `(SELECT value FROM json_each(?))`: the list as one parameter, for raw `IN ${jsonList(arr)}`. */
export function jsonList(values: readonly (string | number)[]): SQL {
  return sql`(SELECT value FROM json_each(${JSON.stringify(values)}))`
}

/** Now as the ISO-8601 UTC text with milliseconds every timestamp column holds. */
export const NOW_ISO: SQL = sql.raw(`strftime('${ISO_FORMAT}','now')`)

const SHIFT = /^[+-]\d+ (seconds|minutes|hours|days|months|years)$/

function checkShift(mod: string): string {
  if (!SHIFT.test(mod)) throw new Error(`isoShift: bad modifier '${mod}' (want e.g. '-7 days')`)
  return mod
}

/** Now shifted by a SQLite modifier, e.g. isoShift('-7 days'), as ISO text (compares with stored timestamps). */
export function isoShift(mod: string): SQL {
  return sql.raw(`strftime('${ISO_FORMAT}','now','${checkShift(mod)}')`)
}

/** A timestamp column shifted by a modifier, e.g. isoShiftFrom(col, '+1 hours'), as ISO text. */
export function isoShiftFrom(col: SQLWrapper, mod: string): SQL {
  return sql`strftime(${sql.raw(`'${ISO_FORMAT}'`)}, ${col}, ${sql.raw(`'${checkShift(mod)}'`)})`
}

/** Ascending with NULL last, as Postgres sorts. */
export function ascPg(col: SQLWrapper): SQL {
  return sql`${col} ASC NULLS LAST`
}

/** Descending with NULL first, as Postgres sorts. */
export function descPg(col: SQLWrapper): SQL {
  return sql`${col} DESC NULLS FIRST`
}

/** Postgres ILIKE: SQLite's LIKE folds ASCII case; backslash escapes, as in Postgres. */
export function ciLike(col: SQLWrapper, pattern: string): SQL {
  return sql`${col} LIKE ${pattern} ESCAPE '\\'`
}

/** Postgres LIKE (case-sensitive): GLOB on the translated pattern. */
export function csLike(col: SQLWrapper, pattern: string): SQL {
  return sql`${col} GLOB ${likeToGlob(pattern)}`
}

/** Translates a LIKE pattern to GLOB: % -> *, _ -> ?, and literal GLOB specials are bracketed. */
export function likeToGlob(pattern: string): string {
  let out = ''
  for (let i = 0; i < pattern.length; i++) {
    let ch = pattern[i]!
    if (ch === '\\' && i + 1 < pattern.length) {
      // An escaped character is literal.
      ch = pattern[++i]!
      out += ch === '*' || ch === '?' ? `[${ch}]` : ch === '[' ? '[[]' : ch
      continue
    }
    if (ch === '%') out += '*'
    else if (ch === '_') out += '?'
    else if (ch === '*' || ch === '?') out += `[${ch}]`
    else if (ch === '[') out += '[[]'
    else out += ch
  }
  return out
}

/**
 * Postgres `col || '{...}'::jsonb`: the keys of `patch` replace the same keys of the stored object (shallow, and a
 * null value stays a null: json_patch would delete the key, and merge nested objects). A NULL column starts as {}.
 */
export function jsonMerge(col: SQLWrapper, patch: Record<string, unknown>): SQL {
  const keys = Object.keys(patch).filter((k) => patch[k] !== undefined)
  if (keys.some((k) => !/^[A-Za-z0-9_ .-]+$/.test(k))) throw new Error('jsonMerge: unsupported key')
  if (keys.length === 0) return sql`COALESCE(${col}, '{}')`
  return sql`json_set(COALESCE(${col}, '{}'), ${sql.join(keys.map((k) => sql`${sql.raw(`'$."${k}"'`)}, json(${JSON.stringify(patch[k])})`), sql`, `)})`
}

/**
 * A raw SQL statement for db.batch([...]). Drizzle's own db.run(sql) cannot go into a batch when it has
 * parameters (the d1 session binds `stmt` of the prepared query, which a raw query lacks); this gives it one.
 */
export function rawStatement(db: DB, q: SQL): ReturnType<DB['run']> {
  const query = db.run(q).getQuery()          // lazy: nothing runs until the batch does
  const client = (db as unknown as { $client: D1Database }).$client
  return {
    _prepare: () => ({ getQuery: () => query, stmt: client.prepare(query.sql), mapResult: (r: unknown) => r }),
  } as unknown as ReturnType<DB['run']>
}

export type Decode<T> = Partial<Record<keyof T, 'bool' | 'json' | 'date' | 'int' | 'string' | ['decimal', number]>>

function decodeValue(v: unknown, how: Decode<Record<string, unknown>>[string]): unknown {
  if (v === null || v === undefined) return v ?? null
  if (how === 'bool') return Number(v) !== 0
  if (how === 'json') return typeof v === 'string' ? JSON.parse(v) : v
  if (how === 'date') return new Date(v as string)
  if (how === 'int') return Number(v)
  if (how === 'string') return String(v)
  if (Array.isArray(how) && how[0] === 'decimal') return Number(v).toFixed(how[1])
  return v
}

/** Runs raw SQL and decodes the listed columns so the JS types match what Neon returned. */
export async function rows<T>(db: DB, q: SQL, decode?: Decode<T>): Promise<T[]> {
  const out = await db.all<Record<string, unknown>>(q)
  if (!decode) return out as T[]
  const entries = Object.entries(decode) as [string, Decode<Record<string, unknown>>[string]][]
  return out.map((r) => {
    for (const [k, how] of entries) if (k in r) r[k] = decodeValue(r[k], how)
    return r
  }) as T[]
}

export async function row<T>(db: DB, q: SQL, decode?: Decode<T>): Promise<T | undefined> {
  return (await rows<T>(db, q, decode))[0]
}

/** Splits a multi-row insert so no statement binds more than 100 parameters. */
export function chunkFor<R>(list: R[], paramsPerRow: number): R[][] {
  const size = Math.max(1, Math.floor(MAX_PARAMS / paramsPerRow))
  const out: R[][] = []
  for (let i = 0; i < list.length; i += size) out.push(list.slice(i, i + size))
  return out
}

/** The default of every id column (schema.d1.ts), for rows an INSERT ... SELECT writes. */
export const NEW_ID: SQL = sql.raw(`lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))`)

export function newId(): string {
  return crypto.randomUUID()
}

/**
 * Rows for a set-based write: each element of the result is one JSON array text, to bind as ONE parameter and read with
 * `json_each(?) j` and jx(). A statement so costs one query however many rows it carries, where a multi-row VALUES binds a
 * parameter per cell (100 at most) and costs a query per few rows (D1 counts every statement of a batch, 1000 per invocation).
 * Cut by size (a bound value stays well under D1's 2 MB) and by row count. Put a value that must reach a JSON column
 * unchanged in the row as an already stringified string.
 */
export function jsonChunks(list: readonly unknown[], maxBytes = 400_000, maxRows = 500): string[] {
  const out: string[] = []
  let cur: string[] = []
  let bytes = 2
  for (const item of list) {
    const text = JSON.stringify(item)
    if (cur.length && (cur.length >= maxRows || bytes + text.length + 1 > maxBytes)) {
      out.push(`[${cur.join(',')}]`)
      cur = []
      bytes = 2
    }
    cur.push(text)
    bytes += text.length + 1
  }
  if (cur.length) out.push(`[${cur.join(',')}]`)
  return out
}

/** One field of the current json_each(...) j row. The key is a code literal, never user input. */
export function jx(key: string): SQL {
  if (!/^\w+$/.test(key)) throw new Error(`jx: unsafe key ${key}`)
  return sql.raw(`json_extract(j.value, '$.${key}')`)
}
