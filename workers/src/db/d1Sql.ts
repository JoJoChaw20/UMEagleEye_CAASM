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

export function newId(): string {
  return crypto.randomUUID()
}
