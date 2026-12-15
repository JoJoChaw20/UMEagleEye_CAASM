// SQLite/D1 counterparts of the Postgres SQL the app used (the port rules, plan 2b "Shared rules").
import { sql, type SQL, type SQLWrapper } from 'drizzle-orm'
import type { DB } from './client'
import { jsonbKeyOrder } from './jsonbOrder'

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

/** D1 refuses a LIKE or GLOB pattern over 50 bytes ("LIKE or GLOB pattern too complex"; SQLITE_LIMIT_LIKE_PATTERN_LENGTH). */
export const MAX_LIKE_PATTERN_BYTES = 50

/**
 * Postgres ILIKE: SQLite's LIKE folds ASCII case; backslash escapes, as in Postgres. A pattern over D1's 50 bytes is
 * matched without LIKE (likeWithoutLike), with the same answer.
 */
export function ciLike(col: SQLWrapper, pattern: string): SQL {
  if (Buffer.byteLength(pattern, 'utf8') > MAX_LIKE_PATTERN_BYTES) return likeWithoutLike(col, pattern, true)
  return sql`${col} LIKE ${pattern} ESCAPE '\\'`
}

/** Postgres LIKE (case-sensitive): GLOB on the translated pattern; over D1's 50 bytes, matched without GLOB. */
export function csLike(col: SQLWrapper, pattern: string): SQL {
  const glob = likeToGlob(pattern)
  if (Buffer.byteLength(glob, 'utf8') > MAX_LIKE_PATTERN_BYTES) return likeWithoutLike(col, pattern, false)
  return sql`${col} GLOB ${glob}`
}

/** A LIKE pattern as runs: [0, literal text], [1, n] (n characters, any), [2, 0] (any run of characters). */
type LikeRun = [0, string] | [1, number] | [2, 0]

/**
 * The runs of a LIKE pattern with backslash as the escape. A trailing lone backslash is a literal one for csLike (as
 * likeToGlob reads it) and makes the pattern match nothing for ciLike (as SQLite's LIKE ... ESCAPE does): null then.
 * `fold` lowers ASCII letters only, as SQLite's LIKE and lower() do.
 */
function likeRuns(pattern: string, fold: boolean): LikeRun[] | null {
  const runs: LikeRun[] = []
  const chars = [...pattern]
  const lit = (ch: string) => {
    const c = fold ? ch.replace(/[A-Z]/g, (m) => m.toLowerCase()) : ch
    const last = runs[runs.length - 1]
    if (last?.[0] === 0) last[1] += c
    else runs.push([0, c])
  }
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i]!
    if (ch === '\\') {
      if (i + 1 < chars.length) lit(chars[++i]!)
      else if (fold) return null
      else lit(ch)
    } else if (ch === '_') {
      const last = runs[runs.length - 1]
      if (last?.[0] === 1) last[1]++
      else runs.push([1, 1])
    } else if (ch === '%') {
      if (runs[runs.length - 1]?.[0] !== 2) runs.push([2, 0])
    } else lit(ch)
  }
  return runs
}

/**
 * `col LIKE pattern` (fold: ASCII case-insensitive, as SQLite's LIKE) or Postgres' case-sensitive LIKE, without LIKE or
 * GLOB, for a pattern too long for D1. A literal with % only at its ends is a plain text test (=, a prefix, a suffix,
 * instr); any other pattern is matched by a recursive walk over (pattern run, characters read) that keeps every state
 * reachable, so it answers as LIKE does for any pattern. NULL in, NULL out. One bound parameter, like LIKE ?.
 */
function likeWithoutLike(col: SQLWrapper, pattern: string, fold: boolean): SQL {
  const s = fold ? sql`lower(${col})` : sql`CAST(${col} AS TEXT)`
  const runs = likeRuns(pattern, fold)
  if (runs === null) return sql`(CASE WHEN ${s} IS NULL THEN NULL ELSE 0 END)`
  const shape = runs.map((r) => r[0]).join('')
  const text = (i: number) => runs[i]![1] as string
  const chars = (i: number) => sql.raw(String([...text(i)].length))
  if (shape === '0') return sql`(${s} = ${text(0)})`
  if (shape === '02') return sql`(substr(${s}, 1, ${chars(0)}) = ${text(0)})`
  if (shape === '20') return sql`(substr(${s}, -${chars(1)}) = ${text(1)})`
  if (shape === '202') return sql`(instr(${s}, ${text(1)}) > 0)`
  if (shape === '2') return sql`(CASE WHEN ${s} IS NULL THEN NULL ELSE 1 END)`
  // Cheap reject first: the longest literal run must occur somewhere (instr is linear), so rows that cannot match never reach the
  // walk. One run only, so the statement binds a fixed number of parameters whatever the pattern (D1 allows 100 per statement).
  const lits = runs.filter((r): r is [0, string] => r[0] === 0 && r[1] !== '').map((r) => r[1])
  const longest = lits.reduce<string | null>((m, x) => (m === null || [...x].length > [...m].length ? x : m), null)
  // The walk's names are prefixed (__lk_*) so they cannot capture a column of the caller's `col` fragment.
  const reject = longest === null ? sql`` : sql`WHEN instr(${s}, ${longest}) = 0 THEN 0 `
  // WHEN arms short-circuit (AND does not): a row the gate rejects never starts the walk.
  return sql`(CASE WHEN ${s} IS NULL THEN NULL ${reject}ELSE EXISTS (
    WITH RECURSIVE __lk_p(__lk_i, __lk_k, __lk_v) AS (SELECT CAST(__lk_r.key AS INTEGER), json_extract(__lk_r.value, '$[0]'), json_extract(__lk_r.value, '$[1]') FROM json_each(${JSON.stringify(runs)}) AS __lk_r),
    __lk_m(__lk_i, __lk_j) AS (
      SELECT 0, 0
      UNION
      SELECT CASE WHEN __lk_p.__lk_k = 2 AND __lk_x.__lk_x = 1 THEN __lk_m.__lk_i ELSE __lk_m.__lk_i + 1 END,
             __lk_m.__lk_j + CASE __lk_p.__lk_k WHEN 0 THEN length(__lk_p.__lk_v) WHEN 1 THEN __lk_p.__lk_v ELSE __lk_x.__lk_x END
      FROM __lk_m JOIN __lk_p ON __lk_p.__lk_i = __lk_m.__lk_i JOIN (SELECT 0 AS __lk_x UNION ALL SELECT 1) AS __lk_x ON __lk_x.__lk_x = 0 OR __lk_p.__lk_k = 2
      WHERE CASE __lk_p.__lk_k WHEN 0 THEN substr(${s}, __lk_m.__lk_j + 1, length(__lk_p.__lk_v)) = __lk_p.__lk_v
                     WHEN 1 THEN __lk_m.__lk_j + __lk_p.__lk_v <= length(${s})
                     ELSE __lk_x.__lk_x = 0 OR __lk_m.__lk_j < length(${s}) END)
    SELECT 1 FROM __lk_m WHERE __lk_m.__lk_i = ${sql.raw(String(runs.length))} AND __lk_m.__lk_j = length(${s})) END)`
}

/** Escapes % _ and \ so a user-typed term is a literal inside a LIKE pattern (ciLike/csLike, backslash escape). */
export function escapeLike(term: string): string {
  return term.replace(/[\\%_]/g, (m) => '\\' + m)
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

/** 'jsonb' is 'json' with every object's keys in Postgres jsonb order (length, then bytes), which Neon returned and D1 does not. */
export type Decode<T> = Partial<Record<keyof T, 'bool' | 'json' | 'jsonb' | 'date' | 'int' | 'string' | ['decimal', number]>>

function decodeValue(v: unknown, how: Decode<Record<string, unknown>>[string]): unknown {
  if (v === null || v === undefined) return v ?? null
  if (how === 'bool') return Number(v) !== 0
  if (how === 'json') return typeof v === 'string' ? JSON.parse(v) : v
  if (how === 'jsonb') return jsonbKeyOrder(typeof v === 'string' ? JSON.parse(v) : v)
  if (how === 'date') return new Date(v as string)
  if (how === 'int') return Number(v)
  if (how === 'string') return String(v)
  if (Array.isArray(how) && how[0] === 'decimal') return Number(v).toFixed(how[1])
  return v
}

/** Decodes the listed columns of one raw row in place so the JS types match what Neon returned. */
export function decodeRow<T>(r: Record<string, unknown>, decode?: Decode<T>): T {
  if (decode) {
    for (const [k, how] of Object.entries(decode) as [string, Decode<Record<string, unknown>>[string]][]) {
      if (k in r) r[k] = decodeValue(r[k], how)
    }
  }
  return r as T
}

/** Runs raw SQL and decodes the listed columns so the JS types match what Neon returned. */
export async function rows<T>(db: DB, q: SQL, decode?: Decode<T>): Promise<T[]> {
  const out = await db.all<Record<string, unknown>>(q)
  if (!decode) return out as T[]
  return out.map((r) => decodeRow<T>(r, decode))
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
