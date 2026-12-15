// A D1Database over node:sqlite, so tests drive the same drizzle-orm/d1 driver the Worker uses.
// Every statement goes through guardD1 and the D1 bind rules (booleans 1/0, no undefined, no Date), and through the
// engine limits of D1's SQLite (workerd) that node:sqlite does not have: the compiled program size, the LIKE/GLOB
// pattern length (measured on local miniflare, 15 Dec 2026) and the 2 MB of a bound value. npm run d1:enginecheck replays the statements the d1
// tests send against a local workerd D1, for any limit this shim does not copy.
import { DatabaseSync, type SQLInputValue } from 'node:sqlite'
import { mkdirSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import { guardD1 } from './sqliteDb'

/**
 * The largest compiled program (EXPLAIN rows, i.e. VDBE opcodes) a statement may have. workerd refuses a program that
 * is too big with "out of memory: SQLITE_NOMEM": measured 10,948 opcodes accepted and 32,818 refused, so the cap sits
 * under the lowest size known to pass.
 */
export const MAX_PROGRAM_OPS = 10_000
/** D1's cap on one string or blob, bound or stored ("string or blob too big: SQLITE_TOOBIG"); lib/valueSize.ts D1_VALUE_LIMIT. */
export const MAX_VALUE_BYTES = 2_000_000
/** SQLite's SQLITE_LIMIT_LIKE_PATTERN_LENGTH on D1: a pattern of 51 bytes or more fails ("LIKE or GLOB pattern too complex"). */
export const MAX_LIKE_PATTERN_BYTES = 50

/** Cloudflare's documented cap on the arguments of one SQL function call on D1 (local workerd accepts 100: not measurable here). */
export const MAX_FUNCTION_ARGS = 32
// The variadic functions a statement could call with many arguments; a column list or an IN list is not a call.
const VARIADIC = /^(json_object|jsonb_object|json_array|jsonb_array|json_insert|jsonb_insert|json_replace|jsonb_replace|json_set|jsonb_set|json_remove|jsonb_remove|coalesce|max|min|printf|format|char|concat|concat_ws)$/i

/** The first variadic call in `sql` with more than MAX_FUNCTION_ARGS arguments, as `name called with N arguments`. */
export function wideCall(sql: string): string | null {
  const frames: { name: string; commas: number; empty: boolean }[] = []
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i]!
    if (ch === "'" || ch === '"' || ch === '`') {                 // a string or quoted name: to its closing quote ('' doubles)
      const end = sql.indexOf(ch, i + 1)
      if (end < 0) break
      i = end
      while (sql[i + 1] === ch) { const next = sql.indexOf(ch, i + 2); if (next < 0) return null; i = next }
      if (frames.length) frames[frames.length - 1]!.empty = false
      continue
    }
    if (ch === '-' && sql[i + 1] === '-') { const end = sql.indexOf('\n', i); i = end < 0 ? sql.length : end; continue }
    if (ch === '/' && sql[i + 1] === '*') { const end = sql.indexOf('*/', i + 2); i = end < 0 ? sql.length : end + 1; continue }
    if (ch === '(') {
      const m = /([A-Za-z_][A-Za-z0-9_]*)\s*$/.exec(sql.slice(Math.max(0, i - 40), i))
      frames.push({ name: m?.[1] ?? '', commas: 0, empty: true })
    } else if (ch === ')') {
      const f = frames.pop()
      if (f && VARIADIC.test(f.name)) {
        const n = f.empty ? 0 : f.commas + 1
        if (n > MAX_FUNCTION_ARGS) return `${f.name} called with ${n} arguments`
      }
      if (frames.length) frames[frames.length - 1]!.empty = false
    } else if (frames.length) {
      const f = frames[frames.length - 1]!
      if (ch === ',') f.commas++
      if (!/\s/.test(ch)) f.empty = false
    }
  }
  return null
}
const wideCalls = new Map<string, string | null>()

const programOps = new Map<string, number>()
// The shim's own look-ups (EXPLAIN, changes()) use the prototype's prepare, so a test that wraps raw.prepare to see the
// app's statements sees only those.
const prepareOwn = (db: DatabaseSync, q: string) => DatabaseSync.prototype.prepare.call(db, q)

function checkProgram(db: DatabaseSync, sql: string): void {
  if (!wideCalls.has(sql)) wideCalls.set(sql, wideCall(sql))
  const wide = wideCalls.get(sql)
  if (wide) throw new Error(`D1 limit: ${wide} (max ${MAX_FUNCTION_ARGS})`)
  let n = programOps.get(sql)
  if (n === undefined) {
    try { n = prepareOwn(db, `EXPLAIN ${sql}`).all().length } catch { return }   // the statement's own prepare reports it
    programOps.set(sql, n)
  }
  if (n > MAX_PROGRAM_OPS) {
    throw new Error(`D1 limit: statement compiles to ${n} VDBE opcodes (cap ${MAX_PROGRAM_OPS}; D1 fails with SQLITE_NOMEM past ~11,000)`)
  }
}

// SQLite's own LIKE and GLOB, run in a second connection with no overrides: the overrides below only add D1's length check.
let plain: { like2: ReturnType<DatabaseSync['prepare']>; like3: ReturnType<DatabaseSync['prepare']>; glob: ReturnType<DatabaseSync['prepare']> } | undefined
function builtins() {
  if (plain) return plain
  const db = new DatabaseSync(':memory:')
  const prep = (q: string) => { const st = db.prepare(q); st.setReadBigInts(true); return st }
  plain = { like2: prep('SELECT like(?, ?) AS m'), like3: prep('SELECT like(?, ?, ?) AS m'), glob: prep('SELECT glob(?, ?) AS m') }
  return plain
}

type Arg = null | number | bigint | string | Uint8Array
const patternBytes = (p: Arg): number =>
  p === null ? 0 : p instanceof Uint8Array ? p.byteLength : Buffer.byteLength(String(p), 'utf8')

function checked(stmt: 'like2' | 'like3' | 'glob') {
  return (...args: Arg[]): Arg => {
    if (patternBytes(args[0]!) > MAX_LIKE_PATTERN_BYTES) throw new Error('LIKE or GLOB pattern too complex')
    return (builtins()[stmt].get(...(args as SQLInputValue[])) as { m: Arg }).m
  }
}

/** Gives LIKE and GLOB on `raw` D1's pattern-length limit, keeping SQLite's matching (case folding, ESCAPE, NULL). */
function likeLimits(raw: DatabaseSync): void {
  const opts = { deterministic: true, useBigIntArguments: true }
  raw.function('like', opts, (p: Arg, s: Arg) => checked('like2')(p, s))
  raw.function('like', opts, (p: Arg, s: Arg, e: Arg) => checked('like3')(p, s, e))
  raw.function('glob', opts, (p: Arg, s: Arg) => checked('glob')(p, s))
}

// npm run d1:enginecheck sets D1_CAPTURE_DIR: each distinct statement (text + parameters) is written there on exit.
const CAPTURE_DIR = process.env.D1_CAPTURE_DIR
const captured = new Map<string, string>()
if (CAPTURE_DIR) {
  process.on('exit', () => {
    mkdirSync(CAPTURE_DIR, { recursive: true })
    writeFileSync(join(CAPTURE_DIR, `${basename(process.argv[1] ?? 'unknown')}.${process.pid}.jsonl`), [...captured.values()].join('\n'))
  })
}
function capture(sql: string, args: SQLInputValue[]): void {
  const params = args.map((a) => typeof a === 'bigint' ? { $bigint: String(a) }
    : ArrayBuffer.isView(a) ? { $blob: Buffer.from(a.buffer, a.byteOffset, a.byteLength).toString('hex') } : a)
  const line = JSON.stringify({ sql, params })
  if (!captured.has(line)) captured.set(line, line)
}

// A write (INSERT/UPDATE/DELETE, possibly after a WITH), whose RETURNING rows D1 counts in meta.changes.
const WRITE = /^\s*(insert|update|delete|replace)\b/i
const WITH_WRITE = /^\s*with\b[\s\S]*\)\s*(insert|update|delete|replace)\b/i

/**
 * D1 binds booleans as 1/0 and byte arrays as blobs, and refuses undefined and any other object
 * (a Date included). node:sqlite would read an object as a named-parameter map and bind NULL.
 */
export function bindable(params: unknown[]): SQLInputValue[] {
  return params.map((p) => {
    if (p === undefined) throw new Error('D1_TYPE_ERROR: Type \'undefined\' not supported')
    if (typeof p === 'boolean') return p ? 1 : 0
    if (p !== null && typeof p === 'object' && !ArrayBuffer.isView(p)) {
      throw new Error(`D1_TYPE_ERROR: Type '${p.constructor?.name ?? 'object'}' not supported`)
    }
    const bytes = typeof p === 'string' ? Buffer.byteLength(p, 'utf8') : ArrayBuffer.isView(p) ? p.byteLength : 0
    if (bytes > MAX_VALUE_BYTES) throw new Error(`D1_ERROR: string or blob too big: SQLITE_TOOBIG (${bytes} bytes bound; D1 takes ${MAX_VALUE_BYTES})`)
    return p as SQLInputValue
  })
}

/** D1 also caps a whole row at 2 MB (measured on local workerd: two 1.2 MB columns fail on INSERT and on UPDATE growth). */
export const MAX_ROW_BYTES = 2_000_000
// the tables whose rows can hold several big JSON columns (assets: inventory, baseline, device record; the others as named)
const ROW_CAPPED = new Set(['assets', 'asset_merges', 'scan_results', 'sboms'])
const WRITE_TARGET = /^\s*(?:insert(?:\s+or\s+\w+)?\s+into|replace\s+into|update(?:\s+or\s+\w+)?)\s+["`]?(\w+)["`]?/i
function rowCapTable(sql: string): string | null {
  const t = WRITE_TARGET.exec(sql)?.[1]?.toLowerCase()
  return t && ROW_CAPPED.has(t) ? t : null
}
const rowExpr = new Map<string, string>()
function checkRowCap(db: DatabaseSync, table: string): void {
  let expr = rowExpr.get(table)
  if (!expr) {
    const cols = prepareOwn(db, `PRAGMA table_info(${table})`).all() as { name: string }[]
    expr = cols.map((c) => `COALESCE(octet_length("${c.name}"), 0)`).join(' + ')
    rowExpr.set(table, expr)
  }
  const big = prepareOwn(db, `SELECT max(${expr}) AS n FROM ${table}`).get() as { n: number | null }
  if ((big.n ?? 0) > MAX_ROW_BYTES) throw new Error(`D1_ERROR: string or blob too big: SQLITE_TOOBIG (a row of ${table} is ${big.n} bytes; D1 takes ${MAX_ROW_BYTES})`)
}

type Stats = { statements: number }

/** The SQL with string literals, quoted names and comments blanked, so a `?` inside them is not read as a parameter. */
function blankQuoted(sql: string): string {
  return sql.replace(/'(?:[^']|'')*'|"(?:[^"]|"")*"|`(?:[^`]|``)*`|\[[^\]]*\]|--[^\n]*|\/\*[\s\S]*?\*\//g, ' ')
}
/**
 * D1 binds ?NNN by position (?1 may repeat); node:sqlite reads `?1` as a NAMED parameter. So a statement with numbered
 * parameters gets its values as one object keyed '?1', '?2', ... (a statement with bare ? keeps the positional list).
 * Mixing bare ? and ?N in one statement is refused: node:sqlite and SQLite number the bare ones differently, and no code
 * in this repo mixes them.
 */
export function bindArgs(sql: string, args: SQLInputValue[]): SQLInputValue[] {
  const code = blankQuoted(sql)
  const numbered = /\?\d+/.test(code)
  if (!numbered) return args
  if (/\?(?!\d)/.test(code)) throw new Error('D1 shim: statement mixes bare ? and ?N parameters; use one style')
  return [Object.fromEntries(args.map((a, i) => [`?${i + 1}`, a])) as unknown as SQLInputValue]
}

function meta(changes = 0, lastRowId = 0) {
  return { duration: 0, changes, last_row_id: lastRowId, changed_db: changes > 0, size_after: 0, rows_read: 0, rows_written: changes }
}

class Stmt {
  constructor(private db: DatabaseSync, private sql: string, private stats: Stats, private params: unknown[] = []) {}

  bind(...values: unknown[]): Stmt { return new Stmt(this.db, this.sql, this.stats, values) }

  /** Runs the statement once: guard, count, bind, execute. */
  private exec(): { names: string[]; rows: unknown[][]; changes: number; lastRowId: number } {
    guardD1(this.sql, this.params)
    this.stats.statements++
    const args = bindable(this.params)
    if (CAPTURE_DIR) capture(this.sql, args)
    checkProgram(this.db, this.sql)
    const table = rowCapTable(this.sql)
    if (!table) return this.execute(args)
    // a write to a table whose rows can hold several big JSON columns: undone and refused when a row ends over D1's cap
    prepareOwn(this.db, 'SAVEPOINT rowcap').run()
    try {
      const r = this.execute(args)
      checkRowCap(this.db, table)
      prepareOwn(this.db, 'RELEASE rowcap').run()
      return r
    } catch (e) {
      prepareOwn(this.db, 'ROLLBACK TO rowcap').run()
      prepareOwn(this.db, 'RELEASE rowcap').run()
      throw e
    }
  }

  private execute(args: SQLInputValue[]): { names: string[]; rows: unknown[][]; changes: number; lastRowId: number } {
    const stmt = this.db.prepare(this.sql)
    const names = stmt.columns().map((c) => c.name)
    args = bindArgs(this.sql, args)
    if (names.length === 0) {
      const r = stmt.run(...args)
      return { names, rows: [], changes: Number(r.changes), lastRowId: Number(r.lastInsertRowid) }
    }
    stmt.setReturnArrays(true)
    // setReturnArrays makes each row an array; @types/node still types it as an object.
    const rows = stmt.all(...args) as unknown as unknown[][]
    if (WRITE.test(this.sql) || WITH_WRITE.test(this.sql)) {
      const m = prepareOwn(this.db, 'SELECT changes() AS c, last_insert_rowid() AS r').get() as { c: number; r: number }
      return { names, rows, changes: Number(m.c), lastRowId: Number(m.r) }
    }
    return { names, rows, changes: 0, lastRowId: 0 }
  }

  /** Name-keyed rows; a repeated column name keeps its last value, as D1 does. */
  private objects(r: { names: string[]; rows: unknown[][] }): Record<string, unknown>[] {
    return r.rows.map((row) => Object.fromEntries(r.names.map((n, i) => [n, row[i]])))
  }

  async run() {
    const r = this.exec()
    return { success: true, results: [] as unknown[], meta: meta(r.changes, r.lastRowId) }
  }

  async all() { return this.allSync() }

  /** The synchronous body of all(): batch() runs its statements with no await between BEGIN and COMMIT. */
  allSync() {
    const r = this.exec()
    return { success: true, results: this.objects(r), meta: meta(r.changes, r.lastRowId) }
  }

  async first(column?: string) {
    const r = this.exec()
    const row = this.objects(r)[0]
    if (!row) return null
    if (column === undefined) return row
    if (!(column in row)) throw new Error(`D1_COLUMN_NOTFOUND: Column not found (${column})`)
    return row[column] ?? null
  }

  async raw(opts?: { columnNames?: boolean }) {
    const r = this.exec()
    return opts?.columnNames ? [r.names, ...r.rows] : r.rows
  }
}

export function d1Shim(raw: DatabaseSync, stats: Stats = { statements: 0 }): D1Database {
  likeLimits(raw)
  const shim = {
    prepare: (sql: string) => new Stmt(raw, sql, stats),
    // D1 runs a batch as one implicit transaction: all statements or none. It runs synchronously, with
    // no await between BEGIN and COMMIT, so other queries never run inside it (as on D1).
    async batch(statements: Stmt[]) {
      if (statements.length === 0) throw new Error('D1_ERROR: No SQL statements detected.')
      raw.exec('BEGIN')
      try {
        const out = statements.map((s) => s.allSync())
        raw.exec('COMMIT')
        return out
      } catch (e) {
        raw.exec('ROLLBACK')
        throw e
      }
    },
    // D1's exec runs one statement per line, unprepared and unbound.
    async exec(sql: string) {
      const lines = sql.split('\n').filter((l) => l.trim())
      for (const l of lines) guardD1(l, [])
      for (const l of lines) { stats.statements++; raw.exec(l) }
      return { count: lines.length, duration: 0 }
    },
    withSession() { return shim },
    dump() { throw new Error('dump is not supported by the test shim') },
  }
  return shim as unknown as D1Database
}
