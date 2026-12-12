// A D1 stand-in for tests: Drizzle's sqlite-proxy over node:sqlite in memory, with every drizzle-d1
// migration and scripts/d1/postload.sql applied, foreign keys on, and D1's per-statement limits
// enforced (guardD1), so a query that would fail on D1 fails in the test too.
import { readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'
import { DatabaseSync, type SQLInputValue } from 'node:sqlite'
import { drizzle } from 'drizzle-orm/sqlite-proxy'
import type { D1DB } from '../d1'
import * as schemaD1 from '../schema.d1'

const MAX_PARAMS = 100
const MAX_STATEMENT_BYTES = 100_000

const TX_STATEMENT = /^\s*(BEGIN|COMMIT|END|ROLLBACK|SAVEPOINT|RELEASE)\b/i

/**
 * Throws the error D1 would give for a statement over its bound-parameter or size limit, or for a
 * transaction statement (D1 has no BEGIN/COMMIT/SAVEPOINT; atomic work uses db.batch).
 */
export function guardD1(sql: string, params: unknown[]): void {
  if (TX_STATEMENT.test(sql)) {
    throw new Error('D1 limit: transaction statements (BEGIN/COMMIT/SAVEPOINT) are not supported; use db.batch')
  }
  if (params.length > MAX_PARAMS) throw new Error(`D1 limit: ${params.length} bound parameters (max ${MAX_PARAMS})`)
  const bytes = Buffer.byteLength(sql, 'utf8')
  if (bytes > MAX_STATEMENT_BYTES) throw new Error(`D1 limit: statement is ${bytes} bytes (max ${MAX_STATEMENT_BYTES})`)
}

const WORKERS = process.cwd()
let setupSql: string[] | undefined

function loadSetupSql(): string[] {
  if (setupSql) return setupSql
  const dir = path.join(WORKERS, 'drizzle-d1')
  const migrations = readdirSync(dir).filter((f) => f.endsWith('.sql')).sort()
    .flatMap((f) => readFileSync(path.join(dir, f), 'utf8').split('--> statement-breakpoint'))
  setupSql = [...migrations, readFileSync(path.join(WORKERS, 'scripts', 'd1', 'postload.sql'), 'utf8')]
    .filter((s) => s.trim())
  return setupSql
}

/**
 * D1 binds booleans as 1/0 and byte arrays as blobs, and refuses undefined and any other object
 * (a Date included). node:sqlite would read an object as a named-parameter map and bind NULL.
 */
function bindable(params: unknown[]): SQLInputValue[] {
  return params.map((p) => {
    if (p === undefined) throw new Error('D1_TYPE_ERROR: Type \'undefined\' not supported')
    if (typeof p === 'boolean') return p ? 1 : 0
    if (p !== null && typeof p === 'object' && !ArrayBuffer.isView(p)) {
      throw new Error(`D1_TYPE_ERROR: Type '${p.constructor?.name ?? 'object'}' not supported`)
    }
    return p as SQLInputValue
  })
}

type Method = 'run' | 'all' | 'values' | 'get'

function exec(raw: DatabaseSync, sql: string, params: unknown[], method: Method): { rows: unknown[] } {
  guardD1(sql, params)
  const stmt = raw.prepare(sql)
  const args = bindable(params)
  if (method === 'run') { stmt.run(...args); return { rows: [] } }
  stmt.setReturnArrays(true)
  // setReturnArrays makes each row an array; @types/node still types it as an object.
  if (method === 'get') return { rows: stmt.get(...args) as unknown as unknown[] }
  return { rows: stmt.all(...args) as unknown[] }
}

export function testDb(): { db: D1DB; raw: DatabaseSync; close(): void } {
  const raw = new DatabaseSync(':memory:')
  for (const s of loadSetupSql()) raw.exec(s)
  raw.exec('PRAGMA foreign_keys = ON')

  const db = drizzle(
    async (sql, params, method) => exec(raw, sql, params, method),
    // D1 runs a batch as one implicit transaction: all statements or none.
    async (batch) => {
      raw.exec('BEGIN')
      try {
        const out = batch.map((q) => exec(raw, q.sql, q.params, q.method))
        raw.exec('COMMIT')
        return out
      } catch (e) {
        raw.exec('ROLLBACK')
        throw e
      }
    },
    { schema: schemaD1 },
  )
  return { db: db as unknown as D1DB, raw, close: () => raw.close() }
}
