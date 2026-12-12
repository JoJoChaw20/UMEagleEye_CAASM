// A D1 stand-in for tests: the real drizzle-orm/d1 driver over d1Shim (node:sqlite in memory), with every drizzle-d1
// migration and scripts/d1/postload.sql applied, foreign keys on, and D1's per-statement limits
// enforced (guardD1), so a query that would fail on D1 fails in the test too.
import { readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { drizzle } from 'drizzle-orm/d1'
import type { DB } from '../client'
import { d1Shim } from './d1Shim'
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

export function testDb(): { db: DB; raw: DatabaseSync; d1: D1Database; stats: { statements: number }; close(): void } {
  const raw = new DatabaseSync(':memory:')
  for (const s of loadSetupSql()) raw.exec(s)
  raw.exec('PRAGMA foreign_keys = ON')
  const stats = { statements: 0 }
  const d1 = d1Shim(raw, stats)
  const db = drizzle(d1, { schema: schemaD1 })
  return { db, raw, d1, stats, close: () => raw.close() }
}
