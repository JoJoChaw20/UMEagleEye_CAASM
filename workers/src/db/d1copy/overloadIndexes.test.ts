// Migration 0002 adds the lookups D1 needs for FK cascades and per-asset/sbom dependency queries.
// Run on node:sqlite with the real drizzle-d1 migrations; each plan must SEARCH an index, not SCAN.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'

const dir = path.join(process.cwd(), 'drizzle-d1')
const FILES = ['0000_bright_sister_grimm', '0001_tenant_solve_switch', '0002_overload_indexes']

function apply(db: DatabaseSync, upTo: number): void {
  for (const f of FILES.slice(0, upTo)) {
    for (const st of readFileSync(path.join(dir, `${f}.sql`), 'utf8').split('--> statement-breakpoint')) if (st.trim()) db.exec(st)
  }
}
const plan = (db: DatabaseSync, sql: string): string =>
  (db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all('x') as Array<{ detail: string }>).map((r) => r.detail).join(' | ')

const QUERIES: Array<[string, string, string]> = [
  ['DELETE FROM dependencies WHERE asset_id = ?', 'dependencies', 'idx_dependencies_asset'],
  ['SELECT dependency_id FROM dependencies WHERE sbom_id = ?', 'dependencies', 'idx_dependencies_sbom'],
  // the lookup SQLite runs on the child table for ON DELETE CASCADE from cti_indicators
  ['SELECT 1 FROM event_cti_indicators WHERE indicator_id = ?', 'event_cti_indicators', 'idx_event_cti_indicator'],
]

test('without migration 0002 the three lookups scan', () => {
  const db = new DatabaseSync(':memory:')
  apply(db, 2)
  for (const [q, table] of QUERIES) assert.match(plan(db, q), new RegExp(`SCAN ${table}`), q)
})

test('migration 0002 makes the lookups use the new indexes, and re-applying it is a no-op', () => {
  const db = new DatabaseSync(':memory:')
  apply(db, 3)
  const again = readFileSync(path.join(dir, `${FILES[2]}.sql`), 'utf8')
  for (const st of again.split('--> statement-breakpoint')) if (st.trim()) db.exec(st) // IF NOT EXISTS: must not throw
  for (const [q, , idx] of QUERIES) {
    const p = plan(db, q)
    assert.match(p, new RegExp(`SEARCH \\w+ USING (COVERING )?INDEX ${idx}\\b`), q)
    assert.doesNotMatch(p, /SCAN/, q)
  }
})
