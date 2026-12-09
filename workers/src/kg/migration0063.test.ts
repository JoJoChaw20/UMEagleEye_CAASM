import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const read = (f: string) => readFileSync(join(process.cwd(), f), 'utf8')

test('migration 0063 creates the breach and identification triggers', () => {
  const m = read('drizzle/0063_kg_breach_identification.sql')
  assert.match(m, /CREATE TRIGGER kg_breach_register AFTER INSERT OR UPDATE OR DELETE ON breach_register[^;]*kg_capture\('breach_id'\)/)
  assert.match(m, /CREATE TRIGGER kg_asset_identification_write AFTER INSERT OR DELETE ON assets[^;]*kg_capture\('asset_id', 'asset_identification'\)/)
  assert.match(m, /kg_asset_identification_change AFTER UPDATE ON assets[^;]*device_type_hint[^;]*kg_capture\('asset_id', 'asset_identification'\)/)
  assert.match(m, /--> statement-breakpoint/)
})

test('migration 0063 backfills both sources once, without overwriting queued rows', () => {
  const m = read('drizzle/0063_kg_breach_identification.sql')
  assert.match(m, /'asset_identification', asset_id::text FROM assets/)
  assert.match(m, /'breach_register', breach_id::text FROM breach_register/)
  assert.match(m, /ON CONFLICT \(table_name, row_pk\) DO NOTHING/)
})

test('migration 0063 is additive and reuses the live kg_capture()', () => {
  // Comments are dropped first; the trigger event lists ("AFTER INSERT OR DELETE") are not data deletes.
  const sql = read('drizzle/0063_kg_breach_identification.sql').split('\n').filter(l => !l.trim().startsWith('--')).join('\n')
  assert.doesNotMatch(sql, /\bDROP\b|ALTER\s+TABLE|DELETE\s+FROM|TRUNCATE/i)
  assert.doesNotMatch(sql, /CREATE\s+(OR\s+REPLACE\s+)?FUNCTION/i)
})

// Contains, not "last": a later migration (0064...) must not break this test.
const hasEntry0063 = (entries: { idx: number; tag: string }[]) => entries.some(e => e.tag === '0063_kg_breach_identification' && e.idx === 63)

test('journal contains the 0063 entry', () => {
  const journal = JSON.parse(read('drizzle/meta/_journal.json')) as { entries: { idx: number; tag: string }[] }
  assert.ok(hasEntry0063(journal.entries))
  // a later 0064 entry does not matter (the old "last entry" check failed here)
  assert.ok(hasEntry0063([...journal.entries, { idx: 64, tag: '0064_next' }]))
})
