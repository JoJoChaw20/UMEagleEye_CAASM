import test from 'node:test'
import assert from 'node:assert/strict'
import { generateSchema } from './schemaGen'
import type { SchemaNames } from './schemaNames'
import { fixture } from './fixtures/fx'

test('generateSchema emits sqlite-core tables, keys, FKs and supported indexes only', () => {
  const src = generateSchema(fixture)
  assert.match(src, /from 'drizzle-orm\/sqlite-core'/)
  assert.match(src, /sqliteTable\('parent'/)
  assert.match(src, /integer\('active', \{ mode: 'boolean' \}\)/)
  assert.match(src, /text\('meta', \{ mode: 'json' \}\)/)
  assert.match(src, /text\('tags', \{ mode: 'json' \}\)/)
  assert.match(src, /text\('status', \{ enum: \['open', 'closed'\] \}\)/)
  assert.match(src, /primaryKey\(\{ columns: \[t\.a, t\.b\] \}\)/)
  assert.match(src, /onDelete: 'cascade'/)
  assert.match(src, /uniqueIndex\('child_parent_n_uq'\)/)
  assert.match(src, /\.where\(sql`n IS NOT NULL`\)/)
  assert.doesNotMatch(src, /gin|tsv/)
})

test('generateSchema stores numeric as REAL read back as text, timestamps and vectors as TEXT', () => {
  const src = generateSchema(fixture)
  assert.match(src, /amount: decimalText\('amount', 2\)/)
  assert.match(src, /import \{ decimalText, isoTimestamp \} from '\.\/d1Types'/)
  assert.match(src, /seen: isoTimestamp\('seen'\)/)
  assert.match(src, /embedding: text\('embedding'\)/)
  assert.match(src, /big: integer\('big'\)/)
})

test('generateSchema names each table const in camelCase with D1 appended', () => {
  const src = generateSchema(fixture)
  assert.match(src, /export const parentD1 = sqliteTable\('parent'/)
  assert.match(src, /export const nopkD1 = sqliteTable\('nopk'/)
})

const names: SchemaNames = {
  tables: { parent: { exportName: 'parents', keys: { seen: 'seenAt' } } },
  enums: {},
}

test('generateSchema v2 uses schema.ts names, DDL defaults, enum checks and Date timestamps', () => {
  const src = generateSchema(fixture, names)
  assert.match(src, /export const parents = sqliteTable\('parent'/)
  assert.match(src, /seenAt: isoTimestamp\('seen'\)/)
  assert.match(src, /\.default\(sql`\(strftime\('%Y-%m-%dT%H:%M:%fZ','now'\)\)`\)/)
  assert.match(src, /check\('parent_status_enum', sql`\$\{t\.status\} IN \('open', 'closed'\)`\)/)
  assert.match(src, /export const parentStatusEnum = \{ enumValues: \['open', 'closed'\] as const \}/)
  assert.match(src, /export const pairD1 = sqliteTable\('pair'/)
})

test('generateSchema v2 carries catalog CHECKs and literal defaults', () => {
  const src = generateSchema(fixture, names)
  assert.match(src, /check\('parent_n_check', sql`n >= 0`\)/)
  assert.match(src, /n: integer\('n'\)\.default\(sql`0`\)/)
  assert.match(src, /active: integer\('active', \{ mode: 'boolean' \}\)\.default\(sql`1`\)/)
  assert.match(src, /tags: text\('tags', \{ mode: 'json' \}\)\.default\(sql`'\[\]'`\)/)
})
