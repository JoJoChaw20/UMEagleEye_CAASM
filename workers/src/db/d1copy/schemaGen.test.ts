import test from 'node:test'
import assert from 'node:assert/strict'
import { generateSchema } from './schemaGen'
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
  assert.doesNotMatch(src, /gin|tsv|\.default\(/)
})

test('generateSchema stores numeric, timestamps and vectors as TEXT, never as numbers', () => {
  const src = generateSchema(fixture)
  assert.match(src, /amount: text\('amount'\)/)
  assert.match(src, /seen: text\('seen'\)/)
  assert.match(src, /embedding: text\('embedding'\)/)
  assert.match(src, /big: integer\('big'\)/)
})

test('generateSchema names each table const in camelCase with D1 appended', () => {
  const src = generateSchema(fixture)
  assert.match(src, /export const parentD1 = sqliteTable\('parent'/)
  assert.match(src, /export const nopkD1 = sqliteTable\('nopk'/)
})
