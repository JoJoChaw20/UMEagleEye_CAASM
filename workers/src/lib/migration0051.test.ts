import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const code = readFileSync(join(process.cwd(), 'drizzle/0051_language.sql'), 'utf8')
  .split('\n').filter((l) => !l.trim().startsWith('--')).join('\n')

test('0051 adds the language settings with English as the default, and changes no data', () => {
  assert.match(code, /ALTER TABLE "users" ADD COLUMN "language" varchar\(2\) DEFAULT 'en' NOT NULL;/)
  assert.match(code, /ALTER TABLE "tenants" ADD COLUMN "report_language" varchar\(2\) DEFAULT 'en' NOT NULL;/)
  assert.doesNotMatch(code, /^\s*(UPDATE|DELETE)\b/im)
  assert.doesNotMatch(code, /\b(TRUNCATE|DROP TABLE|DROP COLUMN|CREATE TABLE)\b/i)
})
