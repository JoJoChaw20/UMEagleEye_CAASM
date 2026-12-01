import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const sqlText = readFileSync(join(process.cwd(), 'drizzle/0053_inventory_fields.sql'), 'utf8')
const code = sqlText.split('\n').filter((l) => !l.trim().startsWith('--')).join('\n')

test('0053 adds the inventory fields and "Seen by", all optional or defaulted', () => {
  assert.match(code, /CREATE TYPE "public"\."asset_lifecycle" AS ENUM\('in_use', 'in_stock', 'in_repair', 'retired', 'lost', 'disposed'\)/)
  for (const col of ['serial_number', 'model', 'asset_tag', 'location', 'department', 'lifecycle_at']) {
    assert.match(code, new RegExp(`ALTER TABLE "assets" ADD COLUMN "${col}" [a-z]`))
  }
  assert.match(code, /ADD COLUMN "lifecycle" "asset_lifecycle" DEFAULT 'in_use' NOT NULL/)
  assert.match(code, /ADD COLUMN "tags" text\[\] DEFAULT '\{\}'::text\[\] NOT NULL/)
  assert.match(code, /ADD COLUMN "field_origin" jsonb DEFAULT '\{\}'::jsonb NOT NULL/)
  assert.match(code, /CREATE TABLE IF NOT EXISTS "asset_sources"/)
  assert.match(code, /REFERENCES "public"\."assets"\("asset_id"\) ON DELETE cascade/)
})

test('0053 backfill only fills the new columns and table; nothing is deleted', () => {
  // updates touch only the new fields
  for (const m of code.matchAll(/UPDATE "assets" SET([\s\S]*?)WHERE/g)) {
    assert.match(m[1]!, /^\s*"(serial_number|model|field_origin)"/, m[1])
    assert.doesNotMatch(m[1]!, /"(hostname|owner|device_type|in_my_assets|lifecycle)"\s*=/)
  }
  assert.match(code, /INSERT INTO "asset_sources"[\s\S]*ON CONFLICT DO NOTHING/)
  // the serial backfill skips firmware placeholders, as normalizeSerial does
  assert.match(code, /'TO BE FILLED BY O\.E\.M\.'/)
  assert.doesNotMatch(code, /^\s*DELETE\b|\b(TRUNCATE|DROP TABLE|DROP COLUMN)\b/im)   // ON DELETE cascade is the FK, not a delete
})
