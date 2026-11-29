import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const sqlText = readFileSync(join(process.cwd(), 'drizzle/0050_pdpa.sql'), 'utf8')
const code = sqlText.split('\n').filter((l) => !l.trim().startsWith('--')).join('\n')

test('0050 adds the PDPA pieces (personal data on assets, the DPO record, the breach register) and changes no data', () => {
  assert.match(code, /CREATE TYPE "public"\."personal_data" AS ENUM\('none', 'personal', 'sensitive'\)/)
  assert.match(code, /ALTER TABLE "assets" ADD COLUMN "personal_data" "personal_data";/)       // nullable: not marked
  assert.match(code, /ALTER TABLE "assets" ADD COLUMN "personal_data_at" timestamp with time zone;/)
  assert.match(code, /ALTER TABLE "tenants" ADD COLUMN "dpo" jsonb;/)
  assert.match(code, /CREATE TABLE IF NOT EXISTS "breach_register"/)
  assert.match(code, /"aware_at" timestamp with time zone NOT NULL/)
  assert.match(code, /"harm_criteria" jsonb DEFAULT '\[\]'::jsonb NOT NULL/)
  // the register outlives the alert and the asset it came from (kept 2 years), but not its tenant
  assert.match(code, /REFERENCES "public"\."events"\("event_id"\) ON DELETE set null/)
  assert.match(code, /REFERENCES "public"\."assets"\("asset_id"\) ON DELETE set null/)
  assert.match(code, /REFERENCES "public"\."tenants"\("tenant_id"\) ON DELETE cascade/)
  assert.doesNotMatch(code, /^\s*(UPDATE|DELETE)\b/im)
  assert.doesNotMatch(code, /\b(TRUNCATE|DROP TABLE|DROP COLUMN|NOT NULL DEFAULT)\b/i)
})
