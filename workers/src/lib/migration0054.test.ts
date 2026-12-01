import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const sqlText = readFileSync(join(process.cwd(), 'drizzle/0054_asset_ip_optional.sql'), 'utf8')
const code = sqlText.split('\n').filter((l) => !l.trim().startsWith('--')).join('\n').trim()

test('0054 only lets an asset have no IP address; nothing else changes', () => {
  assert.equal(code, 'ALTER TABLE "assets" ALTER COLUMN "ip_address" DROP NOT NULL;')
})
