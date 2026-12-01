import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const sqlText = readFileSync(join(process.cwd(), 'drizzle/0052_agent_assets_in_my_assets.sql'), 'utf8')
const code = sqlText.split('\n').filter((l) => !l.trim().startsWith('--')).join('\n')

test('0052 only moves agent devices from Discovered to My Assets, and changes nothing else', () => {
  assert.match(code, /UPDATE "assets"\s+SET "in_my_assets" = true/)
  assert.match(code, /WHERE "in_my_assets" = false/)
  // agent evidence: its inventory, or an agent bound to the asset
  assert.match(code, /"endpoint_inventory" IS NOT NULL/)
  assert.match(code, /ag\."host_asset_id" = "assets"\."asset_id"/)
  assert.equal((code.match(/\bUPDATE\b/gi) ?? []).length, 1)
  assert.doesNotMatch(code, /\b(DELETE|INSERT|TRUNCATE|DROP|ALTER|CREATE)\b/i)
})
