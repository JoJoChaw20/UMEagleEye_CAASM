import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { SOURCES_FOR_TEST as S } from './sync'

test('sync sources: assets uses withAssetExtras and selects seen_by and id_inventory', () => {
  const a = S.assets!
  assert.match(a.sql, /AS seen_by/)
  assert.match(a.sql, /AS id_inventory/)
  assert.match(a.sql, /device_type_source/)
  assert.match(a.sql, /asset_sources/)
  assert.notEqual(a.extract.name, 'extractAsset')
})

test('sync sources: seen_by takes only the integration name', () => {
  const sql = S.assets!.sql
  assert.match(sql, /i\.name/)
  assert.doesNotMatch(sql, /settings/i)
  assert.doesNotMatch(sql, /secret/i)
})

test('sync sources: drift and sensors are registered with their prefixes', () => {
  assert.equal(S.asset_drift!.prefix, 'drift')
  assert.equal(S.asset_drift!.pk, 'drift_id')
  assert.match(S.asset_drift!.sql, /AS detected_at/)
  assert.equal(S.discovery_sensors!.prefix, 'sensors')
  assert.equal(S.discovery_sensors!.pk, 'tenant_id')
  const sensors = S.discovery_sensors!.sql
  assert.match(sensors, /ds\.tenant_id IN \(SELECT value FROM json_each\(\?1\)\)/)
  assert.match(sensors, /GROUP BY ds\.tenant_id/)
  // agents also has tenant_id: no bare reference may remain
  assert.doesNotMatch(sensors.replace(/'[^']*'/g, ''), /(?<![.\w])tenant_id/)
})

test('migration 0062 creates the three triggers and the backfill', () => {
  const m = readFileSync(join(process.cwd(), 'drizzle/0062_kg_more_sources.sql'), 'utf8')
  assert.match(m, /CREATE TRIGGER kg_asset_sources AFTER INSERT OR DELETE ON asset_sources[^;]*kg_capture\('asset_id', 'assets'\)/)
  assert.match(m, /CREATE TRIGGER kg_asset_drift AFTER INSERT OR DELETE ON asset_drift[^;]*kg_capture\('drift_id'\)/)
  assert.match(m, /CREATE TRIGGER kg_discovery_sensors AFTER INSERT OR UPDATE OR DELETE ON discovery_sensors[^;]*kg_capture\('tenant_id', 'discovery_sensors'\)/)
  assert.match(m, /INSERT INTO kg_outbox/)
  assert.match(m, /ON CONFLICT \(table_name, row_pk\) DO NOTHING/)
  assert.match(m, /--> statement-breakpoint/)
})
