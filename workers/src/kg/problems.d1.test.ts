// Problem refresh on D1. Postgres originals: `props @> '{"open":true}'`, `ORDER BY props ->> 'startedAt' DESC` (NULL first),
// `DELETE FROM kg_nodes n ... NOT EXISTS`, `= ANY($1::text[])`, `count(*)::int`.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { kgQuery } from './store'
import { refreshProblems, refreshIfStale } from './problems'

const NOW = new Date('2026-12-10T12:00:00.000Z')
type T = ReturnType<typeof testDb>
const node = (t: T, key: string, tenant: string | null, type: string, props: Record<string, unknown>, title = key) =>
  t.raw.prepare(`INSERT INTO kg_nodes (key, tenant_id, visibility, type, title, body, props) VALUES (?, ?, 'company', ?, ?, 'b', ?)`).run(key, tenant, type, title, JSON.stringify(props))
const edge = (t: T, from: string, to: string, relation: string, tenant: string | null) =>
  t.raw.prepare(`INSERT INTO kg_edges (from_key, to_key, relation, tenant_id) VALUES (?, ?, ?, ?)`).run(from, to, relation, tenant)
const rows = (t: T, sql: string, ...p: unknown[]) => t.raw.prepare(sql).all(...(p as never[])) as Array<Record<string, unknown>>
const problemRules = (t: T, tenant: string) => rows(t, `SELECT props FROM kg_nodes WHERE tenant_id = ? AND type = 'problem'`, tenant).map(r => (JSON.parse(String(r.props)) as { rule: string }).rule).sort()

test('refreshProblems on D1 finds aging critical events, missing SBOMs and stale agents for a fixed seed', async () => {
  const t = testDb()
  const tenant = await seedTenant(t.db)
  node(t, 'asset:covered', tenant, 'asset', { criticality: 5, internetFacing: false, inMyAssets: true, ports: [] }, 'covered')
  node(t, 'asset:bare', tenant, 'asset', { criticality: 5, internetFacing: false, inMyAssets: true, ports: [] }, 'bare')
  edge(t, 'sbom:s1', 'asset:covered', 'SBOM_OF', tenant)
  node(t, 'event:old', tenant, 'event', { open: true, severity: 'critical', timestamp: '2026-11-20T00:00:00.000Z' })
  node(t, 'event:fresh', tenant, 'event', { open: true, severity: 'critical', timestamp: '2026-12-10T00:00:00.000Z' })
  node(t, 'event:closed', tenant, 'event', { open: false, severity: 'critical', timestamp: '2026-11-01T00:00:00.000Z' })
  node(t, 'event:low', tenant, 'event', { open: true, severity: 'low', timestamp: '2026-11-01T00:00:00.000Z' })
  node(t, 'advisory:a1', tenant, 'advisory', { active: true, assetKey: 'asset:bare', severity: 'high' })
  t.raw.prepare(`INSERT INTO agents (tenant_id, name, api_key_hash, status, last_heartbeat) VALUES (?, 'quiet-agent', 'x', 'online', '2026-12-01T00:00:00.000Z')`).run(tenant)
  t.raw.prepare(`INSERT INTO agents (tenant_id, name, api_key_hash, status, last_heartbeat, retired_at) VALUES (?, 'retired-agent', 'x', 'offline', NULL, '2026-12-02T00:00:00.000Z')`).run(tenant)
  t.raw.prepare(`INSERT INTO agents (tenant_id, name, api_key_hash, status, last_heartbeat) VALUES (?, 'fresh-agent', 'x', 'online', '2026-12-10T11:00:00.000Z')`).run(tenant)
  const q = kgQuery(testEnv(t))
  await refreshProblems(q, testEnv(t), tenant, NOW)
  const rules = problemRules(t, tenant)
  assert.ok(rules.includes('open_alert_ageing'), rules.join())
  assert.ok(rules.includes('asset_without_sbom'), rules.join())
  assert.equal(rules.filter(r => r === 'agent_offline').length, 1, 'only the silent, live agent')
  const ageing = JSON.parse(String(rows(t, `SELECT props FROM kg_nodes WHERE key = ?`, `problem:${tenant}:aging_alerts`)[0]!.props)) as { count: number }
  assert.equal(ageing.count, 1, 'one open critical alert older than a week')
  const noSbom = rows(t, `SELECT to_key FROM kg_edges WHERE from_key = ? AND relation = 'EVIDENCE'`, `problem:${tenant}:no_sbom`).map(r => r.to_key)
  assert.deepEqual(noSbom, ['asset:bare'])
  // the company status node counts with the property filters
  const status = JSON.parse(String(rows(t, `SELECT props FROM kg_nodes WHERE key = ?`, `status:${tenant}`)[0]!.props)) as Record<string, unknown>
  assert.deepEqual([status.totalAssets, status.myAssets, status.openCritical, status.openAdvisories], [2, 2, 2, 1])
  assert.equal(typeof status.totalAssets, 'number')
  t.close()
})

test('a second refresh with nothing changed removes the problems that are no longer true', async () => {
  const t = testDb()
  const tenant = await seedTenant(t.db)
  node(t, 'asset:bare', tenant, 'asset', { criticality: 5, internetFacing: false, inMyAssets: true, ports: [] })
  const q = kgQuery(testEnv(t))
  await refreshProblems(q, testEnv(t), tenant, NOW)
  assert.deepEqual(problemRules(t, tenant), ['asset_without_sbom'])
  edge(t, 'sbom:s1', 'asset:bare', 'SBOM_OF', tenant)
  await refreshProblems(q, testEnv(t), tenant, NOW)
  assert.deepEqual(problemRules(t, tenant), [])
  t.close()
})

test('orphan cve and indicator nodes are deleted, linked ones kept', async () => {
  const t = testDb()
  const tenant = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  node(t, 'cve:orphan', tenant, 'cve', {})
  node(t, 'indicator:orphan', tenant, 'indicator', {})
  node(t, 'cve:linked', tenant, 'cve', {})
  node(t, 'indicator:linked', tenant, 'indicator', {})
  node(t, 'cve:other-company', other, 'cve', {})
  node(t, 'asset:x', tenant, 'asset', { criticality: 1 })
  edge(t, 'asset:x', 'cve:linked', 'HAS_CVE', tenant)
  edge(t, 'asset:x', 'indicator:linked', 'MATCHES', tenant)
  await refreshProblems(kgQuery(testEnv(t)), testEnv(t), tenant, NOW)
  const keys = rows(t, `SELECT key FROM kg_nodes WHERE type IN ('cve','indicator') ORDER BY key`).map(r => r.key)
  assert.deepEqual(keys, ['cve:linked', 'cve:other-company', 'indicator:linked'])
  t.close()
})

test('scan nodes sort newest first with a NULL startedAt first, as Postgres DESC', async () => {
  const t = testDb()
  const tenant = await seedTenant(t.db)
  const agent = 'agent:a1'
  const days = ['2026-12-01', '2026-12-09', '2026-12-05']
  days.forEach((d, i) => node(t, `scan:s${i}`, tenant, 'scan', { agentKey: agent, status: 'failed', startedAt: `${d}T00:00:00.000Z` }))
  node(t, 'scan:nostart', tenant, 'scan', { agentKey: agent, status: 'failed' })
  const q = kgQuery(testEnv(t))
  const order = await q(`SELECT key FROM kg_nodes WHERE tenant_id = ?1 AND type = 'scan' ORDER BY props ->> 'startedAt' DESC NULLS FIRST LIMIT 200`, [tenant])
  assert.deepEqual(order.map(r => r.key), ['scan:nostart', 'scan:s1', 'scan:s2', 'scan:s0'])
  // refreshProblems reads the 200 newest (extractScan always sets startedAt, so the NULL one is dropped here)
  t.raw.prepare(`DELETE FROM kg_nodes WHERE key = 'scan:nostart'`).run()
  for (let i = 0; i < 205; i++) node(t, `scan:old${i}`, tenant, 'scan', { agentKey: agent, status: 'completed', startedAt: `2025-01-01T00:00:${String(i % 60).padStart(2, '0')}.000Z` })
  await refreshProblems(q, testEnv(t), tenant, NOW)
  assert.deepEqual(problemRules(t, tenant).includes('scans_failing'), true)
  t.close()
})

test('refreshIfStale reads the status node\'s updated_at as a Date and skips a recent one', async () => {
  const t = testDb()
  const tenant = await seedTenant(t.db)
  const q = kgQuery(testEnv(t))
  await refreshProblems(q, testEnv(t), tenant, new Date())
  const before = rows(t, `SELECT updated_at FROM kg_nodes WHERE key = ?`, `status:${tenant}`)[0]!.updated_at
  t.stats.statements = 0
  await refreshIfStale(q, testEnv(t), tenant, false)
  assert.equal(t.stats.statements, 1, 'one read, no refresh')
  assert.equal(rows(t, `SELECT updated_at FROM kg_nodes WHERE key = ?`, `status:${tenant}`)[0]!.updated_at, before)
  t.close()
})

test('a company with no assets still gets its status node', async () => {
  const t = testDb()
  const tenant = await seedTenant(t.db)
  await seedAsset(t.db, { tenantId: tenant })
  await refreshProblems(kgQuery(testEnv(t)), testEnv(t), tenant, NOW)
  const status = JSON.parse(String(rows(t, `SELECT props FROM kg_nodes WHERE key = ?`, `status:${tenant}`)[0]!.props)) as { totalAssets: number; score: unknown }
  assert.equal(status.totalAssets, 0, 'the graph, not the assets table, is counted')
  assert.equal(status.score, null)
  t.close()
})
