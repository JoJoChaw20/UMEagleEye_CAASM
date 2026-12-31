// services/reportPortfolio.ts: the platform superadmin's portfolio summary, one row per organisation, each row equal
// to that organisation's own report figures, and no device name, username or email anywhere.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { DEVICE_OWNER, HANDLER_EMAIL, seedReportWorld } from '../db/testing/reportWorld'
import { seedTenant } from '../db/testing/seed'
import { tenants } from '../db/schema.d1'
import { reportPeriod } from '../lib/reportPeriod'
import { postureOf } from './postureScore'
import { periodFacts } from './reportPeriodFacts'
import { portfolioSummary } from './reportPortfolio'
import { reportState } from './reportState'
import { buildReportData } from './reportData'

/** A KV holding report records (routes/reports.ts report:<file>), as list() and get() read them. */
function reportsKv(metas: Array<Record<string, unknown>>) {
  const byKey = new Map(metas.map((m) => [`report:${m.filename}`, JSON.stringify(m)]))
  return {
    list: async ({ prefix }: { prefix: string }) => ({ keys: [...byKey.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })), list_complete: true }),
    get: async (k: string) => byKey.get(k) ?? null,
  } as unknown as KVNamespace
}

test('each row equals the organisation\'s own figures', async () => {
  const w = await seedReportWorld()
  try {
    const p = reportPeriod('weekly', new Date())
    const s = await portfolioSummary(w.t.db, null, 'weekly', p)
    const row = s.tenants.find((r) => r.organisation === 'Lab network')!
    const state = await reportState(w.t.db, w.tenantId)
    const facts = await periodFacts(w.t.db, w.tenantId, p.start, p.end)
    const prev = await periodFacts(w.t.db, w.tenantId, p.prevStart, p.prevEnd)
    const posture = await postureOf(w.t.db, w.tenantId)
    assert.deepEqual(
      [row.critical_threats, row.most_urgent, row.fixes_past_sla, row.fixes_past_sla_unassigned],
      [state.critical_threats, state.most_urgent, state.fixes_past_sla, state.fixes_past_sla_unassigned])
    assert.deepEqual([row.sla_attainment_pct, row.sla_attainment_then, row.on_time_pct], [facts.attainment_pct, prev.attainment_pct, facts.on_time_pct])
    assert.deepEqual([row.opened, row.closed], [facts.opened, facts.resolved + facts.closed_other])
    assert.deepEqual([row.posture, row.estate_watched, row.devices], [posture.score, posture.coverage, posture.coverage_parts.typed.total])
    assert.equal(row.level, 'critical')
    assert.ok(row.posture_then == null || typeof row.posture_then === 'number')
  } finally { w.t.close() }
})

test('worst first, an inactive organisation left out, totals add up', async () => {
  const w = await seedReportWorld()
  try {
    await seedTenant(w.t.db, { name: 'Quiet org' })
    const gone = await seedTenant(w.t.db, { name: 'Closed org' })
    await w.t.db.update(tenants).set({ isActive: false }).where(eq(tenants.tenantId, gone))
    const s = await portfolioSummary(w.t.db, null, 'monthly', reportPeriod('monthly', new Date()))
    assert.deepEqual(s.tenants.map((r) => r.organisation), ['Lab network', 'Other org', 'Quiet org'])
    assert.deepEqual(s.tenants.map((r) => r.level), ['critical', 'critical', 'stable'])
    const quiet = s.tenants[2]!
    assert.deepEqual([quiet.posture, quiet.critical_threats, quiet.fixes_past_sla, quiet.devices], [100, 0, 0, 0])
    assert.deepEqual(s.totals, {
      organisations: 3, critical: 2, elevated: 0, stable: 1,
      critical_threats: s.tenants.reduce((n, r) => n + r.critical_threats, 0),
      fixes_past_sla: s.tenants.reduce((n, r) => n + r.fixes_past_sla, 0),
      devices: s.tenants.reduce((n, r) => n + r.devices, 0),
      // only organisations with devices: one with none scores 100 and would lift the middle
      posture_median: Math.round((s.tenants[0]!.posture + s.tenants[1]!.posture) / 2),
    })
  } finally { w.t.close() }
})

test('no device name, username or email in the portfolio', async () => {
  const w = await seedReportWorld()
  try {
    const text = JSON.stringify(await buildReportData(w.t.db, undefined, 'executive', null, 'en'))
    for (const gone of ['srv-01', 'pc-01', 'other-01', 'alice', 'boss', DEVICE_OWNER, HANDLER_EMAIL, '@']) assert.ok(!text.includes(gone), gone)
  } finally { w.t.close() }
})

test('the last report of the chosen type, per organisation', async () => {
  const w = await seedReportWorld()
  try {
    const kv = reportsKv([
      { filename: 'a.pdf', report_type: 'weekly', tenant_id: w.tenantId, created_at: '2026-12-22T01:00:00.000Z', status: 'completed' },
      { filename: 'b.pdf', report_type: 'weekly', tenant_id: w.tenantId, created_at: '2026-12-29T01:00:00.000Z', status: 'completed' },
      { filename: 'c.pdf', report_type: 'monthly', tenant_id: w.tenantId, created_at: '2026-12-30T01:00:00.000Z', status: 'completed' },
      { filename: 'd.pdf', report_type: 'weekly', tenant_id: w.other, created_at: '2026-12-30T01:00:00.000Z', status: 'failed' },
    ])
    const s = await portfolioSummary(w.t.db, kv, 'weekly', reportPeriod('weekly', new Date()))
    const by = Object.fromEntries(s.tenants.map((r) => [r.organisation, r.last_report]))
    assert.deepEqual(by, { 'Lab network': '2026-12-29T01:00:00.000Z', 'Other org': null })
  } finally { w.t.close() }
})

test('every organisation\'s report is the portfolio, not their alerts merged, and stays within D1 limits', async () => {
  const w = await seedReportWorld()
  try {
    for (const type of ['executive', 'weekly', 'monthly'] as const) {
      w.t.stats.statements = 0
      const d: any = await buildReportData(w.t.db, undefined, type, null, 'en')
      assert.ok(d.portfolio?.tenants.length === 2, type)
      assert.equal(d.executive ?? d.weekly ?? d.monthly, undefined)
      assert.equal(d.organisation, null)
      assert.ok(w.t.stats.statements < 60, `${type}: ${w.t.stats.statements} statements`)
    }
    // one organisation's report is unchanged
    const own: any = await buildReportData(w.t.db, w.tenantId, 'weekly', null, 'en')
    assert.equal(own.portfolio, undefined)
    assert.ok(own.weekly)
  } finally { w.t.close() }
})
