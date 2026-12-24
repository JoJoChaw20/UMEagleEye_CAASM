import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { sectionsRunner, slaTargets, integrationSummary, sectionCost, SECTION_SUBREQUESTS, type SectionLoaders } from './sections'

const A = '11111111-1111-4111-8111-111111111111'
const B = '22222222-2222-4222-8222-222222222222'
const ALL = ['alert.view', 'report.view', 'cti.view', 'network.view']
const tenantUser = { userId: 'u', role: 'tenant_user', tenantId: A, actions: ALL }
const tenantAdmin = { userId: 'u', role: 'tenant_superadmin', tenantId: A, actions: [] as string[] }
const platform = { userId: 'u', role: 'superadmin', tenantId: null, actions: [] as string[] }

function fakes(asked: (string | undefined)[] = []): SectionLoaders {
  const rec = (r: unknown) => async (t: string | undefined) => { asked.push(t); return r }
  return {
    alert_rules: rec({ targets_hours: {}, custom: [] }),
    report_history: rec({ weeks: [] }),
    integrations: rec({ integrations: [{ name: 'x' }] }),
    threat_feed: async (t, v) => { asked.push(t); return v ? { total: 1, by_type: {}, by_source: {}, match: null } : { total: 1, by_type: {}, by_source: {} } },
    public_addresses: async (t) => { asked.push(t); return t ? { items: [{ ip: '1.2.3.4', status: 'ours' }] } : { counts: { by_status: { ours: 1 } } } },
    sla_performance: async (t, v) => { asked.push(t); return { days: 30, value: v } },
    mycert: rec({ summary: { total: 0 }, items: [] }),
    licences: rec({ classes: {}, items: [] }),
    alert_facts: rec({ alert: null }),
  }
}

test('a tenant user cannot pick another tenant', async () => {
  const asked: (string | undefined)[] = []
  await sectionsRunner({} as Env, tenantUser, B, fakes(asked))('report_history', {})
  assert.deepEqual(asked, [A])
})

test('platform superadmin without a picked tenant gets counts only', async () => {
  const run = sectionsRunner({} as Env, platform, null, fakes())
  const feed = await run('threat_feed', { value: 'evil.example' }) as Record<string, unknown>
  assert.equal('match' in feed, false)
  const addr = await run('public_addresses', {}) as Record<string, unknown>
  assert.ok(addr.counts)
  assert.equal('items' in addr, false)
  assert.deepEqual(await run('alert_rules', {}), { error: 'Pick an organisation to see this.' })
})

test('platform superadmin with a picked tenant still gets public address counts only', async () => {
  const addr = await sectionsRunner({} as Env, platform, A, fakes())('public_addresses', {}) as Record<string, unknown>
  assert.deepEqual(addr, { counts: { by_status: { ours: 1 } } })
})

test('integrations is tenant superadmin only', async () => {
  const err = { error: "Only the organisation's Tenant Superadmin can see integrations." }
  assert.deepEqual(await sectionsRunner({} as Env, tenantUser, null, fakes())('integrations', {}), err)
  assert.deepEqual(await sectionsRunner({} as Env, platform, A, fakes())('integrations', {}), err)
  const ok = await sectionsRunner({} as Env, tenantAdmin, null, fakes())('integrations', {}) as { integrations: unknown[] }
  assert.equal(ok.integrations.length, 1)
})

test('integrations section leaves secrets and settings out', () => {
  const row = {
    integrationId: 'i', tenantId: A, kind: 'azure', name: 'Azure', settings: { client_id: 'c' }, secret: 'sekret', secretHint: 'cret',
    enabled: true, createAssets: true, lastSyncAt: new Date('2026-12-01T00:00:00Z'), lastSyncOk: true, lastError: null, lastCounts: { records: 3 },
  }
  const out = integrationSummary(row as any)
  const json = JSON.stringify(out)
  for (const k of ['secret', 'settings', 'secret_hint', 'secretHint', 'sekret']) assert.equal(json.includes(k), false, k)
  assert.equal(out.name, 'Azure')
  assert.equal(out.last_sync_ok, true)
})

test('a missing permission is refused', async () => {
  let called = false
  const l = fakes(); l.report_history = async () => { called = true; return {} }
  const user = { ...tenantUser, actions: ['alert.view'] }
  const r = await sectionsRunner({} as Env, user, null, l)('report_history', {})
  assert.deepEqual(r, { error: 'This user\'s role cannot see that section.' })
  assert.equal(called, false)
})

test('a user with no organisation gets an error', async () => {
  const r = await sectionsRunner({} as Env, { ...tenantUser, tenantId: null }, null, fakes())('alert_rules', {})
  assert.deepEqual(r, { error: 'No organisation.' })
})

test('a loader failure is a plain error', async () => {
  const l = fakes(); l.alert_rules = async () => { throw new Error('db down: secret detail') }
  const r = await sectionsRunner({} as Env, tenantUser, null, l)('alert_rules', {})
  assert.deepEqual(r, { error: 'The section failed; answer without it.' })
})

test('alert_rules overlays the tenant policy', () => {
  assert.equal(slaTargets({}).targets_hours.critical, 360)
  assert.deepEqual(slaTargets({}).custom, [])
  const r = slaTargets({ critical: 48, bogus: 1 })
  assert.equal(r.targets_hours.critical, 48)
  assert.deepEqual(r.custom, ['critical'])
  assert.equal('bogus' in r.targets_hours, false)
})

// ── F2: report_history reaches the model whole ─────────────────────
import * as sectionsModule from './sections'
import { resultText } from './agent'
import type { WeekMetrics } from '../lib/weekly'

const realisticWeek = (i: number): { weekStart: string; metrics: WeekMetrics; backfilled: boolean } => ({
  weekStart: `2026-${String(9 + Math.floor(i / 4)).padStart(2, '0')}-${String(1 + (i % 4) * 7).padStart(2, '0')}`,
  backfilled: i > 8,
  metrics: {
    assets_total: 1240 + i, assets_added: 12, assets_removed: 3, open_end: 431 - i,
    open_by_tier: { '1': 2, '2': 14, '3': 160, '4': 255 },
    open_by_severity: { critical: 21, high: 118, medium: 202, low: 90 },
    open_by_type: { vulnerability: 300, exposure: 41, misconfiguration: 52, end_of_life: 17, threat_sighting: 3, new_device: 18 },
    overdue_end: 37, new: 58, resolved: 64, closed_other: 5, median_resolve_hours: 91.5, on_time: 51, on_time_pct: 80,
    kev_open_end: 6, sightings_new: 2, mycert_new: 9, mycert_touching: 4, posture_score: 71.4, baseline_pct: 88.2, baseline_at_target: 312,
  },
})

test('report_history: 12 realistic weeks reach the model untruncated, with the trend figures only', () => {
  const rows = Array.from({ length: 12 }, (_, i) => realisticWeek(i))
  // Before the fix the loader sent each week's whole metrics blob.
  const view = (sectionsModule as Record<string, unknown>).reportHistoryView as ((r: typeof rows) => unknown) | undefined
  const out = view ? view(rows) : { weeks: rows.map(r => ({ week_start: r.weekStart, metrics: r.metrics, backfilled: r.backfilled })) }
  const text = resultText({ ref: 'S1', ...(out as object) })
  assert.equal(text.includes('"truncated":true'), false, `${text.length} chars`)
  const weeks = (out as { weeks: Record<string, unknown>[] }).weeks
  assert.equal(weeks.length, 12)
  assert.deepEqual(Object.keys(weeks[0]!).sort(), ['assets_total', 'backfilled', 'kev_open_end', 'new', 'on_time_pct', 'open_end', 'overdue_end', 'posture_score', 'resolved', 'week_start'])
  assert.deepEqual(weeks[0], { week_start: '2026-09-01', posture_score: 71.4, assets_total: 1240, open_end: 431, overdue_end: 37, new: 58, resolved: 64, on_time_pct: 80, kev_open_end: 6, backfilled: false })
  // A week recorded before a figure existed: missing becomes null, never undefined.
  const old = view!([{ weekStart: '2025-01-06', metrics: { assets_total: 3 } as unknown as WeekMetrics, backfilled: true }]) as { weeks: Record<string, unknown>[] }
  assert.equal(old.weeks[0]!.posture_score, null)
  assert.equal(old.weeks[0]!.assets_total, 3)
})

test('alert_rules also gives the targets in days', () => {
  const r = slaTargets({ high: 36 }) as ReturnType<typeof slaTargets> & { targets_days?: Record<string, number> }
  assert.equal(r.targets_days?.critical, 15)
  assert.equal(r.targets_days?.high, 1.5)
  assert.equal(r.targets_hours.critical, 360)
})

test('sla_performance: alert.view, the value reaches the loader, platform must pick a company', async () => {
  const asked: (string | undefined)[] = []
  assert.deepEqual(await sectionsRunner({} as Env, tenantUser, null, fakes(asked))('sla_performance', { value: 'no_response' }), { days: 30, value: 'no_response' })
  assert.deepEqual(asked, [A])
  const noAlerts = { ...tenantUser, actions: ['report.view'] }
  assert.match(String((await sectionsRunner({} as Env, noAlerts, null, fakes())('sla_performance', {}) as any).error), /cannot see/)
  assert.deepEqual(await sectionsRunner({} as Env, platform, null, fakes())('sla_performance', {}), { error: 'Pick an organisation to see this.' })
})

test('sectionCost: each section its own, the default for an unknown name', () => {
  assert.equal(sectionCost('sla_performance'), 10)
  assert.equal(sectionCost('alert_rules'), 1)
  assert.equal(sectionCost('threat_feed'), 4)
  assert.equal(sectionCost('nope'), SECTION_SUBREQUESTS)
})
