// The chat's live sections added for SLA performance, MyCERT, licences, feed freshness and one alert's facts, on D1.
// Each test seeds two companies and checks the section sees only the asking company's rows and stays within its cost.
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { PRESETS } from '../lib/actions'
import { sectionCost, sectionsRunner } from './sections'

before(() => { mock.method(console, 'error', () => {}); mock.method(console, 'log', () => {}) })
after(() => { mock.restoreAll() })

const DAY = 86_400_000
const ago = (ms: number) => new Date(Date.now() - ms)
const ALL_ACTIONS = [...new Set(PRESETS.flatMap(p => p.actions))]

async function world() {
  const t = await testDb()
  const env = testEnv(t, {})
  const A = await seedTenant(t.db)
  const B = await seedTenant(t.db)
  const web = await seedAsset(t.db, { tenantId: A, hostname: 'web-01', deviceType: 'server' } as never)
  const other = await seedAsset(t.db, { tenantId: B, hostname: 'web-b', deviceType: 'server' } as never)
  const user = { userId: 'u', role: 'tenant_user', tenantId: A, actions: ALL_ACTIONS }
  const count = async (f: () => Promise<unknown>) => { const s = t.stats.statements; const r = await f(); return { r, n: t.stats.statements - s } }
  return { t, env, A, B, web, other, user, count }
}

test('sla_performance: the summary and the first 10 breached alerts of this company only, within its cost', async () => {
  const w = await world()
  try {
    for (let i = 0; i < 12; i++) await seedEvent(w.t.db, { assetId: w.web, severity: 'critical', status: 'open', timestamp: ago(60 * DAY), firstSeen: ago(60 * DAY), details: {} } as never)
    await seedEvent(w.t.db, { assetId: w.other, severity: 'critical', status: 'open', timestamp: ago(60 * DAY), firstSeen: ago(60 * DAY), details: {} } as never)
    const { r, n } = await w.count(() => sectionsRunner(w.env, w.user, null)('sla_performance', {}))
    const out = r as any
    assert.equal(out.days, 30)
    assert.ok(out.totals && out.by_priority && out.weekly)
    assert.equal(out.list.kind, 'breached')
    assert.equal(out.list.total, 12)
    assert.equal(out.list.items.length, 10)
    assert.ok(out.list.items.every((i: any) => i.hostname === 'web-01'))
    assert.ok(n <= sectionCost('sla_performance'), `${n} statements`)
    const ninety = await sectionsRunner(w.env, w.user, null)('sla_performance', { value: '90d' }) as any
    assert.equal(ninety.days, 90)
    const noResp = await sectionsRunner(w.env, w.user, null)('sla_performance', { value: 'no_response' }) as any
    assert.equal(noResp.list.kind, 'no_response')
  } finally { w.t.close() }
})
