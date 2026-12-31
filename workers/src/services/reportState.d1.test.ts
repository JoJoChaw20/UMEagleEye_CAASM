// services/reportState.ts: the reports' "now" figures equal the Alerts page, the Dashboard and the posture card
// (docs/plans/2026-12-31-reports-split-design.md §6, §13.1).
import test from 'node:test'
import assert from 'node:assert/strict'
import { seedReportWorld } from '../db/testing/reportWorld'
import { reportState } from './reportState'

test('report state equals the Alerts stats, the Dashboard and the posture card', async () => {
  const w = await seedReportWorld()
  try {
    const s = await reportState(w.t.db, w.tenantId)
    const stats = await w.json('/events/stats/summary')
    const dash = await w.json('/dashboard/summary')
    const posture = await w.json('/posture/current')
    assert.deepEqual(s.by_tier, stats.by_tier)
    assert.deepEqual(s.by_tier_unassigned, stats.by_tier_unassigned)
    assert.equal(s.open_total, stats.open_total)
    assert.equal(s.fixes_past_sla, stats.sla_breaches_fix)
    assert.equal(s.fixes_past_sla_unassigned, stats.sla_breaches_fix_unassigned)
    assert.equal(s.reviews_past_sla, stats.sla_breaches_review)
    assert.equal(s.critical_threats, dash.overview.urgent_issues)
    assert.equal(s.most_urgent, posture.act_now)
    assert.equal(s.posture.score, posture.overall_score)
    assert.equal(s.due_7d, (await w.json('/events?status=open&due=7d&page_size=1')).total)
    // by hand: P1 1, P2 1, P3 4, P4 2; late fixes: P1 and the three P3; one owned only through its advisory
    assert.deepEqual([s.by_tier['1'], s.by_tier['2'], s.by_tier['3'], s.by_tier['4']], [1, 1, 4, 2])
    assert.deepEqual([s.fixes_past_sla, s.fixes_past_sla_unassigned, s.reviews_past_sla], [4, 2, 1])
    assert.deepEqual([s.critical_threats, s.most_urgent], [2, 1])
  } finally { w.t.close() }
})

// The urgent change window is for attacked flaws (P2) on devices reachable from the internet. Counted directly: most
// urgent less every P1 lost them when a P1 sat on a retired device (the Alerts cards count it, the posture card does not).
test('urgent on the internet counts P2s on internet-facing devices in service, whatever the P1s', async () => {
  const w = await seedReportWorld()
  try {
    const { seedAsset, seedEvent } = await import('../db/testing/seed')
    const old = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'old-01', isInternetFacing: true, lifecycle: 'retired' } as never)
    await seedEvent(w.t.db, { assetId: old, eventType: 'cti_match', severity: 'high', details: { match_kind: 'ioc' } } as never)
    await seedEvent(w.t.db, { assetId: old, eventType: 'cve_detected', severity: 'high', details: { shape: 'package', package_name: 'x', kev: true, kev_count: 1 } } as never)
    await seedEvent(w.t.db, { assetId: w.srv, eventType: 'cve_detected', severity: 'high', details: { shape: 'package', package_name: 'zlib', kev: true, kev_count: 1 } } as never)
    const s = await reportState(w.t.db, w.tenantId)
    assert.equal(s.urgent_internet, 1)
    assert.equal(s.most_urgent - s.by_tier['1'], 0)          // the old subtraction lost it
  } finally { w.t.close() }
})

test('report state of every organisation counts the other organisation too', async () => {
  const w = await seedReportWorld()
  try {
    const all = await reportState(w.t.db, undefined)
    assert.equal(all.by_tier['1'], 2)
    assert.equal(all.by_tier['1'], (await w.json('/events/stats/summary', w.saHeaders)).by_tier['1'])
  } finally { w.t.close() }
})
