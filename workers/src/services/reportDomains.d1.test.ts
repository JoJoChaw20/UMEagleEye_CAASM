// services/reportDomains.ts: the SBOM and threat-intel parts of the reports equal their pages
// (docs/plans/2026-12-31-reports-split-design.md §6, §9.3).
import test from 'node:test'
import assert from 'node:assert/strict'
import { seedReportWorld } from '../db/testing/reportWorld'
import { sboms } from '../db/schema.d1'
import { LAST_INGEST_KEY } from './cti'
import { feedHealth, sbomSummary, threatIntelSummary } from './reportDomains'

test('SBOM summary equals the SBOM page sums', async () => {
  const w = await seedReportWorld()
  try {
    await w.t.db.insert(sboms).values({ assetId: w.srv, rawData: {} } as never)
    const s = await sbomSummary(w.t.db, w.tenantId)
    const page = await w.json('/sboms/computers')
    const total = (k: string) => page.items.reduce((n: number, c: any) => n + c.packages[k], 0)
    assert.deepEqual([s.exploited, s.overdue, s.vulnerable], [total('exploited'), total('overdue'), total('open')])
    assert.deepEqual(s.coverage, { checked: page.items.filter((c: any) => c.sbom).length, computers: page.items.length })
    assert.deepEqual([s.exploited, s.vulnerable, s.coverage.computers, s.coverage.checked], [1, 1, 2, 1])
    assert.deepEqual(s.top_upgrades, [{ package: 'openssl', fix_to: '3.0.13', computers: 1 }])
  } finally { w.t.close() }
})

test('threat-intel summary equals /cti/stats', async () => {
  const w = await seedReportWorld()
  try {
    await (w.env as any).KV_CACHE.put(LAST_INGEST_KEY, JSON.stringify({
      at: '2026-12-30T22:00:00.000Z', feeds: { ThreatFox: { ok: true, last_ok_at: '2026-12-30T22:00:00.000Z', count: 5 } },
    }))
    const kv = (w.env as any).KV_CACHE
    const s = await threatIntelSummary(w.t.db, kv, w.tenantId)
    const stats = await w.json('/cti/stats')
    assert.deepEqual([s.open, s.overdue, s.unassigned], [stats.matches.open, stats.matches.overdue, stats.matches.unassigned])
    assert.deepEqual([s.open, s.overdue, s.unassigned], [1, 1, 1])
    assert.deepEqual(s.feeds, stats.feeds.map((f: any) => ({ source: f.source, ok: f.ok, last_ok_at: f.last_ok_at })))
    assert.deepEqual(await feedHealth(kv), s.feeds)
    assert.equal(s.feeds.find(f => f.source === 'ThreatFox')!.ok, true)
  } finally { w.t.close() }
})
