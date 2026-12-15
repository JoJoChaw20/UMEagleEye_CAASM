// services/retention.ts on D1. Postgres original (364f9c0): DELETE ... WHERE id IN (SELECT ... LIMIT n) RETURNING 1 with
// `now() - make_interval(days => n)`; the age is now isoShift('-n days') compared with ISO text.
import test from 'node:test'
import assert from 'node:assert/strict'
import { sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { agents, assetAddresses, assetDrift, assetIdentifiers, assetMerges, ctiIndicators, cveFindings, eventCtiIndicators, events, scanResults } from '../db/schema.d1'
import { drain, purgeOldData, purgeStaleCti } from './retention'

const DAY = 86_400_000
const MIN = 60_000
const ago = (ms: number) => new Date(Date.now() - ms)
const iso = (ms: number) => new Date(Date.now() - ms).toISOString()
const count = (t: ReturnType<typeof testDb>, table: string) => (t.raw.prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n

test('retention deletes rows older than the window and keeps the boundary row', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'a' })
    // closed events: 365 days window on updated_at; one minute either side of the boundary
    const old = await seedEvent(t.db, { assetId, status: 'resolved', updatedAt: ago(365 * DAY + MIN) } as never)
    const edge = await seedEvent(t.db, { assetId, status: 'resolved', updatedAt: ago(365 * DAY - MIN) } as never)
    const oldFp = await seedEvent(t.db, { assetId, status: 'false_positive', updatedAt: ago(400 * DAY) } as never)
    const oldOpen = await seedEvent(t.db, { assetId, status: 'open', updatedAt: ago(400 * DAY) } as never)
    const oldAccepted = await seedEvent(t.db, { assetId, status: 'accepted_risk', updatedAt: ago(400 * DAY) } as never)
    // fixed CVE findings (365 days on fixed_at)
    const fe = await seedEvent(t.db, { assetId, status: 'open' })
    const finding = (cve: string, fixedAt: Date | null) => t.db.insert(cveFindings).values({ eventId: fe, assetId, cveId: cve, packageName: 'p', severity: 'high', fixedAt } as never)
    await finding('CVE-1', ago(365 * DAY + MIN)); await finding('CVE-2', ago(365 * DAY - MIN)); await finding('CVE-3', null)
    // scan records (180 days on started_at; pending and running never touched)
    const scan = (status: string, startedAt: Date) => t.db.insert(scanResults).values({ tenantId, status, startedAt } as never)
    await scan('completed', ago(180 * DAY + MIN)); await scan('completed', ago(180 * DAY - MIN))
    await scan('pending', ago(300 * DAY)); await scan('running', ago(300 * DAY)); await scan('failed', ago(300 * DAY))
    // address history (365 days on ended_at; a current address has none)
    const addr = (ip: string, endedAt: Date | null) => t.db.insert(assetAddresses).values({ assetId, tenantId, ipAddress: ip, endedAt } as never)
    await addr('10.0.0.1', ago(365 * DAY + MIN)); await addr('10.0.0.2', ago(365 * DAY - MIN)); await addr('10.0.0.3', null)
    // identifiers: old and superseded by a newer one of the same kind goes; the newest of a kind stays however old
    const ident = (kind: string, value: string, lastSeen: Date) => t.db.insert(assetIdentifiers).values({ assetId, tenantId, kind, value, lastSeen } as never)
    await ident('mac', 'old-1', ago(365 * DAY + 2 * MIN)); await ident('mac', 'old-2', ago(365 * DAY + MIN));
    await ident('os', 'only-old', ago(500 * DAY)); await ident('mac', 'fresh', ago(DAY))
    // merge journals (30 days) and drift (365 days)
    const merge = (mergedAt: Date) => t.db.insert(assetMerges).values({ tenantId, survivorId: assetId, loserIds: [], journal: {}, mergedAt } as never)
    await merge(ago(30 * DAY + MIN)); await merge(ago(30 * DAY - MIN))
    const drift = (at: Date) => t.db.insert(assetDrift).values({ assetId, tenantId, field: 'f', source: 's', outcome: 'o', at } as never)
    await drift(ago(365 * DAY + MIN)); await drift(ago(365 * DAY - MIN))

    const res = await purgeOldData(t.db)
    assert.deepEqual(res, { cti: 0, events: 2, scans: 2, findings: 1, publicAddresses: 0, addresses: 1, identifiers: 2, merges: 1, drift: 1 })
    for (const k of Object.values(res)) assert.equal(typeof k, 'number')
    const left = (table: string, col: string) => (t.raw.prepare(`SELECT ${col} AS v FROM ${table}`).all() as { v: string }[]).map((r) => r.v)
    const eventIds = (t.raw.prepare('SELECT event_id FROM events').all() as { event_id: string }[]).map((r) => r.event_id)
    assert.equal(eventIds.includes(old), false)
    assert.equal(eventIds.includes(oldFp), false)
    for (const id of [edge, oldOpen, oldAccepted, fe]) assert.equal(eventIds.includes(id), true)
    assert.deepEqual(left('cve_findings', 'cve_id').sort(), ['CVE-2', 'CVE-3'])
    assert.deepEqual(left('scan_results', 'status').sort(), ['completed', 'pending', 'running'], 'the old failed one goes; waiting and running stay')
    assert.deepEqual(left('asset_addresses', 'ip_address').sort(), ['10.0.0.2', '10.0.0.3'])
    assert.equal(left('asset_identifiers', 'value').includes('only-old'), true, 'the newest identifier of a kind stays')
    assert.equal(left('asset_identifiers', 'value').includes('fresh'), true)
    assert.equal(left('asset_identifiers', 'value').includes('old-1'), false)
    assert.equal(count(t, 'asset_merges'), 1)
    assert.equal(count(t, 'asset_drift'), 1)
  } finally { t.close() }
})

test('retention drains more than one batch of closed events (5000 a batch)', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'a' })
    t.raw.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5001)
      INSERT INTO events (asset_id, event_type, severity, status, updated_at)
      SELECT '${assetId}', 'new_device', 'low', 'resolved', '${iso(400 * DAY)}' FROM n`)
    t.stats.statements = 0
    const res = await purgeOldData(t.db)
    assert.equal(res.events, 5001)
    assert.equal(count(t, 'events'), 0)
    assert.ok(t.stats.statements <= 30, `purge statements: ${t.stats.statements}`)
    // drain stops at a short batch and returns the total
    let calls = 0
    assert.equal(await drain(async () => (++calls === 1 ? 5000 : 7), t.db), 5007)
  } finally { t.close() }
})

test('purgeStaleCti deletes expired, warninglisted, retired-feed and unseen indicators unless an alert uses them', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'a' })
    const ind = async (value: string, over: Record<string, unknown>) => {
      const [r] = await t.db.insert(ctiIndicators).values({ source: 'ThreatFox', indicatorType: 'hash', value, lastSeen: ago(DAY), ...over } as never).returning({ id: ctiIndicators.indicatorId })
      return r!.id
    }
    await ind('keep-fresh-hash', {})
    await ind('gone-old-hash', { lastSeen: ago(91 * DAY) })
    await ind('keep-edge-hash', { lastSeen: ago(89 * DAY) })
    await ind('gone-warning', { warning: 'google' })
    await ind('gone-retired', { source: 'URLhaus' })
    await ind('gone-expired-ip', { indicatorType: 'ip', lastSeen: ago(31 * DAY) })
    await ind('keep-ip-29d', { indicatorType: 'ip', lastSeen: ago(29 * DAY) })
    await ind('gone-expired-domain', { indicatorType: 'domain', lastSeen: ago(91 * DAY) })
    const used = await ind('keep-used-by-alert', { lastSeen: ago(200 * DAY) })
    const ev = await seedEvent(t.db, { assetId, eventType: 'cti_match' })
    await t.db.insert(eventCtiIndicators).values({ eventId: ev, indicatorId: used } as never)
    assert.equal(await purgeStaleCti(t.db), 5)
    const names = (t.raw.prepare('SELECT value FROM cti_indicators').all() as { value: string }[]).map((r) => r.value).sort()
    assert.deepEqual(names, ['keep-edge-hash', 'keep-fresh-hash', 'keep-ip-29d', 'keep-used-by-alert'])
  } finally { t.close() }
})
