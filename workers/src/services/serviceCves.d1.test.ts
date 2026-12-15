// runServiceCves (services/serviceCves.ts) on D1: NVD lookups cached in KV, KEV marking from cti_indicators and
// published platform ti_events, the SBOM overlap, and the alert lifecycle. Behaviour is that of 1d84635.
import test from 'node:test'
import assert from 'node:assert/strict'
import { and, eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { assets, ctiIndicators, dependencies, events, sboms, tiEvents } from '../db/schema.d1'
import { identifyServices } from '../lib/serviceIdentity'
import { packagesNamed, runServiceCves } from './serviceCves'

const PENDING_AREAS = [/NVD does not know/, /NVD lookup failed/]
const SSH = { port: 22, protocol: 'tcp', service: 'ssh', banner: 'SSH-2.0-OpenSSH_7.4' }
const NGINX = { port: 80, protocol: 'tcp', service: 'http', facts: { http: { server: 'nginx/1.20.0' } } }

function kv() {
  const m = new Map<string, string>()
  return Object.assign({
    get: async (k: string) => m.get(k) ?? null,
    put: async (k: string, v: string) => { m.set(k, v) },
  }, { m }) as unknown as KVNamespace & { m: Map<string, string> }
}
const cpeOf = (svc: unknown) => identifyServices([svc], undefined)[0]!.cpe!
const serviceAlerts = (t: ReturnType<typeof testDb>, assetId: string) =>
  t.db.select().from(events).where(and(eq(events.assetId, assetId), eq(events.eventType, 'vulnerable_service')))

test('runServiceCves raises, refreshes and closes alerts from cached NVD data, marking KEV and platform-exploited CVEs', async () => {
  const t = testDb()
  const errors = catchErrors()
  try {
    const tenantId = await seedTenant(t.db)
    const a = await seedAsset(t.db, { tenantId, hostname: 'h1', ipAddress: '10.0.0.1', isInternetFacing: false, osInfo: { services: [SSH, NGINX] } })
    const cache = kv()
    cache.m.set(`nvd:cpe:${cpeOf(SSH)}`, JSON.stringify([{ id: 'CVE-2099-0001', cvss: 5.0 }, { id: 'CVE-2099-0002', cvss: 9.8 }]))
    cache.m.set(`nvd:cpe:${cpeOf(NGINX)}`, JSON.stringify([{ id: 'CVE-2099-0003', cvss: 6.0 }]))
    // 0001 is on CISA KEV, 0003 is named by a published platform advisory; a draft advisory does not count
    await t.db.insert(ctiIndicators).values({ source: 'CISA KEV', indicatorType: 'cve', value: 'CVE-2099-0001', tiEventId: null })
    await t.db.insert(tiEvents).values({ title: 'Platform', status: 'published', distribution: 'platform', exploitedCves: ['CVE-2099-0003'] })
    await t.db.insert(tiEvents).values({ title: 'Draft', status: 'draft', distribution: 'platform', exploitedCves: ['CVE-2099-0002'] })
    const t0 = new Date('2026-12-01T00:00:00.000Z')

    assert.deepEqual(await runServiceCves(t.db, cache, undefined, { type: 'service_cves', assetIds: [] }, t0),
      { devices: 0, created: 0, refreshed: 0, resolved: 0, nvdCalls: 0, failed: 0, deferred: [] })
    const r1 = await runServiceCves(t.db, cache, undefined, { type: 'service_cves', assetIds: [a, a] }, t0)
    assert.deepEqual(r1, { devices: 1, created: 2, refreshed: 0, resolved: 0, nvdCalls: 0, failed: 0, deferred: [] })
    const alerts = await serviceAlerts(t, a)
    assert.equal(alerts.length, 2)
    const ssh = alerts.find((x) => (x.details as any).port === 22)!
    const ngx = alerts.find((x) => (x.details as any).port === 80)!
    assert.equal((ssh.details as any).kev, true)
    assert.equal((ssh.details as any).kev_count, 1, 'only 0001 is exploited; the draft does not count for 0002')
    assert.equal((ssh.details as any).cves[0].id, 'CVE-2099-0001', 'exploited first')
    assert.equal((ngx.details as any).kev, true, 'a published platform event names CVE-2099-0003')
    assert.ok(['high', 'critical'].includes(ssh.severity))
    assert.equal(ssh.firstSeen.toISOString(), t0.toISOString())

    const t1 = new Date('2026-12-02T00:00:00.000Z')
    const r2 = await runServiceCves(t.db, cache, undefined, { type: 'service_cves', assetIds: [a] }, t1)
    assert.deepEqual([r2.created, r2.refreshed, r2.resolved], [0, 2, 0])
    assert.equal((await serviceAlerts(t, a)).find((x) => x.eventId === ssh.eventId)!.occurrences, 2)

    // nginx is gone from a checked port: closed; ssh stays
    await t.db.update(assets).set({ osInfo: { services: [SSH] } }).where(eq(assets.assetId, a))
    const r3 = await runServiceCves(t.db, cache, undefined, { type: 'service_cves', assetIds: [a], scannedPorts: [22, 80] }, new Date('2026-12-03T00:00:00.000Z'))
    assert.deepEqual([r3.created, r3.refreshed, r3.resolved], [0, 1, 1])
    const after = await serviceAlerts(t, a)
    assert.equal(after.find((x) => x.eventId === ngx.eventId)!.status, 'resolved')
    assert.equal(after.find((x) => x.eventId === ssh.eventId)!.status, 'open')

    // it comes back: reopened by the trigger
    await t.db.update(assets).set({ osInfo: { services: [SSH, NGINX] } }).where(eq(assets.assetId, a))
    await runServiceCves(t.db, cache, undefined, { type: 'service_cves', assetIds: [a] }, new Date('2026-12-04T00:00:00.000Z'))
    const back = (await serviceAlerts(t, a)).find((x) => x.eventId === ngx.eventId)!
    assert.equal(back.status, 'open')
    assert.equal(back.reopenCount, 1)
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { errors.restore(); t.close() }
})

test('a product the SBOM lists is left to the SBOM scan; the rest is flagged outside_sbom', async () => {
  const t = testDb()
  const errors = catchErrors()
  try {
    const tenantId = await seedTenant(t.db)
    const a = await seedAsset(t.db, { tenantId, hostname: 'h2', ipAddress: '10.0.0.2', osInfo: { services: [SSH, NGINX] } })
    const [sb] = await t.db.insert(sboms).values({ assetId: a }).returning()
    await t.db.insert(dependencies).values([
      { assetId: a, sbomId: sb!.sbomId, name: 'openssh-server', version: '1:7.4p1-1' },
      { assetId: a, sbomId: sb!.sbomId, name: 'libc6', version: '2.31' },
    ])
    const cache = kv()
    cache.m.set(`nvd:cpe:${cpeOf(NGINX)}`, JSON.stringify([{ id: 'CVE-2099-0100', cvss: 7.5 }]))
    // no cache entry for SSH: it must not be asked for at all (covered by the SBOM)
    const r = await runServiceCves(t.db, cache, undefined, { type: 'service_cves', assetIds: [a] })
    assert.deepEqual(r, { devices: 1, created: 1, refreshed: 0, resolved: 0, nvdCalls: 0, failed: 0, deferred: [] })
    const [only] = await serviceAlerts(t, a)
    assert.equal((only!.details as any).port, 80)
    assert.equal((only!.details as any).outside_sbom, true)
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { errors.restore(); t.close() }
})

test('NVD is asked for at most 10 product versions per job; the rest are deferred; a 404 is cached as no CVEs', async () => {
  const t = testDb()
  const errors = catchErrors()
  const realFetch = globalThis.fetch
  const urls: string[] = []
  globalThis.fetch = (async (u: string) => { urls.push(String(u)); return new Response('{}', { status: 404 }) }) as typeof fetch
  try {
    const tenantId = await seedTenant(t.db)
    const ids: string[] = []
    for (let i = 0; i < 12; i++) {
      const svc = { port: 80, protocol: 'tcp', service: 'http', facts: { http: { server: `nginx/1.${i}.0` } } }
      ids.push(await seedAsset(t.db, { tenantId, hostname: `n${i}`, ipAddress: `10.3.0.${i + 1}`, osInfo: { services: [svc] } }))
    }
    const cache = kv()
    const r = await runServiceCves(t.db, cache, 'nvd-key', { type: 'service_cves', assetIds: ids })
    assert.equal(r.nvdCalls, 10)
    assert.equal(urls.length, 10)
    assert.equal(r.deferred.length, 2)
    assert.equal(r.devices, 10)
    assert.equal(r.created, 0)
    assert.equal([...cache.m.keys()].filter((k) => k.startsWith('nvd:cpe:')).length, 10)
    // the deferred devices are picked up by the follow-up job, and the cached ones cost no calls
    const r2 = await runServiceCves(t.db, cache, 'nvd-key', { type: 'service_cves', assetIds: r.deferred })
    assert.equal(r2.nvdCalls, 2)
    assert.equal(r2.deferred.length, 0)
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { globalThis.fetch = realFetch; errors.restore(); t.close() }
})

test('a 500-asset job stays far under D1\'s 1000 queries per invocation and writes what the per-alert path wrote', async () => {
  const t = testDb()
  const errors = catchErrors()
  try {
    const tenantId = await seedTenant(t.db)
    const ids: string[] = []
    for (let i = 0; i < 500; i++) ids.push(await seedAsset(t.db, { tenantId, hostname: `s${i}`, ipAddress: `10.${Math.floor(i / 250)}.${i % 250}.1`, isInternetFacing: i % 2 === 0, osInfo: { services: [NGINX] } }))
    const cache = kv()
    cache.m.set(`nvd:cpe:${cpeOf(NGINX)}`, JSON.stringify([{ id: 'CVE-2099-0500', cvss: 7.5 }]))
    const t0 = new Date('2026-12-01T00:00:00.000Z')
    t.stats.statements = 0
    const r1 = await runServiceCves(t.db, cache, undefined, { type: 'service_cves', assetIds: ids }, t0)
    assert.deepEqual([r1.devices, r1.created, r1.refreshed, r1.resolved], [500, 500, 0, 0])
    assert.ok(t.stats.statements <= 200, `${t.stats.statements} statements executed`)
    const c = t.raw.prepare("SELECT count(*) n, count(DISTINCT asset_id) a, min(first_seen) f, sum(severity = 'critical') hi, sum(severity = 'high') h FROM events WHERE event_type = 'vulnerable_service'").get() as any
    assert.deepEqual([c.n, c.a, c.f], [500, 500, t0.toISOString()])
    assert.equal(c.hi + c.h, 500)
    assert.equal(c.hi, 250, 'an internet-facing host is one level higher')

    t.stats.statements = 0
    const r2 = await runServiceCves(t.db, cache, undefined, { type: 'service_cves', assetIds: ids }, new Date('2026-12-02T00:00:00.000Z'))
    assert.deepEqual([r2.created, r2.refreshed, r2.resolved], [0, 500, 0])
    assert.ok(t.stats.statements <= 200, `${t.stats.statements} statements executed on the second job`)
    const o = t.raw.prepare("SELECT min(occurrences) a, max(occurrences) b, min(last_seen) l FROM events WHERE event_type = 'vulnerable_service'").get() as any
    assert.deepEqual([o.a, o.b, o.l], [2, 2, '2026-12-02T00:00:00.000Z'])

    // the product is gone from every checked port: all closed with the planner's reason; then it returns and every one reopens
    for (const id of ids) await t.db.update(assets).set({ osInfo: { services: [] } }).where(eq(assets.assetId, id))
    t.stats.statements = 0
    const r3 = await runServiceCves(t.db, cache, undefined, { type: 'service_cves', assetIds: ids, scannedPorts: [80] }, new Date('2026-12-03T00:00:00.000Z'))
    assert.deepEqual([r3.refreshed, r3.resolved], [0, 500])
    assert.ok(t.stats.statements <= 200, `${t.stats.statements} statements executed on the closing job`)
    assert.equal((t.raw.prepare("SELECT count(*) n FROM events WHERE event_type = 'vulnerable_service' AND status = 'resolved' AND resolution_note IS NOT NULL").get() as any).n, 500)
    for (const id of ids) await t.db.update(assets).set({ osInfo: { services: [NGINX] } }).where(eq(assets.assetId, id))
    t.stats.statements = 0
    await runServiceCves(t.db, cache, undefined, { type: 'service_cves', assetIds: ids }, new Date('2026-12-04T00:00:00.000Z'))
    assert.ok(t.stats.statements <= 200, `${t.stats.statements} statements executed on the reopening job`)
    const b = t.raw.prepare("SELECT count(*) n, min(reopen_count) c, count(resolution_note) r FROM events WHERE event_type = 'vulnerable_service' AND status = 'open'").get() as any
    assert.deepEqual([b.n, b.c, b.r], [500, 1, 0], 'reopened by the trigger, note cleared')
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { errors.restore(); t.close() }
})

// D1 refuses a LIKE pattern over 50 bytes: one long product token made the service-CVE job's package look-up throw.
test('the SBOM package look-up finds a product token longer than D1\'s LIKE pattern limit, and short tokens keep LIKE', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const a = await seedAsset(t.db, { tenantId, hostname: 'h3' })
    const [sb] = await t.db.insert(sboms).values({ assetId: a }).returning()
    const long = 'superlongproductnamethatgoesonandonforsixtyfourcharactersintotal'       // 64 characters: '%...%' is 66 bytes
    await t.db.insert(dependencies).values([
      { assetId: a, sbomId: sb!.sbomId, name: `lib${long.toUpperCase()}-bin`, version: '1' },
      { assetId: a, sbomId: sb!.sbomId, name: 'openssh-server', version: '1:7.4p1-1' },
      { assetId: a, sbomId: sb!.sbomId, name: 'nginxXcore', version: '2' },
      { assetId: a, sbomId: sb!.sbomId, name: 'libc6', version: '2.31' },
    ])
    const names = async (list: string[]) => (await packagesNamed(t.db, [a], list)).map((r) => r.name).sort()
    assert.deepEqual(await names([long, 'openssh']), [`lib${long.toUpperCase()}-bin`, 'openssh-server'])
    assert.deepEqual(await names([long.slice(0, 63) + 'x']), [])
    assert.deepEqual(await names(['nginx_core']), ['nginxXcore'], 'a short token keeps LIKE, and its _ wildcard, as on Neon')
  } finally { t.close() }
})
