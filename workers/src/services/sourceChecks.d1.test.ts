// Source checks, "Seen by" and the sources routes on D1 (services/sourceChecks.ts, services/assetSources.ts,
// routes/sources.ts). Expected values come from the Postgres SQL of 53e9740.
import test from 'node:test'
import assert from 'node:assert/strict'
import { and, eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedTenant, seedUser } from '../db/testing/seed'
import { agents, assetSources, assets, events, integrations, sourceRecords } from '../db/schema.d1'
import { recordSources, seenByOf, sourcesStatement } from './assetSources'
import { linkedRecords, listedOnly, sourceChips, sourceCheckSql, sourceSummary, syncRetiredAlerts } from './sourceChecks'
import { SOURCE_CHECKS } from '../lib/sourceChecks'
import { sql } from 'drizzle-orm'

const DAY = 86_400_000
const ago = (days: number) => new Date(Date.now() - DAY * days)
const json = async (r: Response) => (await r.json()) as any
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
// what other areas still log until they are ported

async function world() {
  const t = testDb()
  const env = testEnv(t, { REPORTS_BUCKET: { delete: async () => {} } as never })
  const tenantId = await seedTenant(t.db)
  const otherTenant = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const get = (path: string) => callApi(env, 'GET', path, { headers })
  return { t, env, tenantId, otherTenant, userId, headers, get }
}

type W = Awaited<ReturnType<typeof world>>

/** A register (snipeit, synced) listing devices that sit in each check, and a records nobody matched. */
async function seedChecks(w: W) {
  const d = w.t.db
  const t = w.tenantId
  const [reg] = await d.insert(integrations).values({ tenantId: t, kind: 'snipeit', name: 'Register', enabled: true, lastSyncOk: true, lastSyncAt: ago(0.1) }).returning()
  const [other] = await d.insert(integrations).values({ tenantId: t, kind: 'azure', name: 'Another', enabled: true }).returning()
  const rec = (assetId: string | null, ext: string, data: Record<string, unknown>, over: Partial<typeof sourceRecords.$inferInsert> = {}) =>
    d.insert(sourceRecords).values({ integrationId: reg!.integrationId, tenantId: t, externalId: ext, data, hash: ext, assetId, ...over })
  const confirmed = await seedAsset(d, { tenantId: t, hostname: 'confirmed', deviceType: 'server', lastScanned: ago(1), endpointInventory: { a: 1 } })
  await rec(confirmed, 'e1', { status: 'active', name: 'confirmed' })
  // listed by a tool as in use, nothing has seen it for 40 days (the 30-day line, by isoShift age) vs 20 days
  const stale = await seedAsset(d, { tenantId: t, hostname: 'stale', deviceType: 'server', lastScanned: ago(40), endpointInventory: { a: 1 } })
  await rec(stale, 'e2', { status: 'active', name: 'stale' })
  const fresh = await seedAsset(d, { tenantId: t, hostname: 'fresh', deviceType: 'server', lastScanned: ago(20), endpointInventory: { a: 1 } })
  await rec(fresh, 'e3', { status: 'active', name: 'fresh' })
  // a computer listed as in use, no agent inventory (seen only by a scan older than 30 days: also "not seen")
  const noAgent = await seedAsset(d, { tenantId: t, hostname: 'no-agent', deviceType: 'workstation', inventoryCollectedAt: null, lastScanned: ago(2) })
  await rec(noAgent, 'e4', { status: 'active', name: 'no-agent' })
  // seen, a computer, in no register while one is synced
  const unlisted = await seedAsset(d, { tenantId: t, hostname: 'unlisted', deviceType: 'workstation', lastScanned: ago(3) })
  // a tool lists it retired, seen 2 days ago
  const retiredByTool = await seedAsset(d, { tenantId: t, hostname: 'retired-by-tool', deviceType: 'server', lastScanned: ago(2), endpointInventory: { a: 1 } })
  await rec(retiredByTool, 'e5', { status: 'retired', name: 'retired-by-tool' })
  // marked retired in UMEagleEye, seen after that, within 7 days; and one seen 10 days ago (not recent)
  const markedSeen = await seedAsset(d, { tenantId: t, hostname: 'marked-seen', deviceType: 'server', lifecycle: 'retired', lifecycleAt: ago(5), lastScanned: ago(1), endpointInventory: { a: 1 } })
  const markedOld = await seedAsset(d, { tenantId: t, hostname: 'marked-old', deviceType: 'server', lifecycle: 'retired', lifecycleAt: ago(20), lastScanned: ago(10), endpointInventory: { a: 1 } })
  await seedAsset(d, { tenantId: w.otherTenant, hostname: 'foreign', deviceType: 'server', lastScanned: ago(1) })
  // records no sensor has seen: in use, stopped, a computer, one with no name (NULL last), one another tenant's
  await rec(null, 'l1', { status: 'active', name: 'Zeta Laptop', device_type: 'workstation', serial: 'SERIAL-9', owner: 'Ana' })
  await rec(null, 'l2', { status: 'inactive', name: 'old Printer', device_type: 'iot', asset_tag: 'TAG-7' })
  await rec(null, 'l3', { status: 'active', device_type: 'server' })
  const [azure] = [other!]
  await d.insert(sourceRecords).values({ integrationId: azure.integrationId, tenantId: t, externalId: 'a1', data: { status: 'active', name: 'azure vm', device_type: 'server' }, hash: 'a1' })
  return { reg: reg!, confirmed, stale, fresh, noAgent, unlisted, retiredByTool, markedSeen, markedOld }
}

const names = (body: any) => body.items.map((i: any) => i.hostname).sort()

test('source checks report stale sources by isoShift age', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const x = await seedChecks(w)
    const s = await sourceSummary(w.t.db, w.tenantId)
    assert.equal(typeof s.assets, 'number')
    assert.equal(s.integrations, 2)
    // in service: all but the two marked retired
    assert.equal(s.assets, 6)
    assert.equal(s.confirmed, 5, 'seen and listed: confirmed, stale, fresh, no-agent, retired-by-tool')
    assert.equal(s.confirmed_percent, 83.3)
    assert.deepEqual(s.checks, { not_seen: 1, not_in_register: 1, retired_active: 2, no_agent: 1 })
    assert.deepEqual(s.listed_only, { total: 4, not_seen: 3, no_agent: 3, in_inventory: 0 })
    for (const n of [s.listed_only.total, s.checks.not_seen, s.assets]) assert.equal(typeof n, 'number')

    // each check, over the Inventory filter (the same SQL as the counts)
    const list = async (check: string) => names(await json(await w.get(`/api/v1/assets?source_check=${check}&limit=50`)))
    assert.deepEqual(await list('not_seen'), ['stale'], 'listed in use, last seen 40 days ago; fresh (20 days) is not')
    assert.deepEqual(await list('no_agent'), ['no-agent'])
    assert.deepEqual(await list('not_in_register'), ['unlisted'])
    assert.deepEqual(await list('retired_active'), ['marked-seen', 'retired-by-tool'], 'out of service shows here; marked-old was last seen 10 days ago')
    assert.deepEqual(await list('confirmed'), ['confirmed', 'fresh', 'no-agent', 'retired-by-tool', 'stale'])
    for (const c of SOURCE_CHECKS) assert.ok(sourceCheckSql(c))

    // without any tool connected: the counts are zero
    const none = await sourceSummary(w.t.db, w.otherTenant)
    assert.equal(none.integrations, 0)
    assert.equal(none.listed_only.total, 0)
    // a superadmin's all-tenant view counts both tenants' tools
    assert.equal((await sourceSummary(w.t.db, undefined)).integrations, 2)
    assert.ok(x.reg)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('listed only: filters, mixed-case search, paging and NULL-last order', async () => {
  const w = await world()
  try {
    await seedChecks(w)
    const all = await listedOnly(w.t.db, w.tenantId, { page: 1, limit: 50 })
    assert.equal(all.total, 4)
    assert.equal(typeof all.total, 'number')
    // by tool name (Another, Register), then record name in byte order ('Z' before 'o') with the unnamed one last
    assert.deepEqual(all.items.map((i) => (i.data as { name?: string }).name ?? null), ['azure vm', 'Zeta Laptop', 'old Printer', null])
    assert.deepEqual(all.counts, { all: 4, in_use: 3, not_in_use: 1, computers: 3 })
    assert.equal(all.items[0]!.first_seen instanceof Date, true)
    assert.equal(all.items[0]!.asset_id, null)
    assert.deepEqual((await listedOnly(w.t.db, w.tenantId, { status: 'not_in_use', page: 1, limit: 50 })).items.map((i) => i.external_id), ['l2'])
    assert.deepEqual((await listedOnly(w.t.db, w.tenantId, { status: 'in_use', computers: true, page: 1, limit: 50 })).items.map((i) => i.external_id).sort(), ['a1', 'l1', 'l3'])
    // case-insensitive over name, serial, tag, owner and the whole record
    assert.deepEqual((await listedOnly(w.t.db, w.tenantId, { search: 'ZETA', page: 1, limit: 50 })).items.map((i) => i.external_id), ['l1'])
    assert.deepEqual((await listedOnly(w.t.db, w.tenantId, { search: 'serial-9', page: 1, limit: 50 })).items.map((i) => i.external_id), ['l1'])
    assert.deepEqual((await listedOnly(w.t.db, w.tenantId, { search: 'tag-7', page: 1, limit: 50 })).items.map((i) => i.external_id), ['l2'])
    assert.deepEqual((await listedOnly(w.t.db, w.tenantId, { search: 'ana', page: 1, limit: 50 })).items.map((i) => i.external_id), ['l1'])
    const page2 = await listedOnly(w.t.db, w.tenantId, { page: 2, limit: 3 })
    assert.equal(page2.items.length, 1)
    assert.equal(page2.total, 4)
  } finally { w.t.close() }
})

test('sources routes: summary, listed and one asset, with JSON types', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const x = await seedChecks(w)
    const sum = await json(await w.get('/api/v1/sources/summary'))
    assert.equal(sum.assets, 6)
    assert.equal(typeof sum.confirmed_percent, 'number')
    assert.equal(sum.listed_only.total, 4)
    const listed = await json(await w.get('/api/v1/sources/listed?search=zeta&limit=5'))
    assert.equal(listed.total, 1)
    assert.equal(listed.items[0].external_id, 'l1')
    assert.deepEqual(listed.items[0].data.name, 'Zeta Laptop')
    assert.match(listed.items[0].first_seen, ISO)
    assert.equal(listed.page, 1)
    assert.equal(listed.limit, 5)
    assert.equal((await json(await w.get('/api/v1/sources/listed?status=not_in_use'))).total, 1)
    const one = await json(await w.get(`/api/v1/sources/asset/${x.stale}`))
    assert.equal(one.sources.length, 1)
    assert.equal(one.sources[0].integration_name, 'Register')
    assert.equal(one.sources[0].kind, 'snipeit')
    assert.deepEqual(one.sources[0].data, { status: 'active', name: 'stale' })
    assert.match(one.sources[0].changed_at, ISO)
    assert.equal((await w.get(`/api/v1/sources/asset/${crypto.randomUUID()}`)).status, 404)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('linked records and chips work for more than 100 assets', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const [reg] = await d.insert(integrations).values({ tenantId: w.tenantId, kind: 'snipeit', name: 'Register' }).returning()
    const ids: string[] = []
    for (let i = 0; i < 150; i++) {
      const id = await seedAsset(d, { tenantId: w.tenantId, hostname: `h${i}` })
      ids.push(id)
      await d.insert(sourceRecords).values({ integrationId: reg!.integrationId, tenantId: w.tenantId, externalId: `x${i}`, data: { status: 'active', name: `n${i}` }, hash: `h${i}`, assetId: id })
    }
    const linked = await linkedRecords(d, ids)
    assert.equal(linked.size, 150)
    const first = linked.get(ids[0]!)![0]!
    assert.deepEqual([first.name, first.status, first.kind, first.changedAt instanceof Date], ['n0', 'active', 'snipeit', true])
    assert.equal((await sourceChips(d, ids)).get(ids[149]!)![0]!.name, 'Register')
    assert.equal((await linkedRecords(d, [])).size, 0)
  } finally { w.t.close() }
})

test('Retired but active alerts open, update and resolve', async () => {
  const w = await world()
  try {
    const x = await seedChecks(w)
    const d = w.t.db
    const first = await syncRetiredAlerts(d, w.tenantId)
    assert.deepEqual(first, { opened: 2, updated: 0, resolved: 0, suppressed: 0 })
    const alerts = await d.select().from(events).where(eq(events.eventType, 'retired_active'))
    assert.deepEqual(alerts.map((a) => a.assetId).sort(), [x.markedSeen, x.retiredByTool].sort())
    assert.equal(alerts[0]!.severity, 'high')
    assert.equal(alerts[0]!.status, 'open')
    const second = await syncRetiredAlerts(d, w.tenantId)
    assert.deepEqual(second, { opened: 0, updated: 2, resolved: 0, suppressed: 0 })
    // the tool lists it in use again, and the other asset goes back in use: both close
    await d.update(sourceRecords).set({ data: { status: 'active', name: 'retired-by-tool' } }).where(eq(sourceRecords.externalId, 'e5'))
    await d.update(assets).set({ lifecycle: 'in_use' }).where(eq(assets.assetId, x.markedSeen))
    const third = await syncRetiredAlerts(d, w.tenantId)
    assert.equal(third.resolved, 2)
    assert.deepEqual((await d.select().from(events).where(eq(events.eventType, 'retired_active'))).map((e) => e.status), ['resolved', 'resolved'])
  } finally { w.t.close() }
})

test('"Seen by": sensors first, names from agents and tools, 150 assets, and the upsert moves last_seen at most hourly', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const t = w.tenantId
    const a = await seedAsset(d, { tenantId: t, hostname: 'a' })
    const [agent] = await d.insert(agents).values({ tenantId: t, name: 'agent-one', apiKeyHash: 'k' }).returning()
    const [tool] = await d.insert(integrations).values({ tenantId: t, kind: 'snipeit', name: 'Register' }).returning()
    const t0 = new Date('2026-12-01T10:00:00.000Z')
    await d.insert(assetSources).values([
      { assetId: a, tenantId: t, sourceKind: 'integration', sourceRef: tool!.integrationId, firstSeen: t0, lastSeen: new Date('2026-12-05T00:00:00.000Z') },
      { assetId: a, tenantId: t, sourceKind: 'agent', sourceRef: agent!.agentId, firstSeen: t0, lastSeen: new Date('2026-12-02T00:00:00.000Z') },
      { assetId: a, tenantId: t, sourceKind: 'manual', sourceRef: '', firstSeen: t0, lastSeen: new Date('2026-12-06T00:00:00.000Z') },
      { assetId: a, tenantId: t, sourceKind: 'passive', sourceRef: '', firstSeen: t0, lastSeen: new Date('2026-12-03T00:00:00.000Z') },
    ])
    const seen = (await seenByOf(d, [a])).get(a)!
    assert.deepEqual(seen.map((s) => [s.kind, s.name]), [['passive', null], ['agent', 'agent-one'], ['manual', null], ['integration', 'Register']])
    assert.match(seen[0]!.firstSeen, ISO)
    assert.equal((await seenByOf(d, [])).size, 0)
    // 150 assets in one call
    const ids: string[] = []
    for (let i = 0; i < 150; i++) ids.push(await seedAsset(d, { tenantId: t, hostname: `s${i}` }))
    await recordSources(d, ids.map((assetId) => ({ assetId, tenantId: t, kind: 'agent' as const, ref: agent!.agentId, at: t0 })))
    assert.equal((await seenByOf(d, ids)).size, 150)

    // the upsert: one row per (asset, kind, ref); ref null is ''; last_seen moves only when the stored one is over an hour old
    const b = ids[0]!
    const rowOf = async () => (await d.select().from(assetSources).where(and(eq(assetSources.assetId, b), eq(assetSources.sourceKind, 'agent'))))[0]!
    assert.equal((await rowOf()).lastSeen.toISOString(), t0.toISOString())
    await recordSources(d, [{ assetId: b, tenantId: t, kind: 'agent', ref: agent!.agentId, at: new Date(t0.getTime() + 30 * 60_000) }])
    assert.equal((await rowOf()).lastSeen.toISOString(), t0.toISOString(), '30 minutes later: nothing is written')
    await recordSources(d, [
      { assetId: b, tenantId: t, kind: 'agent', ref: agent!.agentId, at: new Date(t0.getTime() + 2 * 3_600_000) },
      { assetId: b, tenantId: t, kind: 'agent', ref: agent!.agentId, at: new Date(t0.getTime() + 3 * 3_600_000) },
    ])
    const moved = await rowOf()
    assert.equal(moved.lastSeen.toISOString(), new Date(t0.getTime() + 3 * 3_600_000).toISOString(), 'two hours on, the newest of the duplicates is written')
    assert.equal(moved.firstSeen.toISOString(), t0.toISOString(), 'first_seen stays')
    await recordSources(d, [{ assetId: b, tenantId: t, kind: 'manual', at: t0 }])
    assert.equal((await d.select().from(assetSources).where(and(eq(assetSources.assetId, b), eq(assetSources.sourceKind, 'manual'))))[0]!.sourceRef, '')
    assert.equal(sourcesStatement(d, []), null)
    // as a batch statement, for the agent heartbeat
    await d.batch([sourcesStatement(d, [{ assetId: b, tenantId: t, kind: 'passive', at: t0 }])!])
    assert.equal((await d.select().from(assetSources).where(and(eq(assetSources.assetId, b), eq(assetSources.sourceKind, 'passive')))).length, 1)
    assert.equal((await d.select({ n: sql<number>`count(*)` }).from(assetSources))[0]!.n, 4 + 150 + 2)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('listed only: a long search term with _ and % is a literal and stays fast over wide records', async () => {
  const w = await world()
  try {
    await seedChecks(w)
    const [reg] = await w.t.db.select().from(integrations).where(eq(integrations.name, 'Register'))
    const pad = 'x'.repeat(4000)
    for (let i = 0; i < 300; i++) {
      await w.t.db.insert(sourceRecords).values({ integrationId: reg!.integrationId, tenantId: w.tenantId, externalId: `w${i}`, data: { status: 'active', name: `wide ${i}`, pad }, hash: `w${i}` })
    }
    const term = 'ab_cd%ef_gh%ij_kl%mn_op%qr_st%uv_wx%yz_01%23_45%67_89'   // 54 bytes
    const t0 = Date.now()
    const none = await listedOnly(w.t.db, w.tenantId, { search: term, page: 1, limit: 50 })
    const ms = Date.now() - t0
    assert.equal(none.total, 0)
    assert.ok(ms < 1500, `took ${ms} ms`)
    // short term: _ and % stay wildcards (as ILIKE); over 50 bytes they are literal
    assert.ok((await listedOnly(w.t.db, w.tenantId, { search: 'wide_1', page: 1, limit: 50 })).total > 0)
    assert.ok((await listedOnly(w.t.db, w.tenantId, { search: 'wi%1', page: 1, limit: 50 })).total > 0)
    const longWild = 'wide_1' + 'x'.repeat(50)
    await w.t.db.insert(sourceRecords).values({ integrationId: reg!.integrationId, tenantId: w.tenantId, externalId: 'lit', data: { status: 'active', name: `a ${longWild} b` }, hash: 'lit' })
    await w.t.db.insert(sourceRecords).values({ integrationId: reg!.integrationId, tenantId: w.tenantId, externalId: 'lit2', data: { status: 'active', name: `a wide 1${'x'.repeat(50)} b` }, hash: 'lit2' })
    assert.deepEqual((await listedOnly(w.t.db, w.tenantId, { search: longWild, page: 1, limit: 50 })).items.map((i) => i.external_id), ['lit'])
  } finally { w.t.close() }
})

// Every check looks a device's records up by the (tenant_id, asset_id) index: a lookup on asset_id alone scans the
// whole table for each device, about 6 million rows on staging (2,737 records x 2,281 devices), and D1 refused
// the reports that ran it ("D1 DB is overloaded").
test('each source check finds a device\'s records through the index, not by scanning them all', () => {
  const t = testDb()
  try {
    for (const check of SOURCE_CHECKS) {
      const q = t.db.select({ n: sql<number>`count(*)` }).from(assets).where(sourceCheckSql(check)).toSQL()
      const plan = (t.raw.prepare(`EXPLAIN QUERY PLAN ${q.sql}`).all(...(q.params as never[])) as { detail: string }[]).map((r) => r.detail)
      const records = plan.filter((d) => /\bsr\b/.test(d))
      assert.ok(records.length > 0, `${check}: ${plan.join(' / ')}`)
      for (const d of records) assert.match(d, /USING (COVERING )?INDEX idx_source_records_asset/, `${check}: ${d}`)
    }
  } finally { t.close() }
})
