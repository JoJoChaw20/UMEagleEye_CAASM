// The threat-intel event routes (routes/tiEvents.ts) on D1. Expected values come from the Postgres SQL of 27cd9d1
// (inArray, ORDER BY ... DESC NULLS FIRST, count(*)::int, the matching-alerts DISTINCT query, ON CONFLICT DO NOTHING
// RETURNING counts).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { auditLogs, ctiIndicators, eventCtiIndicators, events, tenants, tiEventAlertChoices, tiEvents } from '../db/schema.d1'

const DAY = 86_400_000
const ago = (days: number) => new Date(Date.now() - DAY * days)
const json = async (r: Response) => (await r.json()) as any

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const otherUser = await seedUser(t.db, { tenantId: other, role: 'tenant_superadmin', username: 'rival' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const otherHeaders = await authHeaders(env, { userId: otherUser, role: 'tenant_superadmin', tenantId: other, username: 'rival' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saHeaders = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const call = (method: string, path: string, body?: unknown, h = headers) => callApi(env, method, `/api/v1/cti/events${path}`, { headers: h, body })
  return { t, env, tenantId, other, userId, otherUser, headers, otherHeaders, saHeaders, call }
}
type W = Awaited<ReturnType<typeof world>>
const mk = async (w: W, over: Partial<typeof tiEvents.$inferInsert> = {}) =>
  (await w.t.db.insert(tiEvents).values({ tenantId: w.tenantId, title: 'Event', createdBy: w.userId, ...over }).returning())[0]!

test('threat-intel event list filters and sorts like Neon', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const old = await mk(w, { title: 'old draft', updatedAt: ago(5) })
    const fresh = await mk(w, { title: 'fresh draft', updatedAt: ago(1) })
    const pub = await mk(w, { title: 'own published', status: 'published', updatedAt: ago(3), publishedAt: ago(3) })
    const sharedPub = await mk(w, { tenantId: w.other, createdBy: w.otherUser, title: 'shared by rival', status: 'published', distribution: 'all_tenants', updatedAt: ago(2) })
    await mk(w, { tenantId: w.other, createdBy: w.otherUser, title: 'rival draft', status: 'draft', distribution: 'all_tenants' })              // not visible: a draft
    await mk(w, { tenantId: w.other, createdBy: w.otherUser, title: 'rival private', status: 'published', distribution: 'organisation' })     // not visible: not shared
    const platform = await mk(w, { tenantId: null, createdBy: null, title: 'platform notice', status: 'published', distribution: 'platform', updatedAt: ago(4) })
    await mk(w, { tenantId: null, createdBy: null, title: 'mycert advisory', status: 'published', distribution: 'platform', origin: 'mycert', externalId: 'MA-1' })   // its own tab
    await d.insert(ctiIndicators).values([
      { source: 'Event: x', indicatorType: 'ip', value: '45.1.1.1', tiEventId: fresh.tiEventId, tenantId: w.tenantId },
      { source: 'Event: x', indicatorType: 'cve', value: 'CVE-2026-1', tiEventId: fresh.tiEventId, tenantId: w.tenantId },
      { source: 'Event: x', indicatorType: 'cve', value: 'CVE-2026-2', tiEventId: fresh.tiEventId, tenantId: w.tenantId },
    ])
    const res = await w.call('GET', '')
    assert.equal(res.status, 200)
    const body = await json(res)
    // newest update first, then what is shared and published; counts are numbers
    assert.deepEqual(body.items.map((i: any) => i.event_id), [fresh.tiEventId, sharedPub.tiEventId, pub.tiEventId, platform.tiEventId, old.tiEventId])
    const f = body.items[0]
    assert.deepEqual([typeof f.attribute_count, f.attribute_count, typeof f.cve_count, f.cve_count, f.own, f.can_edit, f.author], ['number', 3, 'number', 2, true, true, 'boss'])
    const shared = body.items[1]
    assert.deepEqual([shared.own, shared.can_edit, shared.tenant_name === null, shared.attribute_count], [false, false, false, 0])
    assert.equal(body.items[3].tenant_name, null)
    assert.deepEqual([body.shared_event_alerts, body.can_set_shared_default], [false, true])
    assert.deepEqual((await json(await w.call('GET', '?status=draft'))).items.map((i: any) => i.event_id), [fresh.tiEventId, old.tiEventId])
    assert.deepEqual((await json(await w.call('GET', '?status=published'))).items.map((i: any) => i.event_id), [sharedPub.tiEventId, pub.tiEventId, platform.tiEventId])
    // a platform superadmin sees every event with no MyCERT one, and no tenant default
    const sa = await json(await w.call('GET', '', undefined, w.saHeaders))
    assert.equal(sa.items.length, 7)
    assert.deepEqual([sa.shared_event_alerts, sa.can_set_shared_default], [null, false])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('threat-intel events: create, read with matching alerts, edit, publish and unpublish, delete', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const asset = await seedAsset(d, { tenantId: w.tenantId, hostname: 'web-01', ipAddress: '45.7.7.7' })
    assert.equal((await w.call('POST', '', { title: 'x' })).status, 400)
    assert.equal((await w.call('POST', '', { title: 'Platform thing', distribution: 'platform' })).status, 403)
    const created = await w.call('POST', '', { title: 'Botnet wave', threat_level: 'high', tags: ['botnet'], malware_family: 'Emotet', attack_techniques: ['T1566', 'T9999999'] })
    assert.equal(created.status, 201)
    const ev = await json(created)
    assert.deepEqual([ev.status, ev.distribution, ev.threat_level, ev.tags, ev.own, ev.attribute_count], ['draft', 'organisation', 'high', ['botnet'], true, 0])
    assert.equal(ev.malware_family, 'Emotet')
    assert.deepEqual(ev.attack_techniques.map((t: any) => t.id), ['T1566'])
    const id = ev.event_id

    const add = await json(await w.call('POST', `/${id}/attributes`, { text: '45.7.7.7\nbad.example\nnot an ioc !!' }))
    assert.equal(add.added, 2)

    // a draft raises no alert; publishing matches the asset
    const pubRes = await w.call('POST', `/${id}/publish`)
    assert.equal(pubRes.status, 200)
    const published = await json(pubRes)
    assert.equal(published.status, 'published')
    assert.ok(published.published_at)
    assert.equal(published.alerts_updated, 1)
    assert.equal(published.alerts_change.opened, 1)
    assert.equal((await d.select().from(events).where(eq(events.assetId, asset))).length, 1)
    assert.equal((await json(await w.call('POST', `/${id}/publish`))).alerts_updated, 0, 'publishing twice changes nothing')

    const got = await json(await w.call('GET', `/${id}`))
    assert.deepEqual([got.attribute_count, typeof got.attribute_count, got.attributes.map((a: any) => a.type)], [2, 'number', ['domain', 'ip']])
    assert.equal(got.matching_alerts.length, 1)
    assert.deepEqual([got.matching_alerts[0].indicator_value, got.matching_alerts[0].asset_name, got.matching_alerts[0].asset_id], ['45.7.7.7', 'web-01', asset])
    assert.equal((await json(await w.call('GET', `/${id}`, undefined, w.otherHeaders))).detail, 'Event not found')
    assert.equal((await w.call('GET', '/not-a-uuid')).status, 404)

    // editing the title renames the attributes' source and refreshes alerts; sharing all tenants shows it to the rival
    const patched = await json(await w.call('PATCH', `/${id}`, { title: 'Botnet wave 2', distribution: 'all_tenants', description: null }))
    assert.deepEqual([patched.title, patched.distribution, patched.description], ['Botnet wave 2', 'all_tenants', null])
    const sources = (await d.select().from(ctiIndicators).where(eq(ctiIndicators.tiEventId, id))).map((a) => a.source)
    assert.deepEqual([...new Set(sources)], ['Event: Botnet wave 2'])
    assert.equal((await w.call('GET', `/${id}`, undefined, w.otherHeaders)).status, 200)
    assert.equal((await w.call('PATCH', `/${id}`, { title: 'hijack' }, w.otherHeaders)).status, 403)
    assert.equal((await w.call('PATCH', `/${id}`, { distribution: 'platform' })).status, 403)

    const un = await json(await w.call('POST', `/${id}/unpublish`))
    assert.equal(un.status, 'draft')
    assert.equal(un.alerts_change.resolved, 1)
    assert.equal((await w.call('POST', `/${id}/publish`, undefined, w.otherHeaders)).status, 404)   // a draft is not visible to it

    await w.call('POST', `/${id}/publish`)
    const del = await json(await w.call('DELETE', `/${id}`))
    assert.equal(del.deleted, true)
    assert.equal((await d.select().from(tiEvents).where(eq(tiEvents.tiEventId, id))).length, 0)
    assert.equal((await d.select().from(ctiIndicators).where(eq(ctiIndicators.tiEventId, id))).length, 0, 'attributes cascade')
    assert.equal((await w.call('DELETE', `/${id}`)).status, 404)
    const actions = (await d.select().from(auditLogs)).map((a) => a.actionType)
    for (const a of ['ti_event.create', 'ti_event.publish', 'ti_event.update', 'ti_event.unpublish', 'ti_event.delete', 'ti_event.attributes_add']) assert.ok(actions.includes(a), a)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('threat-intel attributes: a 2,000-value paste, duplicates, warninglist counts, edit and delete of one attribute', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const ev = await mk(w, { title: 'Big paste', status: 'published' })
    const id = ev.tiEventId
    await d.insert(ctiIndicators).values({ source: 'Event: Big paste', indicatorType: 'ip', value: '45.0.0.1', tiEventId: id, tenantId: w.tenantId })
    const lines = Array.from({ length: 2000 }, (_, i) => `45.${1 + (i >> 8)}.${i & 255}.9`)
    lines[0] = '45.0.0.1'                                                          // already there
    lines.push('github.com')                                                       // 2001: over the limit
    assert.equal((await w.call('POST', `/${id}/attributes`, { text: lines.join('\n') })).status, 400)
    lines.pop()
    lines[1] = 'github.com'                                                        // a warninglisted domain
    lines.push('http://x.example/a', 'ZZZ@@')
    lines.length = 2000
    const before = w.t.stats.statements
    const res = await w.call('POST', `/${id}/attributes`, { text: lines.join('\n'), to_ids: false, comment: 'bulk' })
    assert.equal(res.status, 201)
    const out = await json(res)
    assert.ok(w.t.stats.statements - before < 100, `${w.t.stats.statements - before} statements`)
    assert.deepEqual([out.added, out.already_present, out.on_warninglist, out.rejected_count, typeof out.added], [1999, 1, 1, 0, 'number'])
    assert.equal(out.added + out.already_present, 2000 - out.rejected_count)
    const rows = await d.select().from(ctiIndicators).where(eq(ctiIndicators.tiEventId, id))
    assert.equal(rows.length, 1 + out.added)
    const gh = rows.find((r) => r.value === 'github.com')!
    assert.deepEqual([gh.warning, gh.toIds, gh.comment, gh.source], ['well-known-domain', false, 'bulk', 'Event: Big paste'])
    const again = await json(await w.call('POST', `/${id}/attributes`, { text: '45.0.0.1\n45.1.2.9' }))
    assert.deepEqual([again.added, again.already_present, again.alerts_updated], [0, 2, 0])

    const one = rows.find((r) => r.value === '45.0.0.1')!
    const patched = await json(await w.call('PATCH', `/${id}/attributes/${one.indicatorId}`, { to_ids: false, comment: 'seen' }))
    assert.deepEqual([patched.to_ids, patched.comment, patched.attribute_id, typeof patched.alerts_updated], [false, 'seen', one.indicatorId, 'number'])
    assert.equal((await w.call('PATCH', `/${id}/attributes/00000000-0000-0000-0000-000000000000`, { to_ids: true })).status, 404)
    assert.equal((await w.call('PATCH', `/${id}/attributes/${one.indicatorId}`, { to_ids: true }, w.otherHeaders)).status, 404)
    const del = await json(await w.call('DELETE', `/${id}/attributes/${one.indicatorId}`))
    assert.equal(del.deleted, true)
    assert.equal((await w.call('DELETE', `/${id}/attributes/${one.indicatorId}`)).status, 404)
    assert.equal((await d.select().from(ctiIndicators).where(eq(ctiIndicators.tiEventId, id))).length, out.added)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('a rival tenant sets its own alert choice for a shared event, and the tenant default decides the rest', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const asset = await seedAsset(d, { tenantId: w.other, hostname: 'r-1', ipAddress: '45.5.5.5' })
    const ev = await mk(w, { title: 'Shared wave', status: 'published', distribution: 'all_tenants', publishedAt: new Date() })
    await d.insert(ctiIndicators).values({ source: 'Event: Shared wave', indicatorType: 'ip', value: '45.5.5.5', tiEventId: ev.tiEventId, tenantId: w.tenantId })
    // default off: no alert for the rival
    assert.equal((await json(await w.call('PUT', `/${ev.tiEventId}/alerts`, { alerts: null }, w.otherHeaders))).alerts_updated, 0)
    const on = await json(await w.call('PUT', `/${ev.tiEventId}/alerts`, { alerts: true }, w.otherHeaders))
    assert.equal(on.alerts_updated, 1)
    assert.equal((await d.select().from(events).where(eq(events.assetId, asset))).length, 1)
    assert.equal((await d.select().from(tiEventAlertChoices)).length, 1)
    const off = await json(await w.call('PUT', `/${ev.tiEventId}/alerts`, { alerts: false }, w.otherHeaders))
    assert.equal(off.alerts_updated, 1)
    assert.equal((await d.select().from(tiEventAlertChoices))[0]!.alerts, false)
    assert.equal((await json(await w.call('PUT', `/${ev.tiEventId}/alerts`, { alerts: null }, w.otherHeaders))).alerts_updated, 0)
    assert.equal((await d.select().from(tiEventAlertChoices)).length, 0)
    // the owner has no such choice
    assert.equal((await w.call('PUT', `/${ev.tiEventId}/alerts`, { alerts: true })).status, 400)
    assert.equal((await w.call('PUT', `/${ev.tiEventId}/alerts`, { alerts: 'yes' }, w.otherHeaders)).status, 400)
    // the tenant default on: the alert comes back with no choice
    await d.update(tenants).set({ sharedEventAlerts: true }).where(eq(tenants.tenantId, w.other))
    await json(await w.call('PUT', `/${ev.tiEventId}/alerts`, { alerts: null }, w.otherHeaders))
    assert.equal((await d.select().from(eventCtiIndicators)).length, 1)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('a MyCERT advisory\'s "On your devices" lists its R12 alerts too, like the advisory list counts them', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const ma = await mk(w, { tenantId: null, createdBy: null, title: 'MyCERT MA-1: JDK', status: 'published', distribution: 'platform', origin: 'mycert', externalId: 'MA-1' })
    const pc = await seedAsset(d, { tenantId: w.tenantId, hostname: 'pc-01' })
    const rivalPc = await seedAsset(d, { tenantId: w.other, hostname: 'rival-pc' })
    // a package alert linked through the advisory's CVE
    const [cve] = await d.insert(ctiIndicators).values({ source: 'MyCERT', indicatorType: 'cve', value: 'CVE-2026-9', tiEventId: ma.tiEventId }).returning()
    const pkg = await seedEvent(d, { assetId: pc, details: { package_name: 'jdk', cve_id: 'CVE-2026-9' } })
    await d.insert(eventCtiIndicators).values({ eventId: pkg, indicatorId: cve!.indicatorId })
    // R12: the installed program the advisory names; closed and other-tenant ones are left out
    const r12 = (assetId: string, status: 'open' | 'resolved' = 'open') => seedEvent(d, {
      assetId, status, eventType: 'cti_match', severity: 'medium',
      details: { rule: 'R12', match_kind: 'watchlist', observed: 'Java(TM) SE Development Kit 17.0.8', indicator_value: 'MA-1:jdk', ti_event_ids: [ma.tiEventId] },
    })
    const mine = await r12(pc)
    await r12(pc, 'resolved')
    await r12(rivalPc)
    const got = await json(await w.call('GET', `/${ma.tiEventId}`))
    const byId = new Map(got.matching_alerts.map((m: any) => [m.event_id, m]))
    assert.deepEqual([...byId.keys()].sort(), [pkg, mine].sort())
    const m = byId.get(mine) as any
    assert.deepEqual([m.event_type, m.rule, m.observed, m.cve_id, m.asset_name], ['cti_match', 'R12', 'Java(TM) SE Development Kit 17.0.8', null, 'pc-01'])
    assert.equal((byId.get(pkg) as any).cve_id, 'CVE-2026-9')
    // the same count the advisory list gives
    const list = await json(await callApi(w.env, 'GET', '/api/v1/cti/mycert', { headers: w.headers }))
    const row = (list.items ?? list.advisories ?? []).find((a: any) => a.id === 'MA-1')
    assert.deepEqual([row?.devices, row?.alerts], [1, got.matching_alerts.length])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})
