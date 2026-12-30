// The advisories routes, advisory scope helpers and advisory generation on D1.
// Expected values come from the Postgres SQL of 1d84635 (ORDER BY created_at DESC, count(*)::int,
// the tenant subquery, UPDATE ... FROM, INSERT ... WHERE NOT EXISTS).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { advisories, agents, auditLogs, events } from '../db/schema.d1'
import { advisoryIdStartsWith, advisoryInTenant, advisoryScope, insertAdvisoryIfNoneSql, resolveAdvisoriesOfClosedEvents } from '../lib/advisoryScope'
import { advisoryView, type AdvisoryContent } from '../lib/advisoryContent'
import { deviceInfoForAssets, deviceInfoFor, generateAdvisory } from '../services/advisory'
import { row } from '../db/d1Sql'

const HOUR = 3_600_000
const iso = (ms: number) => new Date(Date.now() - ms)
const json = async (r: Response) => (await r.json()) as any

const CONTENT: AdvisoryContent = {
  summary: 'Close the port', why_now: null, verify: null, rollback: null, confidence: 'high', sources: [], basis: 'Rule-based (no AI)', version: 1,
  steps: [{ id: 's1', text: 'Block the port on the firewall', kind: 'manual', risk: 'low' }],
}

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saHeaders = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const outsider = await seedUser(t.db, { tenantId: other, role: 'tenant_superadmin', username: 'outsider' })
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'web-01', ipAddress: '10.0.0.5', deviceType: 'server' })
  const otherAsset = await seedAsset(t.db, { tenantId: other, hostname: 'other-01', ipAddress: '10.9.0.5', deviceType: 'network' })
  const call = (method: string, path: string, body?: unknown, h = headers) => callApi(env, method, `/api/v1/advisories${path}`, { headers: h, body })
  return { t, env, tenantId, other, userId, outsider, headers, saHeaders, assetId, otherAsset, call }
}

test("advisory scope hides other tenants' advisories", async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const mine = await seedEvent(d, { assetId: w.assetId, eventType: 'exposure', severity: 'high' })
    const theirs = await seedEvent(d, { assetId: w.otherAsset, eventType: 'exposure', severity: 'high' })
    const [a] = await d.insert(advisories).values({ eventId: mine, summary: 'mine', recommendedAction: 'r', createdAt: iso(2 * HOUR) }).returning()
    const [b] = await d.insert(advisories).values({ eventId: theirs, summary: 'theirs', recommendedAction: 'r', createdAt: iso(HOUR) }).returning()

    const list = await json(await w.call('GET', ''))
    assert.equal(list.total, 1)
    assert.deepEqual(list.items.map((i: any) => i.advisoryId), [a!.advisoryId])
    assert.equal(typeof list.total, 'number')

    // the platform superadmin sees both, newest first, and can narrow by tenant
    const all = await json(await w.call('GET', '', undefined, w.saHeaders))
    assert.equal(all.total, 2)
    assert.deepEqual(all.items.map((i: any) => i.advisoryId), [b!.advisoryId, a!.advisoryId])
    const narrowed = await json(await w.call('GET', `?tenant_id=${w.other}`, undefined, w.saHeaders))
    assert.deepEqual(narrowed.items.map((i: any) => i.advisoryId), [b!.advisoryId])

    // detail and status change answer 404 across tenants, not 403
    assert.equal((await w.call('GET', `/${b!.advisoryId}`)).status, 404)
    assert.equal((await w.call('PATCH', `/${b!.advisoryId}/status`, { status: 'resolved' })).status, 404)
    assert.equal((await w.call('GET', `/${a!.advisoryId}`)).status, 200)
    assert.equal((await w.call('GET', `/${b!.advisoryId}`, undefined, w.saHeaders)).status, 200)
    assert.equal((await w.call('GET', '/00000000-0000-4000-8000-000000000000')).status, 404)

    // the scope helper as a condition
    const scoped = (user: { role: string; tenantId?: string | null }, picked?: string) => {
      const cond = advisoryScope(d, user, picked)
      return cond ? d.select({ id: advisories.advisoryId }).from(advisories).where(cond) : d.select({ id: advisories.advisoryId }).from(advisories)
    }
    assert.deepEqual((await scoped({ role: 'tenant_superadmin', tenantId: w.tenantId })).map(r => r.id), [a!.advisoryId])
    assert.equal((await scoped({ role: 'superadmin' })).length, 2)
    assert.deepEqual((await scoped({ role: 'superadmin' }, w.other)).map(r => r.id), [b!.advisoryId])
    assert.deepEqual(await scoped({ role: 'tenant_superadmin', tenantId: null }), [], 'no tenant sees nothing')
    assert.deepEqual((await d.select({ id: advisories.advisoryId }).from(advisories).where(advisoryInTenant(d, w.other))).map(r => r.id), [b!.advisoryId])
    // prefix search by id is case sensitive hex
    const pre = a!.advisoryId.slice(0, 8)
    assert.deepEqual((await d.select({ id: advisories.advisoryId }).from(advisories).where(advisoryIdStartsWith(pre))).map(r => r.id), [a!.advisoryId])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('advisories list: status and assignee filters, paging, assignee name, automation label from the device', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const netAsset = await seedAsset(d, { tenantId: w.tenantId, hostname: 'sw-01', ipAddress: '10.0.0.8', deviceType: 'network' })
    const e1 = await seedEvent(d, { assetId: w.assetId, eventType: 'exposure', severity: 'high' })
    const e2 = await seedEvent(d, { assetId: netAsset, eventType: 'exposure', severity: 'high' })
    const e3 = await seedEvent(d, { assetId: w.assetId, eventType: 'port_opened', severity: 'low' })
    const [a1] = await d.insert(advisories).values({ eventId: e1, summary: 's1', recommendedAction: 'r', content: CONTENT, status: 'in_progress', assignedTo: w.userId, createdAt: iso(3 * HOUR) }).returning()
    const [a2] = await d.insert(advisories).values({ eventId: e2, summary: 's2', recommendedAction: 'r', content: CONTENT, createdAt: iso(2 * HOUR) }).returning()
    const [a3] = await d.insert(advisories).values({ eventId: e3, summary: 's3', recommendedAction: 'r', createdAt: iso(HOUR) }).returning()

    const ids = async (qs: string) => (await json(await w.call('GET', qs))).items.map((i: any) => i.advisoryId as string)
    assert.deepEqual(await ids(''), [a3!.advisoryId, a2!.advisoryId, a1!.advisoryId])
    assert.deepEqual(await ids('?status=in_progress'), [a1!.advisoryId])
    assert.deepEqual(await ids(`?assigned_to=${w.userId}`), [a1!.advisoryId])
    // none: unassigned and not resolved
    await d.update(advisories).set({ status: 'resolved' }).where(eq(advisories.advisoryId, a3!.advisoryId))
    assert.deepEqual(await ids('?assigned_to=none'), [a2!.advisoryId])
    await d.update(advisories).set({ status: 'open' }).where(eq(advisories.advisoryId, a3!.advisoryId))
    const page2 = await json(await w.call('GET', '?limit=2&page=2'))
    assert.equal(page2.total, 3)
    assert.deepEqual(page2.items.map((i: any) => i.advisoryId), [a1!.advisoryId])

    const list = await json(await w.call('GET', ''))
    const byId = new Map<string, any>(list.items.map((i: any) => [i.advisoryId, i]))
    assert.equal(byId.get(a1!.advisoryId).assignedToName, 'boss')
    assert.equal(byId.get(a3!.advisoryId).assignedToName, null)
    assert.equal('content' in byId.get(a1!.advisoryId), false, 'the list never carries content')
    // labels follow the device: the same content, a network device and a server
    const want = (info: Awaited<ReturnType<typeof deviceInfoFor>>) => advisoryView({ content: CONTENT }, info).automation?.label ?? null
    assert.equal(byId.get(a1!.advisoryId).automation_label, want(await deviceInfoFor(d, w.assetId)))
    assert.equal(byId.get(a2!.advisoryId).automation_label, want(await deviceInfoFor(d, netAsset)))
    assert.equal(byId.get(a3!.advisoryId).automation_label, null, 'no content, no label')

    const detail = await json(await w.call('GET', `/${a2!.advisoryId}`))
    assert.equal(detail.advisoryId, a2!.advisoryId)
    assert.ok(detail.content && Array.isArray(detail.content.steps))
    assert.equal(detail.automation?.label ?? null, want(await deviceInfoFor(d, netAsset)))
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('PATCH /:id/status changes status, resolved_at, assignee and writes an audit row', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const e = await seedEvent(d, { assetId: w.assetId, eventType: 'exposure', severity: 'high' })
    const [a] = await d.insert(advisories).values({ eventId: e, summary: 's', recommendedAction: 'r' }).returning()
    const id = a!.advisoryId

    const ack = await w.call('PATCH', `/${id}/status`, { status: 'acknowledged', assigned_to: w.userId })
    assert.equal(ack.status, 200)
    const ackBody = await json(ack)
    assert.equal(ackBody.status, 'acknowledged')
    assert.equal(ackBody.assignedTo, w.userId)
    assert.equal(ackBody.resolvedAt, null)

    // an assignee from another tenant is refused
    assert.equal((await w.call('PATCH', `/${id}/status`, { status: 'open', assigned_to: w.outsider })).status, 400)
    assert.equal((await d.select().from(advisories).where(eq(advisories.advisoryId, id)))[0]!.status, 'acknowledged')

    const done = await json(await w.call('PATCH', `/${id}/status`, { status: 'resolved', assigned_to: null }))
    assert.equal(done.status, 'resolved')
    assert.equal(done.assignedTo, null)
    assert.ok(done.resolvedAt, 'resolved_at set')
    assert.ok(!Number.isNaN(Date.parse(done.resolvedAt)))

    const logs = (await d.select().from(auditLogs).where(eq(auditLogs.targetEntity, id))).filter(l => l.actionType === 'advisory_status_update')
    assert.equal(logs.length, 2)
    assert.deepEqual(logs.map(l => l.newState).sort((x: any, y: any) => x.status.localeCompare(y.status)), [{ status: 'acknowledged' }, { status: 'resolved' }])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('resolveAdvisoriesOfClosedEvents and insertAdvisoryIfNoneSql: scope, count and one live advisory per alert', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const closed = await seedEvent(d, { assetId: w.assetId, status: 'resolved', resolvedAt: iso(HOUR) })
    const closedOther = await seedEvent(d, { assetId: w.otherAsset, status: 'false_positive', resolvedAt: iso(HOUR) })
    const live = await seedEvent(d, { assetId: w.assetId, status: 'open' })
    for (const eventId of [closed, closedOther, live]) await d.insert(advisories).values({ eventId, summary: 's', recommendedAction: 'r' })
    const fin = await seedEvent(d, { assetId: w.assetId, status: 'accepted_risk' })
    await d.insert(advisories).values({ eventId: fin, summary: 's', recommendedAction: 'r', status: 'resolved' }) // already resolved: untouched

    assert.equal(await resolveAdvisoriesOfClosedEvents(d, { eventIds: [] }), 0)
    assert.equal(await resolveAdvisoriesOfClosedEvents(d, { eventIds: [closed, live] }), 1)
    assert.equal(await resolveAdvisoriesOfClosedEvents(d, { tenantId: w.tenantId }), 0, 'already done for this tenant')
    assert.equal(await resolveAdvisoriesOfClosedEvents(d), 1, 'the other tenant swept')
    const stat = async (eventId: string) => (await d.select().from(advisories).where(eq(advisories.eventId, eventId)))[0]!
    assert.equal((await stat(closed)).status, 'resolved')
    assert.match(String((await stat(closed)).resolvedAt?.toISOString()), /^\d{4}-\d{2}-\d{2}T/)
    assert.equal((await stat(live)).status, 'open')
    assert.equal((await stat(live)).resolvedAt, null)

    // 150 alert ids in one call stay within the parameter limit
    const many = Array.from({ length: 150 }, (_, i) => `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`)
    assert.equal(await resolveAdvisoriesOfClosedEvents(d, { eventIds: many }), 0)

    // one live advisory per alert: the second insert yields no row
    const target = await seedEvent(d, { assetId: w.assetId, status: 'open' })
    const first = await row<{ advisory_id: string }>(d, insertAdvisoryIfNoneSql(target, 'sum', 'act', CONTENT))
    assert.ok(first?.advisory_id)
    assert.equal(await row(d, insertAdvisoryIfNoneSql(target, 'sum2', 'act2', null)), undefined)
    const stored = (await d.select().from(advisories).where(eq(advisories.eventId, target)))
    assert.equal(stored.length, 1)
    assert.deepEqual(stored[0]!.content, CONTENT)
    assert.equal(stored[0]!.status, 'open')
    // once resolved, a new one may be added; null content stays null
    await d.update(advisories).set({ status: 'resolved' }).where(eq(advisories.eventId, target))
    assert.ok((await row<{ advisory_id: string }>(d, insertAdvisoryIfNoneSql(target, 'again', 'act', null)))?.advisory_id)
    assert.equal((await d.select().from(advisories).where(eq(advisories.eventId, target))).filter(x => x.content === null).length, 1)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('deviceInfoForAssets: live host agent and network type; retired agents do not count; 150 ids', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    await d.insert(agents).values({ tenantId: w.tenantId, name: 'a1', apiKeyHash: 'x', hostAssetId: w.assetId, kind: 'host' })
    const retired = await seedAsset(d, { tenantId: w.tenantId, hostname: 'old', ipAddress: '10.0.0.30' })
    await d.insert(agents).values({ tenantId: w.tenantId, name: 'a2', apiKeyHash: 'x', hostAssetId: retired, kind: 'host', retiredAt: iso(HOUR) })
    assert.deepEqual((await deviceInfoForAssets(d, [])).size, 0)
    const m = await deviceInfoForAssets(d, [w.assetId, w.assetId, retired, w.otherAsset])
    assert.equal(m.size, 3)
    assert.equal(m.get(w.assetId)!.hasAgent, true)
    assert.equal(m.get(w.assetId)!.isNetworkDevice, false)
    assert.equal(m.get(retired)!.hasAgent, false)
    assert.equal(m.get(w.otherAsset)!.isNetworkDevice, true)
    const ids = [w.assetId, ...Array.from({ length: 149 }, (_, i) => `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`)]
    assert.equal((await deviceInfoForAssets(d, ids)).size, 150)
    assert.deepEqual(await deviceInfoFor(d, '00000000-0000-4000-8000-ffffffffffff'), { hasAgent: false, isNetworkDevice: false, remediationEnabled: false, capabilities: [] })
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('generateAdvisory writes one rule-based advisory when the AI is unavailable, refreshes it, and skips closed alerts', async () => {
  const w = await world()
  const errors = catchErrors()
  const realFetch = globalThis.fetch
  globalThis.fetch = (async () => { throw new Error('offline') }) as typeof fetch
  try {
    const d = w.t.db
    const e = await seedEvent(d, { assetId: w.assetId, eventType: 'new_device', severity: 'medium', details: {} })
    const made = await generateAdvisory(d, e, 'key', undefined)
    assert.ok(made)
    assert.equal(made!.eventType, 'new_device')
    assert.equal(made!.severity, 'medium')
    const rows1 = await d.select().from(advisories).where(eq(advisories.eventId, e))
    assert.equal(rows1.length, 1)
    assert.equal(rows1[0]!.status, 'open')
    assert.equal((rows1[0]!.content as AdvisoryContent).basis, 'Rule-based (no AI)')
    assert.equal(rows1[0]!.summary, made!.summary)

    // generating again refreshes the live advisory and keeps its id, status and created_at
    await d.update(advisories).set({ status: 'in_progress' }).where(eq(advisories.eventId, e))
    const again = await generateAdvisory(d, e, 'key', undefined)
    assert.equal(again!.advisoryId, made!.advisoryId)
    const rows2 = await d.select().from(advisories).where(eq(advisories.eventId, e))
    assert.equal(rows2.length, 1)
    assert.equal(rows2[0]!.status, 'in_progress')
    assert.equal(rows2[0]!.createdAt.toISOString(), rows1[0]!.createdAt.toISOString())

    const closed = await seedEvent(d, { assetId: w.assetId, eventType: 'new_device', status: 'resolved', resolvedAt: iso(HOUR) })
    assert.equal(await generateAdvisory(d, closed, 'key', undefined), null)
    assert.equal(await generateAdvisory(d, '00000000-0000-4000-8000-000000000000', 'key', undefined), null)
    assert.equal((await d.select().from(events).where(eq(events.eventId, closed))).length, 1)
    assert.deepEqual(errors.unexpected([/AI unavailable/]), [])
  } finally { globalThis.fetch = realFetch; errors.restore(); w.t.close() }
})
