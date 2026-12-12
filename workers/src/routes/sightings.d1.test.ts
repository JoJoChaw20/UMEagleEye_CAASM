// The agent sightings routes (routes/sightings.ts) on D1, with lib/sightings.ts and services/threatIntel.ts matchableSql
// behind them. Expected values come from the Postgres SQL of 27cd9d1 (::uuid / ::text / ::float casts, the URL-host
// regexp, the (last_seen, indicator_id) cursor, the CTE writes).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { agents, auditLogs, ctiIndicators, eventCtiIndicators, events, tiEvents } from '../db/schema.d1'
import { encodeCursor } from '../lib/sightings'

const DAY = 86_400_000
const json = async (r: Response) => (await r.json()) as any
const KEY = 'agent-key-for-the-test'

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'pc-01', ipAddress: '10.0.0.5' })
  const hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(KEY)))).map((b) => b.toString(16).padStart(2, '0')).join('')
  const [agent] = await t.db.insert(agents).values({ tenantId, name: 'pc-01', apiKeyHash: hash, hostAssetId: assetId }).returning()
  const h = { Authorization: `Bearer ${KEY}`, 'X-Agent-ID': agent!.agentId }
  const get = (q = '') => callApi(env, 'GET', `/api/v1/sightings/indicators${q}`, { headers: h })
  const post = (hits: unknown[], headers: Record<string, string> = h) => callApi(env, 'POST', '/api/v1/sightings', { headers, body: { hits } })
  return { t, env, tenantId, assetId, agent: agent!, h, get, post }
}
type W = Awaited<ReturnType<typeof world>>
const feed = (w: W, indicatorType: 'ip' | 'domain' | 'url' | 'hash', value: string, over: Partial<typeof ctiIndicators.$inferInsert> = {}) =>
  w.t.db.insert(ctiIndicators).values({ source: 'ThreatFox', indicatorType, value, confidenceScore: '0.90', lastSeen: new Date(), ...over }).returning().then((r) => r[0]!)
// Seeds many feed rows with one statement outside the D1 limits (the test's own setup, not the code under test).
function bulk(w: W, rows: { value: string; seen: Date }[]) {
  w.t.raw.prepare(`INSERT INTO cti_indicators (source, indicator_type, value, confidence_score, last_seen)
    SELECT 'ThreatFox', 'ip', json_extract(j.value, '$.value'), 0.9, json_extract(j.value, '$.seen') FROM json_each(?) j`)
    .run(JSON.stringify(rows.map((r) => ({ value: r.value, seen: r.seen.toISOString() }))))
}
const hit = (type: string, value: string, via = type === 'hash' ? 'process' : 'connection', extra: Record<string, unknown> = {}) => ({ type, value, via, count: 3, ...extra })

test('sightings counts are numbers in the JSON where the code converts them', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const bad = await feed(w, 'ip', '45.9.9.9', { confidenceScore: '0.60' })               // 60%: a likely one
    await feed(w, 'domain', 'evil.example', { confidenceScore: '0.90' })
    const res = await w.post([hit('ip', '45.9.9.9'), hit('domain', 'sub.evil.example', 'dns'), hit('ip', '45.8.8.8'), { type: 'ip', value: 'zzz', via: 'dns' }])
    assert.equal(res.status, 200)
    const body = await json(res)
    assert.deepEqual(body, { accepted: 2, dropped: 1, rejected: 1, created: 2, updated: 0, reopened: 0 })
    for (const k of ['accepted', 'dropped', 'rejected', 'created', 'updated', 'reopened']) assert.equal(typeof body[k], 'number', k)
    const evs = await d.select().from(events).where(eq(events.assetId, w.assetId))
    const byVal = Object.fromEntries(evs.map((e) => [(e.details as any).indicator_value, e]))
    assert.equal(evs.length, 2)
    // the confidence reaches the severity as a number: 60% is a level below 90%
    assert.deepEqual([byVal['45.9.9.9']!.severity, byVal['evil.example']!.severity], ['high', 'critical'])
    assert.equal((byVal['45.9.9.9']!.details as any).match_kind, 'sighting')
    assert.equal(typeof (byVal['45.9.9.9']!.details as any).count, 'number')
    const links = await d.select().from(eventCtiIndicators)
    assert.equal(links.length, 2)
    assert.ok(links.some((l) => l.indicatorId === bad.indicatorId))
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('a second upload updates the same alerts, and a resolved one reopens with an audit row', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    await feed(w, 'ip', '45.9.9.9')
    await feed(w, 'url', 'http://user:pw@45.7.7.7:8080/x.exe')                                // a URL on an address: matched by its host
    await feed(w, 'url', 'http://named.example/45.6.6.6')                                       // a named host: not an address match
    await feed(w, 'hash', 'd41d8cd98f00b204e9800998ecf8427e'.toUpperCase())                      // stored in capitals
    const first = await json(await w.post([hit('ip', '45.9.9.9'), hit('ip', '45.7.7.7'), hit('ip', '45.6.6.6'), hit('hash', 'd41d8cd98f00b204e9800998ecf8427e')]))
    assert.deepEqual([first.accepted, first.dropped, first.created, first.updated], [3, 1, 3, 0])
    const again = await json(await w.post([hit('ip', '45.9.9.9')]))
    assert.deepEqual([again.created, again.updated, again.reopened], [0, 1, 0])
    const [alert] = await d.select().from(events).where(eq(events.assetId, w.assetId)).limit(1)
    await d.update(events).set({ status: 'resolved', resolvedAt: new Date() }).where(eq(events.eventId, alert!.eventId))
    const reopened = await json(await w.post(Array.from({ length: 1 }, () => hit('ip', (alert!.details as any).indicator_value, 'connection'))))
    assert.deepEqual([reopened.created, reopened.updated, reopened.reopened], [0, 1, 1])
    const [after] = await d.select().from(events).where(eq(events.eventId, alert!.eventId))
    assert.deepEqual([after!.status, after!.resolvedAt], ['open', null])
    const audits = (await d.select().from(auditLogs)).filter((a) => a.actionType === 'alert_auto')
    assert.equal(audits.length, 1)
    assert.equal(audits[0]!.targetEntity, alert!.eventId)
    assert.deepEqual(audits[0]!.previousState, { status: 'resolved' })
    assert.equal(audits[0]!.tenantId, w.tenantId)
    // bad agent, no uploads
    assert.equal((await w.post([hit('ip', '45.9.9.9')], { Authorization: 'Bearer nope', 'X-Agent-ID': w.agent.agentId })).status, 401)
    assert.deepEqual(await json(await w.post([])), { accepted: 0, dropped: 0, rejected: 0, created: 0, updated: 0, reopened: 0 })
    assert.equal((await w.post([hit('ip', '45.1.2.3')])).status, 200)
    await d.update(agents).set({ hostAssetId: null }).where(eq(agents.agentId, w.agent.agentId))
    assert.equal((await w.post([hit('ip', '45.9.9.9')])).status, 409)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('an upload of 200 listed addresses costs a handful of statements, five uploads make 1,000 alerts', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const values = Array.from({ length: 1000 }, (_, i) => `45.${i >> 8}.${i & 255}.7`)
    bulk(w, values.map((v) => ({ value: v, seen: new Date() })))
    for (let n = 0; n < 5; n++) {
      const before = w.t.stats.statements
      const out = await json(await w.post(values.slice(n * 200, n * 200 + 200).map((v) => hit('ip', v))))
      assert.deepEqual([out.accepted, out.created], [200, 200])
      assert.ok(w.t.stats.statements - before < 40, `${w.t.stats.statements - before} statements`)
    }
    assert.equal((await w.t.db.select().from(events).where(eq(events.assetId, w.assetId))).length, 1000)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('the agent list pages by (last_seen, id) with an ISO cursor and still reads a Postgres-printed one; the event list holds published values', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const base = Date.now() - 2 * DAY
    bulk(w, Array.from({ length: 250 }, (_, i) => ({ value: `45.3.${i >> 8}.${i & 255}`, seen: new Date(base + Math.floor(i / 5) * 1000) })))
    await d.insert(ctiIndicators).values([
      { source: 'ThreatFox', indicatorType: 'ip', value: '45.4.0.1', warning: 'cdn', lastSeen: new Date() },                                // on a warninglist
      { source: 'ThreatFox', indicatorType: 'ip', value: '45.4.0.2', toIds: false, lastSeen: new Date() },                                  // not for IDS
      { source: 'ThreatFox', indicatorType: 'ip', value: '45.4.0.3', lastSeen: new Date(Date.now() - 400 * DAY) },                           // stale
      { source: 'ThreatFox', indicatorType: 'email', value: 'a@b.example', lastSeen: new Date() },                                          // not a type agents read
    ])
    const p1 = await json(await w.get('?limit=100'))
    assert.deepEqual([p1.items.length, p1.done, typeof p1.next], [100, false, 'string'])
    const p2 = await json(await w.get(`?limit=100&after=${encodeURIComponent(p1.next)}`))
    const p3 = await json(await w.get(`?limit=100&after=${encodeURIComponent(p2.next)}`))
    assert.deepEqual([p2.items.length, p3.items.length, p3.done], [100, 50, true])
    const seen = [...p1.items, ...p2.items, ...p3.items].map((i: any) => i.v)
    assert.equal(new Set(seen).size, 250, 'no value twice, none missing')
    assert.ok(!seen.includes('45.4.0.1') && !seen.includes('45.4.0.2') && !seen.includes('45.4.0.3'))
    assert.ok(p1.rules)
    // the cursor an agent kept from the Postgres days: the text a timestamptz prints in GMT
    const lastValue = p1.items[99].v
    const [lastRow] = await d.select().from(ctiIndicators).where(eq(ctiIndicators.value, lastValue))
    const pg = lastRow!.lastSeen.toISOString().replace('T', ' ').replace('Z', '+00')
    const old = await json(await w.get(`?limit=100&after=${encodeURIComponent(encodeCursor(pg, lastRow!.indicatorId))}`))
    assert.deepEqual(old.items.map((i: any) => i.value), p2.items.map((i: any) => i.value))
    assert.equal((await w.get('?after=garbage')).status, 400)
    assert.equal((await callApi(w.env, 'GET', '/api/v1/sightings/indicators', { headers: { Authorization: 'Bearer x', 'X-Agent-ID': w.agent.agentId } })).status, 401)

    // the event part: values of published events visible to this tenant
    const ev = (await d.insert(tiEvents).values({ tenantId: w.tenantId, title: 'Mine', status: 'published', distribution: 'organisation' }).returning())[0]!
    const draft = (await d.insert(tiEvents).values({ tenantId: w.tenantId, title: 'Draft' }).returning())[0]!
    await d.insert(ctiIndicators).values([
      { source: 'Event: Mine', indicatorType: 'domain', value: 'mine.example', tiEventId: ev.tiEventId, tenantId: w.tenantId },
      { source: 'Event: Draft', indicatorType: 'domain', value: 'draft.example', tiEventId: draft.tiEventId, tenantId: w.tenantId },
    ])
    const evs = await json(await w.get('?part=events'))
        const text = JSON.stringify(evs.items)
    assert.ok(text.includes('mine.example') && !text.includes('draft.example'))
    assert.equal(evs.truncated, false)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})
