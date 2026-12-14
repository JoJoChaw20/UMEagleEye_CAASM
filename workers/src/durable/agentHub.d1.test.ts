// The AgentHub Durable Object (durable/agentHub.ts) on D1: its own env carries the D1 binding, and its flush writes
// the buffered last-seen times as ISO text. The Postgres code sent an uuid/timestamptz VALUES list.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedTenant } from '../db/testing/seed'
import { agents } from '../db/schema.d1'
import { AgentHub } from './agentHub'
import { reportKey } from '../lib/agentHub'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

function hubOn(t: ReturnType<typeof testDb>) {
  const alarms: number[] = []
  const ctx = { storage: { getAlarm: async () => alarms[0] ?? null, setAlarm: async (at: number) => { alarms.push(at) } } }
  const hub = new AgentHub(ctx as never, testEnv(t) as never)
  return { hub, alarms }
}
async function world(n = 1) {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const ids: string[] = []
  for (let i = 0; i < n; i++) {
    const [a] = await t.db.insert(agents).values({ tenantId, name: `pc-${i}`, apiKeyHash: 'k' }).returning()
    ids.push(a!.agentId)
  }
  return { t, tenantId, ids }
}
const answer = { ok: true as const, policy: {} }
const remember = (hub: AgentHub, tenantId: string, id: string) =>
  hub.remember(id, { tenantId, kind: 'host', keyHash: 'k', report: reportKey({}), publicIp: null, answer, jobsWaiting: false })

test('AgentHub sync writes last-seen times as ISO text', async () => {
  const w = await world(2)
  try {
    const { hub, alarms } = hubOn(w.t)
    for (const id of w.ids) await remember(hub, w.tenantId, id)
    const before = Date.now()
    assert.equal((await hub.check(w.ids[0]!, 'k', reportKey({}), null)).hit, true)
    assert.equal(alarms.length, 1, 'a hit arms the flush alarm')
    assert.equal(await hub.flush(), 1)
    const [a] = await w.t.db.select().from(agents).where(eq(agents.agentId, w.ids[0]!))
    assert.equal(a!.status, 'online')
    const stored = (w.t.raw.prepare('SELECT last_heartbeat AS h FROM agents WHERE agent_id = ?').get(w.ids[0]!) as { h: string }).h
    assert.match(stored, ISO)
    assert.ok(new Date(stored).getTime() >= before - 5)
    // the agent that did not check in again is untouched
    const other = w.t.raw.prepare('SELECT last_heartbeat AS h, status FROM agents WHERE agent_id = ?').get(w.ids[1]!) as { h: string | null; status: string }
    assert.deepEqual({ ...other }, { h: null, status: 'offline' })
    assert.equal(await hub.flush(), 0, 'nothing unsaved is left')
  } finally { w.t.close() }
})

test('AgentHub flush never moves a newer last-seen time back, and writes a few hundred agents in a few statements', async () => {
  const w = await world(1)
  try {
    const { hub } = hubOn(w.t)
    // one agent already seen in the future (a newer heartbeat reached the database by the slow path)
    const future = new Date(Date.now() + 3_600_000).toISOString()
    w.t.raw.prepare('UPDATE agents SET last_heartbeat = ?, status = ? WHERE agent_id = ?').run(future, 'degraded', w.ids[0]!)
    await remember(hub, w.tenantId, w.ids[0]!)
    await hub.check(w.ids[0]!, 'k', reportKey({}), null)
    assert.equal(await hub.flush(), 1)
    const row = w.t.raw.prepare('SELECT last_heartbeat AS h, status FROM agents WHERE agent_id = ?').get(w.ids[0]!) as { h: string; status: string }
    assert.deepEqual({ ...row }, { h: future, status: 'degraded' })
  } finally { w.t.close() }
})

test('AgentHub flush of 1,200 agents stays far under the statement budget and keeps them unsaved when the write fails', async () => {
  const w = await world(0)
  try {
    const ids: string[] = []
    w.t.raw.exec('BEGIN')
    const ins = w.t.raw.prepare('INSERT INTO agents (tenant_id, name, api_key_hash) VALUES (?, ?, ?)')
    for (let i = 0; i < 1200; i++) ins.run(w.tenantId, `a${i}`, 'k')
    w.t.raw.exec('COMMIT')
    for (const r of w.t.raw.prepare('SELECT agent_id AS id FROM agents').all() as { id: string }[]) ids.push(r.id)
    const { hub } = hubOn(w.t)
    for (const id of ids) { await remember(hub, w.tenantId, id); await hub.check(id, 'k', reportKey({}), null) }
    const from = w.t.stats.statements
    assert.equal(await hub.flush(), 1200)
    assert.ok(w.t.stats.statements - from <= 5, `${w.t.stats.statements - from} statements`)
    assert.equal((w.t.raw.prepare("SELECT count(*) AS n FROM agents WHERE status = 'online'").get() as { n: number }).n, 1200)

    // a failing write puts them back: the next flush takes them
    await hub.check(ids[0]!, 'k', reportKey({}), null)
    w.t.raw.exec('DROP TABLE agents')
    await assert.rejects(() => hub.flush())
    assert.equal(hub['hub'].hasDirty(), true)
  } finally { w.t.close() }
})

test('AgentHub alarm flushes and the other methods answer from memory', async () => {
  const w = await world(1)
  try {
    const { hub } = hubOn(w.t)
    await remember(hub, w.tenantId, w.ids[0]!)
    await hub.check(w.ids[0]!, 'k', reportKey({}), null)
    await hub.alarm()
    assert.match((w.t.raw.prepare('SELECT last_heartbeat AS h FROM agents').get() as { h: string }).h, ISO)
    await hub.rememberEvents(w.tenantId, { events: [] })
    assert.deepEqual(await hub.eventsFor(w.ids[0]!, 'k'), { events: [] })
    assert.equal(await hub.invalidate({ agentIds: [w.ids[0]!] }), 1)
    assert.equal((await hub.check(w.ids[0]!, 'k', reportKey({}), null)).hit, false)
  } finally { w.t.close() }
})
