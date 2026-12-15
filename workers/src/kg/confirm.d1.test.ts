// The Confirm step on D1: the old data-modifying CTE is a read, then one atomic batch (UPDATE + audit INSERT).
// Every case runs with two companies; a company must never close or audit another company's advisory.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { newId } from '../db/d1Sql'
import { kgQuery, type Q } from './store'
import { closeAdvisory, confirmAdvisory, type ConfirmKv, type ConfirmUser } from './confirm'
import { proposalKey } from './agent'

type T = ReturnType<typeof testDb>

async function world() {
  const t = testDb()
  const A = await seedTenant(t.db)
  const B = await seedTenant(t.db)
  const userA = await seedUser(t.db, { tenantId: A, role: 'tenant_user' })
  const userB = await seedUser(t.db, { tenantId: B, role: 'tenant_user' })
  return { t, A, B, userA, userB }
}

async function advisory(t: T, tenant: string, over: { details?: unknown; status?: string; evStatus?: string; type?: string; scanned?: string | null } = {}) {
  const assetId = await seedAsset(t.db, { tenantId: tenant, hostname: 'web-01', ipAddress: '10.0.0.5', ...(over.scanned === null ? {} : { lastScanned: new Date(over.scanned ?? '2026-10-08T08:57:34.532Z') }) } as never)
  const eventId = await seedEvent(t.db, { assetId, eventType: (over.type ?? 'port_opened') as never, details: (over.details ?? { port: 22 }) as never, status: (over.evStatus ?? 'resolved') as never })
  const id = newId()
  t.raw.prepare(`INSERT INTO advisories (advisory_id, event_id, summary, recommended_action, status) VALUES (?, ?, 'Close port 22', 'do it', ?)`).run(id, eventId, over.status ?? 'open')
  return { id, assetId, eventId }
}

const userOf = (tenantId: string, userId: string): ConfirmUser => ({ userId, role: 'tenant_user', tenantId, actions: ['advisory.view', 'advisory.update', 'chatbot.use', 'advisory.close_via_chat'] })

function run(t: T, tenant: string, userId: string, advisoryId: string, asTenant = tenant) {
  const store = new Map<string, string>([[proposalKey('tok'), JSON.stringify({ userId, tenantId: tenant, advisoryId })]])
  const kv: ConfirmKv = { get: async (k) => store.get(k) ?? null, delete: async (k) => { store.delete(k) } }
  return confirmAdvisory({ kv, q: kgQuery(testEnv(t)), user: userOf(asTenant, userId), token: 'tok' })
}

const adv = (t: T, id: string) => t.raw.prepare(`SELECT status, resolved_at FROM advisories WHERE advisory_id = ?`).get(id) as { status: string; resolved_at: string | null }
const audits = (t: T) => t.raw.prepare(`SELECT * FROM audit_logs`).all() as Array<Record<string, string>>

test('confirm closes an active advisory and writes one audit row with the Neon JSON keys', async () => {
  const { t, A, userA } = await world()
  const a = await advisory(t, A, { status: 'in_progress' })
  t.raw.prepare(`INSERT INTO sboms (sbom_id, asset_id, generated_at) VALUES (?, ?, '2026-10-01T00:00:00.000Z')`).run(newId(), a.assetId)
  const r = await run(t, A, userA, a.id)
  assert.deepEqual(r, { ok: true, advisoryId: a.id, summary: 'Close port 22' })
  assert.equal(adv(t, a.id).status, 'resolved')
  assert.match(adv(t, a.id).resolved_at ?? '', /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/)
  const rows = audits(t)
  assert.equal(rows.length, 1)
  assert.equal(rows[0]!.action_type, 'advisory_status_update')
  assert.equal(rows[0]!.target_entity, a.id)
  assert.equal(rows[0]!.tenant_id, A)
  assert.equal(rows[0]!.user_id, userA)
  assert.deepEqual(JSON.parse(rows[0]!.previous_state!), { status: 'in_progress' })
  const n = JSON.parse(rows[0]!.new_state!)
  assert.deepEqual(Object.keys(n).sort(), ['alert_open', 'last_sbom', 'last_scanned', 'status', 'via'])
  assert.equal(n.status, 'resolved')
  assert.equal(n.via, 'chatbot')
  assert.strictEqual(n.alert_open, false, 'a JSON boolean, not 0')
  assert.equal(n.last_scanned, '2026-10-08T08:57:34.532Z')
  assert.equal(n.last_sbom, '2026-10-01T00:00:00.000Z')
  assert.match(rows[0]!.new_state!, /"alert_open":false/)
  t.close()
})

test('confirm refuses while the same problem is still open, comparing port 22 and \'22\' as text', async () => {
  const { t, A, userA } = await world()
  const a = await advisory(t, A, { details: { port: 22 } })
  await seedEvent(t.db, { assetId: a.assetId, eventType: 'port_opened' as never, details: { port: '22' } as never, status: 'open' as never })
  const r = await run(t, A, userA, a.id)
  assert.equal(r.ok, false)
  assert.equal(r.ok === false && r.status, 409)
  assert.match(r.ok === false ? r.error : '', /^Not closed: Port 22 is still detected on web-01\./)
  assert.equal(adv(t, a.id).status, 'open')
  assert.equal(audits(t).length, 0)
  // A different port does not hold it open.
  const b = await advisory(t, A, { details: { port: 80 } })
  await seedEvent(t.db, { assetId: b.assetId, eventType: 'port_opened' as never, details: { port: '8080' } as never, status: 'open' as never })
  assert.equal((await run(t, A, userA, b.id)).ok, true)
  t.close()
})

test('confirm for another company changes nothing and returns no row', async () => {
  const { t, A, B, userA, userB } = await world()
  const a = await advisory(t, A)
  // B holds a token for A's advisory id: B's own tenant id goes into the statement, so nothing matches.
  const r = await run(t, B, userB, a.id)
  assert.equal(r.ok, false)
  assert.equal(r.ok === false && r.status, 409)
  assert.match(r.ok === false ? r.error : '', /already resolved or is no longer available/)
  assert.equal(adv(t, a.id).status, 'open')
  assert.equal(audits(t).length, 0)
  const { closeAdvisory } = await import('./confirm')
  assert.equal(await closeAdvisory(kgQuery(testEnv(t)), { advisoryId: a.id, tenantId: B, userId: userB }), undefined)
  assert.equal(adv(t, a.id).status, 'open')
  assert.equal((await run(t, A, userA, a.id)).ok, true)
  t.close()
})

test('a second confirm of a resolved advisory changes nothing and writes no audit row', async () => {
  const { t, A, userA } = await world()
  const a = await advisory(t, A)
  assert.equal((await run(t, A, userA, a.id)).ok, true)
  const first = adv(t, a.id)
  const again = await run(t, A, userA, a.id)
  assert.equal(again.ok, false)
  assert.deepEqual(adv(t, a.id), first)
  assert.equal(audits(t).length, 1)
  const b = await advisory(t, A, { status: 'resolved' })
  assert.equal((await run(t, A, userA, b.id)).ok, false)
  assert.equal(audits(t).length, 1)
  t.close()
})

test('closeAdvisory leaves advisory_id empty when nothing was closed, and sets audited and still_detected', async () => {
  const { t, A, userA } = await world()
  const { closeAdvisory } = await import('./confirm')
  const q = kgQuery(testEnv(t))
  const open = await advisory(t, A)
  const row = await closeAdvisory(q, { advisoryId: open.id, tenantId: A, userId: userA })
  assert.equal(row?.advisory_id, open.id)
  assert.equal(row?.previous_status, 'open')
  assert.equal(Number(row?.audited), 1)
  assert.strictEqual(row?.still_detected, false)
  const held = await advisory(t, A)
  await seedEvent(t.db, { assetId: held.assetId, eventType: 'port_opened' as never, details: { port: 22 } as never, status: 'in_progress' as never })
  const r2 = await closeAdvisory(q, { advisoryId: held.id, tenantId: A, userId: userA })
  assert.equal(r2?.advisory_id ?? null, null)
  assert.strictEqual(r2?.still_detected, true)
  assert.equal(r2?.alert_type, 'port_opened')
  assert.strictEqual(r2?.port, '22')
  t.close()
})

test('an alert that reopens between the read and the write blocks the close and the audit', async () => {
  const { t, A, userA } = await world()
  const a = await advisory(t, A)
  const real = kgQuery(testEnv(t))
  let n = 0
  const q: Q = (s, p, d) => real(s, p, d)
  q.batch = async (stmts) => {
    if (++n === 2) await seedEvent(t.db, { assetId: a.assetId, eventType: 'port_opened' as never, details: { port: '22' } as never, status: 'open' as never })
    return real.batch!(stmts)
  }
  const row = await closeAdvisory(q, { advisoryId: a.id, tenantId: A, userId: userA })
  assert.equal(row?.advisory_id, null)
  assert.equal(adv(t, a.id).status, 'open')
  assert.equal(audits(t).length, 0)
  t.close()
})
