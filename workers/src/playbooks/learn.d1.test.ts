// The learning sweep (playbooks/learn.ts): verification playbooks start by themselves when a scan closed the alert,
// a failed fix or a problem that came back raises the alert and tells the tenant, and runs reach the knowledge graph.
import test from 'node:test'
import assert from 'node:assert/strict'
import { sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { advisories, agents } from '../db/schema.d1'
import { newId, rows } from '../db/d1Sql'
import type { DB } from '../db/client'

/** A tenant, a device, an alert of `eventType` in `alertStatus`, and an advisory on it. */
async function chain(db: DB, o: { alertStatus?: string; advisoryStatus?: 'open' | 'resolved'; eventType?: string; tenantId?: string; details?: Record<string, unknown>; agent?: 'on_device' | 'none' } = {}) {
  const tenantId = o.tenantId ?? await seedTenant(db)
  const assetId = await seedAsset(db, { tenantId, hostname: `host-${newId().slice(0, 4)}` })
  // the device's own agent re-checks it (a fix check cannot verify a device nobody can scan)
  if ((o.agent ?? 'on_device') === 'on_device') await db.insert(agents).values({ tenantId, name: `agent-${assetId.slice(0, 4)}`, apiKeyHash: 'x', hostAssetId: assetId })
  const eventId = await seedEvent(db, { assetId, eventType: o.eventType ?? 'cve_detected', status: (o.alertStatus ?? 'resolved') as never,
    details: o.details ?? { cve_id: 'CVE-2026-0001', package_name: 'openssl' } })
  const advisoryId = newId()
  await db.insert(advisories).values({ advisoryId, eventId, summary: 'Upgrade openssl', recommendedAction: 'Upgrade', status: o.advisoryStatus ?? 'open' })
  return { tenantId, assetId, eventId, advisoryId }
}

test('playbook run changes reach the graph outbox', async () => {
  const t = testDb()
  try {
    const c = await chain(t.db)
    const runId = newId()
    await t.db.run(sql`INSERT INTO playbook_runs (run_id, tenant_id, playbook_id, playbook_name, target_type, target_id, event_id, asset_id, auto_started)
      VALUES (${runId}, ${c.tenantId}, 'verify-package-cve', 'Verify package CVE fix', 'advisory', ${c.advisoryId}, ${c.eventId}, ${c.assetId}, 1)`)
    const out = await rows<{ tenant_id: string }>(t.db, sql`SELECT tenant_id FROM kg_outbox WHERE table_name = 'playbook_runs' AND row_pk = ${runId}`)
    assert.equal(out.length, 1)
    assert.equal(out[0]!.tenant_id, c.tenantId)
  } finally { t.close() }
})

// ── The sweep ────────────────────────────────────────────────────────────────────────────────────
function fakeQueue() {
  const sent: unknown[] = []
  return { sent, queue: { send: async (body: unknown) => { sent.push(body) } } }
}

async function runsOf(db: DB, tenantId: string) {
  return rows<{ run_id: string; target_id: string; auto_started: number; started_by: string | null; context: string | null; resurfaced_at: string | null; learned_at: string | null }>(db,
    sql`SELECT run_id, target_id, auto_started, started_by, context, resurfaced_at, learned_at FROM playbook_runs WHERE tenant_id = ${tenantId}`)
}

async function finishedRun(db: DB, c: { tenantId: string; assetId: string; eventId: string; advisoryId: string }, outcome: string, completedDaysAgo = 0) {
  const runId = newId()
  const at = new Date(Date.now() - completedDaysAgo * 86_400_000).toISOString()
  await db.run(sql`INSERT INTO playbook_runs (run_id, tenant_id, playbook_id, playbook_name, target_type, target_id, event_id, asset_id, status, outcome, completed_at)
    VALUES (${runId}, ${c.tenantId}, 'verify-package-cve', 'Verify package CVE fix', 'advisory', ${c.advisoryId}, ${c.eventId}, ${c.assetId}, 'completed', ${outcome}, ${at})`)
  return runId
}

const detailsOf = async (db: DB, eventId: string) =>
  JSON.parse((await rows<{ details: string }>(db, sql`SELECT details FROM events WHERE event_id = ${eventId}`))[0]!.details) as Record<string, unknown>
const noticesOf = (db: DB, tenantId: string) =>
  rows<{ body: string; user_id: string | null }>(db, sql`SELECT body, user_id FROM tenant_notices WHERE tenant_id = ${tenantId} AND kind = 'fix_check'`)

test('starts the verification playbook when a scan closed the alert, once per advisory', async () => {
  const t = testDb()
  try {
    const { learnFromScans, AUTO_CONTEXT } = await import('./learn')
    const c = await chain(t.db)
    const still = await chain(t.db, { tenantId: c.tenantId, alertStatus: 'open' })               // problem still found: no start
    await chain(t.db, { tenantId: c.tenantId, advisoryStatus: 'resolved' })                      // advisory already closed: no start
    await chain(t.db, { tenantId: c.tenantId, eventType: 'new_device', details: {} })            // no playbook can verify it
    const q = fakeQueue()
    const r = await learnFromScans(t.db, q.queue, c.tenantId)
    assert.equal(r.started, 1)
    const runs = await runsOf(t.db, c.tenantId)
    assert.equal(runs.length, 1)
    assert.equal(runs[0]!.target_id, c.advisoryId)
    assert.equal(runs[0]!.auto_started, 1)
    assert.equal(runs[0]!.started_by, null)
    assert.equal(runs[0]!.context, AUTO_CONTEXT)
    assert.equal(q.sent.length, 1, 'the first step is queued')
    const audit = await rows<{ user_id: string | null }>(t.db, sql`SELECT user_id FROM audit_logs WHERE action_type = 'playbook_run_auto_started'`)
    assert.equal(audit.length, 1)
    assert.equal(audit[0]!.user_id, null)
    void still

    // the run is rejected by a person: the sweep never starts it again
    await t.db.run(sql`UPDATE playbook_runs SET status = 'rejected', completed_at = ${new Date().toISOString()}`)
    assert.equal((await learnFromScans(t.db, q.queue, c.tenantId)).started, 0)
    assert.equal((await runsOf(t.db, c.tenantId)).length, 1)
  } finally { t.close() }
})

test('respects the cap of active runs, and skips a suspended or deleted tenant', async () => {
  const t = testDb()
  try {
    const { learnFromScans } = await import('./learn')
    const { MAX_ACTIVE_RUNS_PER_TENANT } = await import('./logic')
    const c = await chain(t.db)
    for (let i = 0; i < MAX_ACTIVE_RUNS_PER_TENANT; i++) {
      const o = await chain(t.db, { tenantId: c.tenantId, alertStatus: 'open' })
      await t.db.run(sql`INSERT INTO playbook_runs (run_id, tenant_id, playbook_id, playbook_name, target_type, target_id, status)
        VALUES (${newId()}, ${c.tenantId}, 'verify-package-cve', 'x', 'advisory', ${o.advisoryId}, 'running')`)
    }
    assert.equal((await learnFromScans(t.db, fakeQueue().queue, c.tenantId)).started, 0, 'at the cap nothing more starts, and nothing throws')

    const s = await seedTenant(t.db, { isActive: false } as never)
    await chain(t.db, { tenantId: s })
    assert.deepEqual(await learnFromScans(t.db, fakeQueue().queue, s), { started: 0, failed: 0, cameBack: 0 })
    const d = await seedTenant(t.db, { deletedAt: new Date() } as never)
    await chain(t.db, { tenantId: d })
    assert.equal((await learnFromScans(t.db, fakeQueue().queue, d)).started, 0)
  } finally { t.close() }
})

test('a fix check that found the problem still there raises the alert and tells the tenant, once', async () => {
  const t = testDb()
  try {
    const { learnFromScans } = await import('./learn')
    const c = await chain(t.db, { alertStatus: 'open' })
    const runId = await finishedRun(t.db, c, 'still_detected')
    const old = await chain(t.db, { tenantId: c.tenantId, alertStatus: 'open' })
    await finishedRun(t.db, old, 'still_detected', 30)                                             // before this feature: no notice
    const r1 = await learnFromScans(t.db, fakeQueue().queue, c.tenantId)
    assert.equal(r1.failed, 1)
    const d = await detailsOf(t.db, c.eventId)
    assert.equal(d.fix_failed, true)
    assert.equal(d.fix_failed_reason, 'still_detected')
    assert.equal((await detailsOf(t.db, old.eventId)).fix_failed, undefined)
    const n = await noticesOf(t.db, c.tenantId)
    assert.equal(n.length, 1)
    assert.equal(n[0]!.user_id, null, 'everyone in the organisation sees it')
    assert.match(n[0]!.body, /didn't work/)
    assert.equal((await learnFromScans(t.db, fakeQueue().queue, c.tenantId)).failed, 0)
    assert.equal((await noticesOf(t.db, c.tenantId)).length, 1, 'not repeated')
    assert.ok((await runsOf(t.db, c.tenantId)).every((x) => x.learned_at), 'every finished run is read')
    void runId
  } finally { t.close() }
})

test('a problem a fix check closed that is found again within 90 days is marked as come back, once', async () => {
  const t = testDb()
  try {
    const { learnFromScans } = await import('./learn')
    const c = await chain(t.db, { alertStatus: 'resolved', advisoryStatus: 'resolved' })
    const runId = await finishedRun(t.db, c, 'closed', 5)
    assert.equal((await learnFromScans(t.db, fakeQueue().queue, c.tenantId)).cameBack, 0, 'not found again yet')
    await t.db.run(sql`UPDATE events SET status = 'open' WHERE event_id = ${c.eventId}`)               // the scan found it again
    const far = await chain(t.db, { tenantId: c.tenantId, alertStatus: 'open', advisoryStatus: 'resolved' })
    await finishedRun(t.db, far, 'closed', 120)                                                      // closed over 90 days ago
    const r = await learnFromScans(t.db, fakeQueue().queue, c.tenantId)
    assert.equal(r.cameBack, 1)
    const run = (await runsOf(t.db, c.tenantId)).find((x) => x.run_id === runId)!
    assert.ok(run.resurfaced_at)
    assert.equal((await detailsOf(t.db, c.eventId)).fix_failed_reason, 'came_back')
    assert.match((await noticesOf(t.db, c.tenantId))[0]!.body, /came back/)
    assert.equal((await learnFromScans(t.db, fakeQueue().queue, c.tenantId)).cameBack, 0)
    assert.equal((await noticesOf(t.db, c.tenantId)).length, 1)
  } finally { t.close() }
})

test('the sweep never touches another tenant', async () => {
  const t = testDb()
  try {
    const { learnFromScans } = await import('./learn')
    const a = await chain(t.db)
    const b = await chain(t.db, { alertStatus: 'open' })
    await finishedRun(t.db, b, 'still_detected')
    const r = await learnFromScans(t.db, fakeQueue().queue, a.tenantId)
    assert.deepEqual(r, { started: 1, failed: 0, cameBack: 0 })
    assert.equal((await runsOf(t.db, b.tenantId)).length, 1)
    assert.equal((await detailsOf(t.db, b.eventId)).fix_failed, undefined)
    assert.equal((await noticesOf(t.db, b.tenantId)).length, 0)
  } finally { t.close() }
})

test('the 6-hourly pass queues one learning message per active tenant', async () => {
  const t = testDb()
  try {
    const { queueLearningForAllTenants } = await import('./learn')
    const a = await seedTenant(t.db)
    const b = await seedTenant(t.db)
    await seedTenant(t.db, { isActive: false } as never)
    await seedTenant(t.db, { deletedAt: new Date() } as never)
    const q = fakeQueue()
    assert.equal(await queueLearningForAllTenants(t.db, q.queue), 2)
    assert.deepEqual(new Set(q.sent.map((m) => (m as { tenantId: string }).tenantId)), new Set([a, b]))
    assert.ok(q.sent.every((m) => (m as { type: string }).type === 'playbook_learn'))
  } finally { t.close() }
})

test('no automatic start for a device nothing can re-check (no agent on it); a port check needs any agent of the organisation', async () => {
  const t = testDb()
  try {
    const { learnFromScans } = await import('./learn')
    const c = await chain(t.db, { agent: 'none' })
    assert.equal((await learnFromScans(t.db, fakeQueue().queue, c.tenantId)).started, 0, 'it would only fail: no agent is installed on this device')
    assert.equal((await runsOf(t.db, c.tenantId)).length, 0)

    const lone = await seedTenant(t.db)
    await chain(t.db, { tenantId: lone, agent: 'none', eventType: 'port_opened', details: { port: 3389 } })
    assert.equal((await learnFromScans(t.db, fakeQueue().queue, lone)).started, 0, 'no agent in the organisation to run the active scan')
    await t.db.insert(agents).values({ tenantId: lone, name: 'scanner', apiKeyHash: 'x' })
    assert.equal((await learnFromScans(t.db, fakeQueue().queue, lone)).started, 1, 'any agent of the organisation can scan the port')
  } finally { t.close() }
})
