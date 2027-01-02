// Migration 0012 (docs/superpowers/plans/2027-01-02-knowledge-grows-with-data.md Task 3): an SLA policy, an asset's exposure
// or criticality, or an alert change re-queues the alert and advisory nodes whose priority facts depend on it.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'

type T = ReturnType<typeof testDb>

const outbox = (t: T) => (t.raw.prepare(`SELECT table_name, row_pk FROM kg_outbox WHERE table_name NOT IN ('assets', 'asset_identification', 'tenants') ORDER BY 1, 2`).all() as { table_name: string; row_pk: string }[])
  .map((r) => [r.table_name, r.row_pk])
const clear = (t: T) => t.raw.prepare('DELETE FROM kg_outbox').run()
function advisory(t: T, eventId: string, status: string): string {
  const id = crypto.randomUUID()
  t.raw.prepare(`INSERT INTO advisories (advisory_id, event_id, summary, recommended_action, status) VALUES (?, ?, 's', 'r', ?)`).run(id, eventId, status)
  return id
}

async function world() {
  const t = testDb()
  const A = await seedTenant(t.db)
  const B = await seedTenant(t.db)
  const assetA = await seedAsset(t.db, { tenantId: A, hostname: 'a1' })
  const assetB = await seedAsset(t.db, { tenantId: B, hostname: 'b1' })
  const eA1 = await seedEvent(t.db, { assetId: assetA, status: 'open' as never })
  const eA2 = await seedEvent(t.db, { assetId: assetA, status: 'resolved' as never })
  const eB1 = await seedEvent(t.db, { assetId: assetB, status: 'open' as never })
  const advA1 = advisory(t, eA1, 'open')
  advisory(t, eA2, 'resolved')
  advisory(t, eB1, 'open')
  clear(t)
  return { t, A, B, assetA, assetB, eA1, eA2, eB1, advA1 }
}

test('an SLA policy change queues that tenant\'s open alerts and active advisories, nothing else', async () => {
  const { t, A, eA1, advA1 } = await world()
  try {
    t.raw.prepare(`UPDATE tenants SET sla_policy = '{"critical":48}' WHERE tenant_id = ?`).run(A)
    assert.deepEqual(outbox(t), [['advisories', advA1], ['events', eA1]].sort())
    const row = t.raw.prepare(`SELECT tenant_id FROM kg_outbox WHERE row_pk = ?`).get(eA1) as { tenant_id: string }
    assert.equal(row.tenant_id, A)
  } finally { t.close() }
})

test('the same SLA policy written again queues nothing', async () => {
  const { t, A } = await world()
  try {
    t.raw.prepare(`UPDATE tenants SET sla_policy = '{"critical":48}' WHERE tenant_id = ?`).run(A)
    clear(t)
    t.raw.prepare(`UPDATE tenants SET sla_policy = '{"critical":48}' WHERE tenant_id = ?`).run(A)
    assert.deepEqual(outbox(t), [])
  } finally { t.close() }
})

test('an asset becoming internet-facing or changing criticality queues its open alerts; a scan time change does not', async () => {
  const { t, assetA, eA1, eA2, advA1 } = await world()
  try {
    t.raw.prepare(`UPDATE assets SET last_scanned = '2027-01-02T00:00:00.000Z' WHERE asset_id = ?`).run(assetA)
    assert.deepEqual(outbox(t).filter(([tb]) => tb === 'events'), [])
    t.raw.prepare(`UPDATE assets SET is_internet_facing = 1 WHERE asset_id = ?`).run(assetA)
    const after = outbox(t)
    assert.ok(after.some(([tb, pk]) => tb === 'events' && pk === eA1))
    assert.ok(after.some(([tb, pk]) => tb === 'advisories' && pk === advA1))
    assert.ok(!after.some(([, pk]) => pk === eA2), 'a closed alert stays out')
    clear(t)
    t.raw.prepare(`UPDATE assets SET criticality_score = 9 WHERE asset_id = ?`).run(assetA)
    assert.ok(outbox(t).some(([tb, pk]) => tb === 'events' && pk === eA1))
  } finally { t.close() }
})

test('an alert change queues its advisories', async () => {
  const { t, eA1, advA1 } = await world()
  try {
    t.raw.prepare(`UPDATE events SET details = json('{"kev":true}') WHERE event_id = ?`).run(eA1)
    assert.ok(outbox(t).some(([tb, pk]) => tb === 'advisories' && pk === advA1))
  } finally { t.close() }
})

test('kb_gaps has source (default question) and tier', async () => {
  const t = testDb()
  try {
    t.raw.prepare(`INSERT INTO kb_gaps (phrase) VALUES ('what is kerberoasting')`).run()
    assert.deepEqual({ ...(t.raw.prepare(`SELECT source, tier FROM kb_gaps`).get() as object) }, { source: 'question', tier: null })
  } finally { t.close() }
})
