// In-app notices and the notification feed (routes/notices.ts, routes/notifications.ts) on D1.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { advisories, agents, tenantNotices } from '../db/schema.d1'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as any

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const other = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'other' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  return { t, env, tenantId, userId, other, headers }
}

test('notices and notifications return booleans and dates, not 0/1 and text', async () => {
  const w = await world()
  try {
    const hour = 3_600_000
    await w.t.db.insert(tenantNotices).values([
      { tenantId: w.tenantId, userId: null, kind: 'ownership_changed', body: 'wide', expiresAt: new Date(Date.now() + hour), createdAt: new Date(Date.now() - 3000) },
      { tenantId: w.tenantId, userId: w.userId, kind: 'owner_checklist', body: 'mine', createdAt: new Date(Date.now() - 2000) },
      { tenantId: w.tenantId, userId: w.other, kind: 'owner_checklist', body: 'theirs', createdAt: new Date(Date.now() - 1000) },
      { tenantId: w.tenantId, userId: null, kind: 'ownership_changed', body: 'expired', expiresAt: new Date(Date.now() - hour) },
      { tenantId: w.tenantId, userId: null, kind: 'ownership_changed', body: 'dismissed', dismissedAt: new Date() },
    ])
    const res = await callApi(w.env, 'GET', '/api/v1/notices', { headers: w.headers })
    assert.equal(res.status, 200)
    const list = await json(res) as Record<string, any>[]
    assert.deepEqual(list.map((n) => n.body), ['mine', 'wide'], 'newest first; own and tenant-wide only; expired and dismissed hidden')
    assert.equal(list[0]!.personal, true)
    assert.equal(list[1]!.personal, false)
    assert.match(list[0]!.created_at, ISO)
    assert.equal(list[0]!.expires_at, null)
    assert.match(list[1]!.expires_at, ISO)
    assert.equal(typeof list[0]!.notice_id, 'string')

    // dismiss: own notice only
    const id = list[0]!.notice_id
    assert.equal((await callApi(w.env, 'POST', `/api/v1/notices/${list[1]!.notice_id}/dismiss`, { headers: w.headers })).status, 404, 'tenant-wide notices expire instead')
    assert.equal((await callApi(w.env, 'POST', `/api/v1/notices/${id}/dismiss`, { headers: w.headers })).status, 200)
    assert.equal((await callApi(w.env, 'POST', `/api/v1/notices/${id}/dismiss`, { headers: w.headers })).status, 404)
    assert.equal((await callApi(w.env, 'POST', '/api/v1/notices/not-a-uuid/dismiss', { headers: w.headers })).status, 404)
    const dismissed = w.t.raw.prepare('SELECT dismissed_at FROM tenant_notices WHERE notice_id = ?').get(id) as { dismissed_at: string }
    assert.match(dismissed.dismissed_at, ISO)
    assert.deepEqual((await json(await callApi(w.env, 'GET', '/api/v1/notices', { headers: w.headers }))).map((n: any) => n.body), ['wide'])
  } finally { w.t.close() }
})

test('notifications: advisories, agent status, overdue alerts; count returns numbers', async () => {
  const w = await world()
  try {
    const asset = await seedAsset(w.t.db, { tenantId: w.tenantId })
    const old = await seedEvent(w.t.db, { assetId: asset, severity: 'critical' })
    w.t.raw.prepare("UPDATE events SET first_seen = '2020-01-01T00:00:00.000Z' WHERE event_id = ?").run(old)
    const fresh = await seedEvent(w.t.db, { assetId: asset, severity: 'low' })
    await w.t.db.insert(advisories).values([
      { eventId: old, summary: 'recent open advisory', recommendedAction: 'r' },
      { eventId: fresh, summary: 'an old resolved advisory', recommendedAction: 'r', status: 'resolved', resolvedAt: new Date(Date.now() - 86_400_000), createdAt: new Date(Date.now() - 30 * 86_400_000) },
    ])
    await w.t.db.insert(agents).values({ tenantId: w.tenantId, name: 'ghost', apiKeyHash: 'h', lastHeartbeat: new Date(Date.now() - 7 * 86_400_000) })
    const res = await callApi(w.env, 'GET', '/api/v1/notifications', { headers: w.headers })
    assert.equal(res.status, 200)
    const out = (await json(res)).items as Record<string, any>[]
    const types = out.map((i) => i.type).sort()
    // the 2020 alert is past both SLAs: nobody responded, nobody fixed it; the fresh one is within both
    assert.deepEqual(types, ['advisory_generated', 'advisory_resolved', 'agent_offline', 'sla_breach', 'sla_breach'])
    for (const i of out) assert.match(i.timestamp, ISO)
    const breach = out.find((i) => i.type === 'sla_breach' && i.metadata.sla === 'resolution')!
    assert.equal(breach.metadata.breach_count, 1)
    assert.equal(typeof breach.metadata.breach_count, 'number')
    assert.equal(out.find((i) => i.type === 'sla_breach' && i.metadata.sla === 'response')!.metadata.breach_count, 1)
    assert.equal(out.find((i) => i.type === 'advisory_generated')!.severity, 'warning')

    const count = await json(await callApi(w.env, 'GET', '/api/v1/notifications/count', { headers: w.headers }))
    assert.deepEqual(count, { recent_advisories: 1, sla_breaches: 1, sla_response_breaches: 1 })
    assert.equal(typeof count.recent_advisories, 'number')
  } finally { w.t.close() }
})
