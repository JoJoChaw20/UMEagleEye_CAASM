// Tenant routes (routes/tenants.ts) and the user-delete / MFA-reset / deactivation / audit / break-glass / owner-invite
// services behind them, on D1.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { TEST_PASSWORD, freshCode, seedAsset, seedEvent, seedLogin, seedTenant, seedUser } from '../db/testing/seed'
import {
  advisories, auditLogs, ctiIndicators, enrolmentTokens, events, mfaRecoveryCodes, ownershipTransfers, tenantNotices, tenantRecoveryPlans, tenants, tiEvents, users,
} from '../db/schema.d1'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as Record<string, any>

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db, { name: 'Acme', slug: 'acme' })
  const owner = await seedLogin(t.db, { tenantId, role: 'tenant_superadmin', username: 'owner', email: 'owner@example.com' })
  const platform = await seedLogin(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const ownerH = await authHeaders(env, { userId: owner.userId, role: 'tenant_superadmin', tenantId, username: 'owner' })
  const rootH = await authHeaders(env, { userId: platform.userId, role: 'superadmin', tenantId: null, username: 'root' })
  const url = (s = '') => `/api/v1/tenants/${tenantId}${s}`
  const step = async () => ({ password: TEST_PASSWORD, code: await freshCode(t.db, owner.userId, owner.secret) })
  return { t, env, tenantId, owner, platform, ownerH, rootH, url, step }
}

test('tenant list sorts like Neon with a NULL in the sort column', async () => {
  // GET /tenants has no ORDER BY on Neon: rows come back in the order they were stored. That order must hold on D1,
  // also with rows whose nullable columns are NULL (here the sealed SNMP list and the agent policy).
  const w = await world()
  try {
    await w.t.db.insert(tenants).values({ name: 'Zed', slug: 'zed' })
    await w.t.db.insert(tenants).values({ name: 'Beta', slug: 'beta' })
    await w.t.raw.prepare("UPDATE tenants SET snmp_communities = NULL WHERE slug = 'zed'").run()
    const res = await callApi(w.env, 'GET', '/api/v1/tenants', { headers: w.rootH })
    assert.equal(res.status, 200)
    const out = (await json(res)).tenants as Record<string, any>[]
    assert.deepEqual(out.map((x) => x.slug), ['acme', 'zed', 'beta'])
    assert.equal(typeof out[0]!.is_active, 'boolean')
    assert.match(out[0]!.created_at, ISO)
    assert.deepEqual(Object.keys(out[0]!).sort(), ['contract', 'created_at', 'deactivated_at', 'deactivated_long', 'deletion_due_at', 'deletion_reason',
      'deletion_requested_by', 'extension_request', 'is_active', 'name', 'slug', 'suspension_reason', 'tenant_id'])
    assert.equal((await callApi(w.env, 'GET', '/api/v1/tenants', { headers: w.ownerH })).status, 403)
  } finally { w.t.close() }
})

test('create, read with counts, patch and deactivate a tenant', async () => {
  const w = await world()
  try {
    const made = await callApi(w.env, 'POST', '/api/v1/tenants', { headers: w.rootH, body: { name: 'New Co', slug: 'new-co' } })
    assert.equal(made.status, 201)
    const created = await json(made)
    assert.equal(created.is_active, true)
    assert.match(created.created_at, ISO)
    assert.equal((await callApi(w.env, 'POST', '/api/v1/tenants', { headers: w.rootH, body: { name: 'Dup', slug: 'new-co' } })).status, 409)

    await seedAsset(w.t.db, { tenantId: w.tenantId, inMyAssets: true })
    await seedAsset(w.t.db, { tenantId: w.tenantId, inMyAssets: false })
    const got = await json(await callApi(w.env, 'GET', w.url(), { headers: w.ownerH }))
    assert.equal(got.user_count, 1)
    assert.equal(got.asset_count, 1)
    assert.equal(typeof got.user_count, 'number')
    assert.equal(got.is_active, true)
    assert.equal(typeof got.auto_investigate_new_devices, 'boolean')
    assert.equal(typeof got.allow_local_scans, 'boolean')
    assert.equal(typeof got.snmp_communities, 'number')

    const patched = await callApi(w.env, 'PATCH', w.url(), { headers: w.ownerH, body: { name: 'Acme Ltd', allow_local_scans: true } })
    assert.equal(patched.status, 200)
    const p = await json(patched)
    assert.equal(p.name, 'Acme Ltd')
    assert.equal(p.allow_local_scans, true)
    assert.equal((await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'tenant.scan_policy'))).length, 1)
    assert.equal((await callApi(w.env, 'PATCH', w.url(), { headers: w.ownerH, body: {} })).status, 200)

    assert.equal((await callApi(w.env, 'DELETE', w.url(), { headers: w.rootH })).status, 200)
    const [row] = await w.t.db.select().from(tenants).where(eq(tenants.tenantId, w.tenantId))
    assert.equal(row!.isActive, false)
    assert.equal((await callApi(w.env, 'GET', '/api/v1/tenants/00000000-0000-4000-8000-000000000000', { headers: w.rootH })).status, 404)
  } finally { w.t.close() }
})

test('tenant settings routes: agent policy, fix-time targets, baseline, report language, shared-event alerts', async () => {
  const w = await world()
  try {
    assert.equal((await callApi(w.env, 'GET', w.url('/agent-policy'), { headers: w.ownerH })).status, 200)
    const ap = await callApi(w.env, 'PATCH', w.url('/agent-policy'), { headers: w.ownerH, body: { settings: { host: {} } } })
    assert.equal(ap.status, 200)
    assert.equal((await callApi(w.env, 'GET', w.url('/sla-policy'), { headers: w.ownerH })).status, 200)
    assert.equal((await callApi(w.env, 'GET', w.url('/security-baseline'), { headers: w.ownerH })).status, 200)
    const sla = await callApi(w.env, 'PUT', w.url('/sla-policy'), { headers: w.ownerH, body: { targets: { critical: 12 } } })
    assert.equal(sla.status, 200)
    assert.equal((await json(sla)).overrides.critical, 12)
    const base = await callApi(w.env, 'PUT', w.url('/security-baseline'), { headers: w.ownerH, body: { target: 80 } })
    assert.equal(base.status, 200)
    assert.equal((await json(await callApi(w.env, 'GET', w.url('/security-baseline'), { headers: w.ownerH }))).target, 80)
    assert.equal((await callApi(w.env, 'GET', w.url('/report-language'), { headers: w.ownerH })).status, 200)
    const lang = await callApi(w.env, 'PUT', w.url('/report-language'), { headers: w.ownerH, body: { language: 'ms' } })
    assert.equal(lang.status, 200)
    // another tenant shares an event listing an address this tenant's computer has: opting in opens one alert, opting out resolves it
    const rival = await seedTenant(w.t.db, { name: 'Rival', slug: 'rival' })
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'pc-01', ipAddress: '45.6.7.8' })
    const [shared] = await w.t.db.insert(tiEvents).values({ tenantId: rival, title: 'Shared wave', status: 'published', distribution: 'all_tenants', publishedAt: new Date() }).returning()
    await w.t.db.insert(ctiIndicators).values({ source: 'Event: Shared wave', indicatorType: 'ip', value: '45.6.7.8', tiEventId: shared!.tiEventId, tenantId: rival })
    const changed = await callApi(w.env, 'PUT', w.url('/shared-event-alerts'), { headers: w.ownerH, body: { alerts: true } })
    assert.equal(changed.status, 200)
    const c1 = await json(changed)
    assert.equal(c1.shared_event_alerts, true)
    assert.equal(c1.alerts_updated, 1)
    assert.deepEqual([c1.alerts_change.total, c1.alerts_change.opened, c1.alerts_change.resolved], [1, 1, 0])
    assert.equal((await w.t.db.select().from(events).where(eq(events.status, 'open'))).length, 1)
    const same = await callApi(w.env, 'PUT', w.url('/shared-event-alerts'), { headers: w.ownerH, body: { alerts: true } })
    assert.deepEqual(await json(same), { shared_event_alerts: true, alerts_updated: 0, alerts_change: null })
    const off = await json(await callApi(w.env, 'PUT', w.url('/shared-event-alerts'), { headers: w.ownerH, body: { alerts: false } }))
    assert.deepEqual([off.shared_event_alerts, off.alerts_updated, off.alerts_change.resolved], [false, 1, 1])
    assert.equal((await w.t.db.select().from(events).where(eq(events.status, 'open'))).length, 0)
  } finally { w.t.close() }
})

test('user list: booleans and ISO dates, not 0/1; assign, invite and set actions', async () => {
  const w = await world()
  try {
    const stray = await seedUser(w.t.db, { tenantId: null, role: 'tenant_user', username: 'stray', email: 'stray@example.com', lastLogin: new Date('2026-12-01T10:00:00.000Z') })
    const list = async () => (await json(await callApi(w.env, 'GET', w.url('/users'), { headers: w.ownerH }))).users as Record<string, any>[]
    const first = await list()
    assert.equal(first.length, 1)
    assert.equal(first[0]!.is_active, true)
    assert.match(first[0]!.created_at, ISO)
    assert.equal(first[0]!.last_login, null)
    assert.deepEqual(first[0]!.actions, [])

    const assign = await callApi(w.env, 'POST', w.url('/users'), { headers: w.ownerH, body: { user_id: stray } })
    assert.equal(assign.status, 200)
    assert.equal((await callApi(w.env, 'POST', w.url('/users'), { headers: w.ownerH, body: { user_id: stray } })).status, 409)
    assert.equal((await callApi(w.env, 'POST', w.url('/users'), { headers: w.ownerH, body: { username: 'nobody-here' } })).status, 404)

    const put = await callApi(w.env, 'PUT', w.url(`/users/${stray}/actions`), { headers: w.ownerH, body: { actions: ['asset.view'] } })
    assert.equal(put.status, 200)
    const after = (await list()).find((u) => u.user_id === stray)!
    assert.ok(after.actions.includes('asset.view'))
    assert.match(after.last_login, ISO)

    const invited = await callApi(w.env, 'POST', w.url('/users/invite'), { headers: w.ownerH, body: { email: 'new@example.com', actions: ['asset.view'] } })
    assert.equal(invited.status, 201)
    const again = await callApi(w.env, 'POST', w.url('/users/invite'), { headers: w.ownerH, body: { email: 'new2@example.com', username: 'new', actions: [] } })
    assert.equal(again.status, 409, 'a username that is taken reads as 409, not 500')
    // an account without a tenant is taken in by its email
    await seedUser(w.t.db, { tenantId: null, role: 'tenant_user', username: 'wander', email: 'wander@example.com' })
    const byEmail = await callApi(w.env, 'POST', w.url('/users/invite'), { headers: w.ownerH, body: { email: 'wander@example.com', actions: [] } })
    assert.equal((await json(byEmail)).action, 'assigned')
    // a starting password, no email
    const pw = await callApi(w.env, 'POST', w.url('/users/invite'), { headers: w.ownerH, body: { username: 'starter', password: 'Starter-Pass-123' } })
    assert.equal(pw.status, 201)
    const [starter] = await w.t.db.select().from(users).where(eq(users.username, 'starter'))
    assert.equal(starter!.passwordChangeRequired, true)
  } finally { w.t.close() }
})

test('the platform superadmin invites a first Tenant Superadmin; a second invitation and a username clash read as 409', async () => {
  const w = await world()
  try {
    const empty = await seedTenant(w.t.db, { name: 'Empty', slug: 'empty' })
    const path = `/api/v1/tenants/${empty}/users/invite`
    const ok = await callApi(w.env, 'POST', path, { headers: w.rootH, body: { email: 'first@example.com', as_tenant_superadmin: true } })
    assert.equal(ok.status, 201)
    const body = await json(ok)
    assert.equal(body.role, 'tenant_superadmin')
    assert.equal((t_owner(w.t, empty)).n, 1)
    const second = await callApi(w.env, 'POST', path, { headers: w.rootH, body: { email: 'second@example.com', as_tenant_superadmin: true } })
    assert.equal(second.status, 409)
    assert.equal((t_owner(w.t, empty)).n, 1)
    // a platform restore-free username clash in another empty tenant
    const empty2 = await seedTenant(w.t.db, { name: 'Empty2', slug: 'empty2' })
    const clash = await callApi(w.env, 'POST', `/api/v1/tenants/${empty2}/users/invite`, { headers: w.rootH, body: { email: 'x@example.com', username: 'owner', as_tenant_superadmin: true } })
    assert.equal(clash.status, 409)
    assert.equal((t_owner(w.t, empty2)).n, 0)
    // an existing tenant-less account is promoted
    await seedUser(w.t.db, { tenantId: null, role: 'tenant_user', username: 'cand', email: 'cand@example.com' })
    const empty3 = await seedTenant(w.t.db, { name: 'Empty3', slug: 'empty3' })
    const promoted = await callApi(w.env, 'POST', `/api/v1/tenants/${empty3}/users/invite`, { headers: w.rootH, body: { email: 'cand@example.com', as_tenant_superadmin: true } })
    assert.equal(promoted.status, 200)
    assert.equal((await json(promoted)).action, 'assigned')
    assert.equal((t_owner(w.t, empty3)).n, 1)
  } finally { w.t.close() }
})
function t_owner(t: ReturnType<typeof testDb>, tenantId: string) {
  return t.raw.prepare("SELECT count(*) AS n FROM users WHERE tenant_id = ? AND role = 'tenant_superadmin'").get(tenantId) as { n: number }
}

test('deactivate and reactivate a user only while the caller is still the owner', async () => {
  const w = await world()
  try {
    const u = await seedUser(w.t.db, { tenantId: w.tenantId, role: 'tenant_user', username: 'worker', scheduledDeactivationAt: new Date(Date.now() + 3_600_000) })
    const off = await callApi(w.env, 'PATCH', w.url(`/users/${u}/deactivate`), { headers: w.ownerH, body: { is_active: false } })
    assert.equal(off.status, 200)
    const [row] = await w.t.db.select().from(users).where(eq(users.userId, u))
    assert.equal(row!.isActive, false)
    assert.equal(row!.scheduledDeactivationAt, null, 'the schedule is cleared')
    assert.equal((await callApi(w.env, 'PATCH', w.url(`/users/${u}/deactivate`), { headers: w.ownerH, body: { is_active: true } })).status, 200)
    // the caller lost ownership between the read and the write: 409, nothing changes
    await w.t.db.update(users).set({ role: 'tenant_user' }).where(eq(users.userId, w.owner.userId))
    const stale = await callApi(w.env, 'PATCH', w.url(`/users/${u}/deactivate`), { headers: w.ownerH, body: { is_active: false } })
    assert.ok([403, 409].includes(stale.status))
    assert.equal((await w.t.db.select().from(users).where(eq(users.userId, u)))[0]!.isActive, true)
  } finally { w.t.close() }
})

test('MFA reset clears MFA, the secret, recovery codes and ends sessions in one batch', async () => {
  const w = await world()
  try {
    const u = await seedLogin(w.t.db, { tenantId: w.tenantId, role: 'tenant_user', username: 'target', email: 'target@example.com' })
    await w.t.db.insert(mfaRecoveryCodes).values([{ userId: u.userId, codeHash: 'a' }, { userId: u.userId, codeHash: 'b' }])
    await w.t.db.update(users).set({ mfaPendingSecret: 'pending', totpLastStep: 5 }).where(eq(users.userId, u.userId))
    const res = await callApi(w.env, 'POST', w.url(`/users/${u.userId}/mfa-reset`), { headers: w.ownerH, body: await w.step() })
    assert.equal(res.status, 200)
    const row = w.t.raw.prepare('SELECT mfa_enabled, totp_secret, mfa_pending_secret, totp_last_step, sessions_valid_after FROM users WHERE user_id = ?').get(u.userId) as Record<string, any>
    assert.equal(row.mfa_enabled, 0)
    assert.equal(row.totp_secret, null)
    assert.equal(row.mfa_pending_secret, null)
    assert.equal(row.totp_last_step, null)
    assert.match(row.sessions_valid_after, ISO)
    assert.equal((await w.t.db.select().from(mfaRecoveryCodes).where(eq(mfaRecoveryCodes.userId, u.userId))).length, 0)
    // the owner cannot reset their own account here
    assert.equal((await callApi(w.env, 'POST', w.url(`/users/${w.owner.userId}/mfa-reset`), { headers: w.ownerH, body: await w.step() })).status, 404)
  } finally { w.t.close() }
})

test("deleting a user removes or nulls what Neon's foreign keys did", async () => {
  const w = await world()
  try {
    const u = await seedLogin(w.t.db, { tenantId: w.tenantId, role: 'tenant_user', username: 'leaver', email: 'leaver@example.com' })
    const asset = await seedAsset(w.t.db, { tenantId: w.tenantId })
    const event = await seedEvent(w.t.db, { assetId: asset })
    const [adv] = await w.t.db.insert(advisories).values({ eventId: event, summary: 's', recommendedAction: 'r', assignedTo: u.userId }).returning()
    await w.t.db.insert(auditLogs).values({ userId: u.userId, tenantId: w.tenantId, actionType: 'user.login' })
    await w.t.db.insert(mfaRecoveryCodes).values({ userId: u.userId, codeHash: 'h' })
    await w.t.db.insert(tenantNotices).values({ tenantId: w.tenantId, userId: u.userId, kind: 'k', body: 'b' })
    await w.t.db.insert(tenantNotices).values({ tenantId: w.tenantId, userId: null, kind: 'k', body: 'tenant-wide' })
    await w.t.db.insert(tenantRecoveryPlans).values({ tenantId: w.tenantId, successorId: u.userId })
    await w.t.db.insert(enrolmentTokens).values({ tenantId: w.tenantId, name: 't', tokenHash: 'x', expiresAt: new Date(Date.now() + 1000), createdBy: u.userId })

    assert.equal((await callApi(w.env, 'DELETE', w.url(`/users/${u.userId}`), { headers: w.ownerH, body: { ...(await w.step()), confirm_username: 'wrong' } })).status, 400)
    const res = await callApi(w.env, 'DELETE', w.url(`/users/${u.userId}`), { headers: w.ownerH, body: { ...(await w.step()), confirm_username: 'leaver' } })
    assert.equal(res.status, 200)
    assert.equal((await w.t.db.select().from(users).where(eq(users.userId, u.userId))).length, 0)
    // SET NULL
    assert.equal((await w.t.db.select().from(advisories).where(eq(advisories.advisoryId, adv!.advisoryId)))[0]!.assignedTo, null)
    assert.equal((await w.t.db.select().from(tenantRecoveryPlans))[0]!.successorId, null)
    assert.equal((await w.t.db.select().from(enrolmentTokens))[0]!.createdBy, null)
    const logs = await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'user.login'))
    assert.equal(logs[0]!.userId, null)
    assert.equal(logs[0]!.actorUsername, 'leaver', 'history keeps the name')
    // CASCADE
    assert.equal((await w.t.db.select().from(mfaRecoveryCodes)).length, 0)
    const notices = await w.t.db.select().from(tenantNotices)
    assert.deepEqual(notices.map((n) => n.body), ['tenant-wide'])
    assert.equal((await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'user.delete'))).length, 1)
  } finally { w.t.close() }
})

test('a user in the ownership history cannot be deleted: 409, nothing changes, the refusal is audited', async () => {
  const w = await world()
  try {
    const u = await seedLogin(w.t.db, { tenantId: w.tenantId, role: 'tenant_user', username: 'heir', email: 'heir@example.com' })
    await w.t.db.insert(auditLogs).values({ userId: u.userId, tenantId: w.tenantId, actionType: 'user.login' })
    await w.t.db.insert(ownershipTransfers).values({
      tenantId: w.tenantId, fromUserId: w.owner.userId, toUserId: u.userId, afterMode: 'stay', status: 'declined', expiresAt: new Date(Date.now() + 1000),
    })
    const res = await callApi(w.env, 'DELETE', w.url(`/users/${u.userId}`), { headers: w.ownerH, body: { ...(await w.step()), confirm_username: 'heir' } })
    assert.equal(res.status, 409)
    assert.match((await json(res)).detail, /ownership history/)
    assert.equal((await w.t.db.select().from(users).where(eq(users.userId, u.userId))).length, 1)
    const log = (await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'user.login')))[0]!
    assert.equal(log.userId, u.userId)
    assert.equal(log.actorUsername, null, 'the rolled-back batch left the audit row alone')
    assert.equal((await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'user.delete_refused'))).length, 1)
  } finally { w.t.close() }
})
