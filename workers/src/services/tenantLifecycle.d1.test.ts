// A tenant's end (services/tenantLifecycle.ts, routes/tenants.ts): the platform superadmin's deletion of a deactivated
// tenant (confirmed with its name, the password and an MFA code, and a reason; due 30 days later, cancellable), the
// contract rule (frontend/src/utils/tenantContract.js: suspended 30 days after the end, deleted 90 days after), and
// the purge itself: every row of the tenant in every table that hangs off it, its reports and their records, its
// users' personal details; the tenant row stays as the record that it existed, and its audit log stays.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { TEST_PASSWORD, freshCode, seedAsset, seedEvent, seedEverySource, seedLogin, seedTenant, seedUser } from '../db/testing/seed'
import { agents, auditLogs, tenants, users } from '../db/schema.d1'
import { NO_PASSWORD_HASH } from '../lib/auth'
import { addDays, malaysiaDate, malaysiaMidnightIso } from '../../../frontend/src/utils/tenantContract.js'
import { applyContracts, purgeTenant } from './tenantLifecycle'

const json = async (r: Response) => (await r.json()) as Record<string, any>
const DAY = 86_400_000

/** Tenants A (its boss, and in the purge tests one row in every source table) and B; the platform superadmin's login. */
async function world() {
  const t = testDb()
  const objects = new Map<string, ArrayBuffer>()
  const env = testEnv(t, { REPORTS_BUCKET: {
    put: async (key: string, buf: ArrayBuffer) => { objects.set(key, buf) },
    get: async (key: string) => (objects.has(key) ? { arrayBuffer: async () => objects.get(key)! } : null),
    delete: async (keys: string | string[]) => { for (const k of [keys].flat()) objects.delete(k) },
    list: async ({ prefix = '' }: { prefix?: string } = {}) => ({ objects: [...objects.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key })), truncated: false }),
  } as never })
  // tenant B: a device with an alert, an agent and a user, which must all survive tenant A's purge
  const b = await seedTenant(t.db, { name: 'Bravo' })
  const bAsset = await seedAsset(t.db, { tenantId: b, hostname: 'b-01' })
  await seedEvent(t.db, { assetId: bAsset, eventType: 'exposure', severity: 'high' })
  await t.db.insert(agents).values({ tenantId: b, name: 'b-agent', apiKeyHash: 'k' })
  await seedUser(t.db, { tenantId: b, role: 'tenant_user', username: 'b-user' })
  const a = await seedTenant(t.db, { name: 'Alpha Sdn Bhd' })
  const sa = await seedLogin(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saH = await authHeaders(env, { userId: sa.userId, role: 'superadmin', tenantId: null, username: 'root' })
  const boss = await seedLogin(t.db, { tenantId: a, role: 'tenant_superadmin', username: 'alpha-boss', email: 'boss@alpha.example' } as never)
  const bossH = await authHeaders(env, { userId: boss.userId, role: 'tenant_superadmin', tenantId: a, username: 'alpha-boss' })
  const call = (method: string, path: string, opts: { headers?: Record<string, string>; body?: unknown } = {}) =>
    callApi(env, method, `/api/v1${path}`, { headers: opts.headers ?? saH, body: opts.body })
  const set = (id: string, v: Partial<typeof tenants.$inferInsert>) => t.db.update(tenants).set(v).where(eq(tenants.tenantId, id))
  const tenant = async (id: string) => (await t.db.select().from(tenants).where(eq(tenants.tenantId, id)))[0]!
  return { t, env, objects, a, b, sa, saH, boss, bossH, call, set, tenant }
}

/** Row counts of every ordinary table. */
function counts(t: ReturnType<typeof testDb>): Record<string, number> {
  const names = (t.raw.prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '%_fts%'`).all() as { name: string }[]).map((r) => r.name)
  return Object.fromEntries(names.map((n) => [n, (t.raw.prepare(`SELECT count(*) AS n FROM "${n}"`).get() as { n: number }).n]))
}

test('the purge removes every row of the tenant, its reports and its users\' personal details, and nothing of another tenant', async () => {
  const w = await world()
  try {
    const before = counts(w.t)   // tenant B's rows only, beside tenant A's empty row and its boss
    await seedEverySource(w.t.db, w.a)
    await w.t.db.insert(auditLogs).values({ tenantId: w.a, userId: w.boss.userId, actionType: 'asset.create', targetEntity: 'x' })
    for (const [id, key] of [[w.a, `reports/${w.a}/report_weekly_1.pdf`], [w.a, 'weekly_2026-12-14_to_2026-12-20_aaaaaaaa.pdf'], [w.b, `reports/${w.b}/report_weekly_2.pdf`]] as const) {
      w.objects.set(key, new ArrayBuffer(4))
      await w.env.KV_CACHE.put(`report:${key.split('/').pop()}`, JSON.stringify({ filename: key.split('/').pop(), r2_key: key, tenant_id: id, report_type: 'weekly', created_at: new Date().toISOString(), status: 'completed' }))
    }
    w.objects.set(`reports/${w.a}/orphan.pdf`, new ArrayBuffer(1))   // a file whose record is gone

    const r = await purgeTenant(w.env, w.t.db, w.a)
    assert.equal(r.done, true)

    const after = counts(w.t)
    for (const [table, n] of Object.entries(after)) {
      if (['tenants', 'users', 'audit_logs', 'cti_indicators'].includes(table)) continue
      assert.equal(n, before[table], `${table}: only tenant B's rows are left`)
    }
    // the threat feeds' indicators (no tenant) are everyone's: they stay; none of the tenant's own is left
    assert.equal(after.cti_indicators, before.cti_indicators! + 2)
    assert.equal((w.t.raw.prepare('SELECT count(*) AS n FROM cti_indicators WHERE tenant_id = ?').get(w.a) as { n: number }).n, 0)
    assert.deepEqual([...w.objects.keys()], [`reports/${w.b}/report_weekly_2.pdf`], 'its reports gone, B\'s kept')
    assert.equal(await w.env.KV_CACHE.get('report:report_weekly_1.pdf'), null)
    assert.ok(await w.env.KV_CACHE.get('report:report_weekly_2.pdf'))

    const [u] = await w.t.db.select().from(users).where(eq(users.userId, w.boss.userId))
    assert.deepEqual([u!.username, u!.email, u!.passwordHash, u!.totpSecret, u!.mfaEnabled, u!.isActive, u!.googleId],
      [`deleted-${w.boss.userId}`, null, NO_PASSWORD_HASH, null, false, false, null], 'personal details gone, the row kept for the audit log')
    const gone = await w.tenant(w.a)
    assert.equal(gone.name, 'Alpha Sdn Bhd', 'the record that it existed keeps its name')
    assert.equal(gone.slug, `deleted-${w.a}`, 'its slug is free for a new tenant')
    assert.ok(gone.deletedAt)
    assert.equal(gone.isActive, false)
    const trail = await w.t.db.select().from(auditLogs).where(eq(auditLogs.tenantId, w.a))
    assert.ok(trail.some((x) => x.actionType === 'asset.create'), 'its audit log is kept')
    assert.ok(trail.some((x) => x.actionType === 'tenant.deleted'))
  } finally { w.t.close() }
})

test('a purge bigger than one run\'s budget carries on where it stopped', async () => {
  const w = await world()
  try {
    await seedEverySource(w.t.db, w.a)
    const first = await purgeTenant(w.env, w.t.db, w.a, { budget: 3 })
    assert.equal(first.done, false)
    assert.equal((await w.tenant(w.a)).deletedAt, null, 'not marked deleted until it is done')
    let r = first
    for (let i = 0; i < 50 && !r.done; i++) r = await purgeTenant(w.env, w.t.db, w.a, { budget: 3 })
    assert.equal(r.done, true)
    assert.ok((await w.tenant(w.a)).deletedAt)
  } finally { w.t.close() }
})

test('the contract rule: suspended 30 days after the end with its deletion due on day 90; grace and open contracts untouched', async () => {
  const w = await world()
  try {
    const now = new Date('2027-08-01T02:00:00Z')
    const today = malaysiaDate(now)
    const grace = await seedTenant(w.t.db, { name: 'In grace', contractEnd: addDays(today, -10) })
    const open = await seedTenant(w.t.db, { name: 'Open' })
    const manual = await seedTenant(w.t.db, { name: 'Off by hand', contractEnd: addDays(today, -40), isActive: false, deactivatedAt: new Date(now.getTime() - 50 * DAY) })
    const asked = await seedTenant(w.t.db, { name: 'Asked', contractEnd: addDays(today, -40), isActive: false, deletionDueAt: new Date(now.getTime() + 3 * DAY), deletionRequestedBy: w.sa.userId, deletionReason: 'asked' })
    const end = addDays(today, -31)
    await w.set(w.a, { contractEnd: end })

    const r = await applyContracts(w.t.db, now)
    assert.deepEqual(r, { suspended: 1, scheduled: 2 })
    const x = await w.tenant(w.a)
    assert.deepEqual([x.isActive, x.suspensionReason, x.deletionRequestedBy, x.deletionReason], [false, 'contract', 'contract', `Contract ended on ${end}`])
    assert.equal(x.deletionDueAt!.toISOString(), malaysiaMidnightIso(addDays(end, 90)))
    assert.ok(x.deactivatedAt)
    assert.equal((await w.tenant(grace)).isActive, true)
    assert.equal((await w.tenant(open)).isActive, true)
    const m = await w.tenant(manual)
    assert.deepEqual([m.suspensionReason, m.deletionRequestedBy], [null, 'contract'], 'deactivated by hand: stays so, and its contract deletion is planned')
    assert.equal((await w.tenant(asked)).deletionReason, 'asked', 'an earlier deletion request is not replaced')
    assert.deepEqual(await applyContracts(w.t.db, now), { suspended: 0, scheduled: 0 }, 'once only')
  } finally { w.t.close() }
})

test('the platform superadmin asks for the deletion of a deactivated tenant, confirmed; due in 30 days; cancellable', async () => {
  const w = await world()
  try {
    const ask = async (body: Record<string, unknown>, headers = w.saH) => w.call('POST', `/tenants/${w.a}/deletion`, { headers, body })
    const good = async () => ({ confirm_name: 'Alpha Sdn Bhd', password: TEST_PASSWORD, code: await freshCode(w.t.db, w.sa.userId, w.sa.secret), reason: 'Customer left' })
    assert.equal((await ask(await good())).status, 409, 'an active tenant is deactivated first')
    assert.equal((await w.call('PATCH', `/tenants/${w.a}`, { body: { is_active: false } })).status, 200)
    // another tenant's superadmin (tenant A's own are signed out: it is deactivated)
    const bBoss = await seedUser(w.t.db, { tenantId: w.b, role: 'tenant_superadmin', username: 'bravo-boss' })
    const bBossH = await authHeaders(w.env, { userId: bBoss, role: 'tenant_superadmin', tenantId: w.b, username: 'bravo-boss' })
    assert.equal((await ask(await good(), bBossH)).status, 403, 'the platform superadmin only')
    assert.equal((await ask({ ...(await good()), confirm_name: 'Alpha' })).status, 400, 'the name typed exactly')
    assert.equal((await ask({ ...(await good()), reason: ' ' })).status, 400, 'a reason')
    assert.equal((await ask({ ...(await good()), password: 'wrong' })).status, 401, 'the password and code')

    const before = Date.now()
    const res = await ask(await good())
    assert.equal(res.status, 200)
    const body = await json(res)
    const due = Date.parse(body.deletion_due_at)
    assert.ok(due >= before + 30 * DAY - 1000 && due <= Date.now() + 30 * DAY + 1000, '30 days from now')
    const x = await w.tenant(w.a)
    assert.deepEqual([x.deletionRequestedBy, x.deletionReason], [w.sa.userId, 'Customer left'])
    const listed = (await json(await w.call('GET', '/tenants'))).tenants.find((t: any) => t.tenant_id === w.a)
    assert.equal(listed.deletion_due_at, body.deletion_due_at)
    assert.equal(listed.deletion_reason, 'Customer left')

    assert.equal((await w.call('DELETE', `/tenants/${w.a}/deletion`)).status, 200)
    assert.equal((await w.tenant(w.a)).deletionDueAt, null)
    const actions = (await w.t.db.select().from(auditLogs).where(eq(auditLogs.tenantId, w.a))).map((l) => l.actionType)
    for (const a of ['tenant.deactivate', 'tenant.deletion_requested', 'tenant.deletion_cancelled']) assert.ok(actions.includes(a), a)
  } finally { w.t.close() }
})

test('reactivating cancels a deletion; a tenant whose contract has run out needs a later end date first', async () => {
  const w = await world()
  try {
    await w.set(w.a, { isActive: false, deletionDueAt: new Date(Date.now() + DAY), deletionRequestedBy: w.sa.userId, deletionReason: 'x' })
    assert.equal((await w.call('PATCH', `/tenants/${w.a}`, { body: { is_active: true } })).status, 200)
    const x = await w.tenant(w.a)
    assert.deepEqual([x.isActive, x.deletionDueAt, x.deactivatedAt], [true, null, null])

    const end = addDays(malaysiaDate(), -40)
    await w.set(w.a, { isActive: false, suspensionReason: 'contract', contractEnd: end, deletionDueAt: new Date(Date.now() + 50 * DAY), deletionRequestedBy: 'contract', deletionReason: `Contract ended on ${end}` })
    const refused = await w.call('PATCH', `/tenants/${w.a}`, { body: { is_active: true } })
    assert.equal(refused.status, 409)
    assert.match((await json(refused)).detail, /contract ended/i)
  } finally { w.t.close() }
})

test('contract dates: the platform superadmin sets them; a later end date undoes the contract\'s suspension and deletion', async () => {
  const w = await world()
  try {
    const put = (body: unknown, headers = w.saH) => w.call('PUT', `/tenants/${w.a}/contract`, { headers, body })
    assert.equal((await put({ contract_start: '2027-01-01', contract_end: '2027-12-31' }, w.bossH)).status, 403)
    assert.equal((await put({ contract_start: '2027-01-01', contract_end: '2027-02-30' })).status, 400)
    assert.equal((await put({ contract_start: '2027-06-01', contract_end: '2027-01-31' })).status, 400, 'the end after the start')
    const ok = await put({ contract_start: '2027-01-01', contract_end: '2027-12-31' })
    assert.equal(ok.status, 200)
    assert.deepEqual([(await json(ok)).contract_end, (await json(await w.call('GET', `/tenants/${w.a}`, { headers: w.bossH }))).contract.end], ['2027-12-31', '2027-12-31'], 'the tenant sees its own dates')

    const end = addDays(malaysiaDate(), -40)
    await w.set(w.a, { contractEnd: end, isActive: false, suspensionReason: 'contract', deactivatedAt: new Date(), deletionDueAt: new Date(Date.now() + 50 * DAY), deletionRequestedBy: 'contract', deletionReason: 'x' })
    const renewed = await put({ contract_start: '2027-01-01', contract_end: addDays(malaysiaDate(), 365) })
    assert.equal(renewed.status, 200)
    const x = await w.tenant(w.a)
    assert.deepEqual([x.isActive, x.suspensionReason, x.deletionDueAt, x.deactivatedAt], [true, null, null, null])

    // deactivated by hand and asked for by hand: a renewal leaves both to the platform superadmin
    await w.set(w.a, { isActive: false, suspensionReason: null, deletionDueAt: new Date(Date.now() + DAY), deletionRequestedBy: w.sa.userId })
    await put({ contract_start: null, contract_end: null })
    assert.deepEqual([(await w.tenant(w.a)).isActive, (await w.tenant(w.a)).deletionRequestedBy], [false, w.sa.userId])
  } finally { w.t.close() }
})

test('a deleted tenant is no longer listed and cannot be changed', async () => {
  const w = await world()
  try {
    await w.set(w.a, { isActive: false, deletedAt: new Date() })
    assert.equal((await json(await w.call('GET', '/tenants'))).tenants.some((t: any) => t.tenant_id === w.a), false)
    assert.equal((await w.call('PATCH', `/tenants/${w.a}`, { body: { is_active: true } })).status, 404)
    assert.equal((await w.call('PUT', `/tenants/${w.a}/contract`, { body: { contract_start: null, contract_end: '2030-01-01' } })).status, 404)
  } finally { w.t.close() }
})

test('the tenant\'s users see a banner while the contract is ending or in its grace', async () => {
  const w = await world()
  try {
    const user = await seedUser(w.t.db, { tenantId: w.a, role: 'tenant_user', username: 'alpha-user' })
    const h = await authHeaders(w.env, { userId: user, role: 'tenant_user', tenantId: w.a, username: 'alpha-user' })
    const banner = async () => (await json(await w.call('GET', '/notices', { headers: h })) as unknown as any[]).find((n) => n.kind === 'contract')
    assert.equal(await banner(), undefined)
    await w.set(w.a, { contractEnd: addDays(malaysiaDate(), 10) })
    const n = await banner()
    assert.match(n.body, /contract ends on .* \(in 10 days\)/)
    assert.equal(n.personal, false, 'not dismissable')
  } finally { w.t.close() }
})
