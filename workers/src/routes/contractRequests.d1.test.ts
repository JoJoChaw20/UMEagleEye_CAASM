// Contract extension requests (routes/contractRequests.ts): the tenant superadmin asks for a later last day, the
// platform superadmin is told and approves (the new last day is set, undoing a contract suspension) or declines
// with a note; the requester is told either way. The ask only: price and paperwork are agreed outside the system.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedTenant, seedUser } from '../db/testing/seed'
import { auditLogs, contractRequests, tenantNotices, tenants } from '../db/schema.d1'
import { addDays, malaysiaDate } from '../../../frontend/src/utils/tenantContract.js'

const json = async (r: Response) => (await r.json()) as Record<string, any>

async function world() {
  const t = testDb()
  const mail: { to: string; subject: string; text: string }[] = []
  const env = testEnv(t, { MAIL_FROM: 'noreply@example.com', EMAIL: { send: async (m: any) => { mail.push(m) } } as never })
  const today = malaysiaDate()
  const a = await seedTenant(t.db, { name: 'Alpha Sdn Bhd', contractEnd: addDays(today, 20) } as never)
  const b = await seedTenant(t.db, { name: 'Bravo' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root', email: 'root@platform.example' })
  const saH = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const boss = await seedUser(t.db, { tenantId: a, role: 'tenant_superadmin', username: 'alpha-boss', email: 'boss@alpha.example' })
  const bossH = await authHeaders(env, { userId: boss, role: 'tenant_superadmin', tenantId: a, username: 'alpha-boss' })
  const staff = await seedUser(t.db, { tenantId: a, role: 'tenant_user', username: 'alpha-staff' })
  const staffH = await authHeaders(env, { userId: staff, role: 'tenant_user', tenantId: a, username: 'alpha-staff' })
  const bBoss = await seedUser(t.db, { tenantId: b, role: 'tenant_superadmin', username: 'bravo-boss' })
  const bBossH = await authHeaders(env, { userId: bBoss, role: 'tenant_superadmin', tenantId: b, username: 'bravo-boss' })
  const call = (method: string, path: string, headers: Record<string, string>, body?: unknown) =>
    callApi(env, method, `/api/v1${path}`, { headers, body })
  const tenant = async (id: string) => (await t.db.select().from(tenants).where(eq(tenants.tenantId, id)))[0]!
  const audits = async () => (await t.db.select().from(auditLogs)).map((r) => r.actionType)
  return { t, env, mail, today, a, b, sa, saH, boss, bossH, staffH, bBossH, call, tenant, audits }
}

test('the tenant superadmin asks for a later last day; the platform superadmin is told; one open request at a time', async () => {
  const w = await world()
  try {
    const ask = (body: unknown, h = w.bossH, id = w.a) => w.call('POST', `/tenants/${id}/contract-requests`, h, body)
    const later = addDays(w.today, 385)
    assert.equal((await ask({ requested_end: later }, w.staffH)).status, 403, 'the tenant superadmin only')
    assert.equal((await ask({ requested_end: later }, w.bBossH)).status, 403, 'of that tenant')
    assert.equal((await ask({ requested_end: later }, w.saH)).status, 403, 'not the platform superadmin')
    assert.equal((await ask({ requested_end: '2027-02-30' })).status, 400, 'a real date')
    assert.equal((await ask({ requested_end: addDays(w.today, 20) })).status, 400, 'later than the current last day')
    assert.equal((await ask({ requested_end: addDays(w.today, 6 * 366) })).status, 400, 'at most 5 years ahead')
    assert.equal((await ask({ requested_end: later, message: 'x'.repeat(1001) })).status, 400, 'a message of 1,000 characters at most')

    const r = await ask({ requested_end: later, message: 'Renewing for another year; PO to follow.' })
    assert.equal(r.status, 201)
    const created = await json(r)
    assert.equal(created.request.status, 'open')
    assert.equal(created.request.requested_end, later)
    assert.equal(created.request.current_end, addDays(w.today, 20))
    assert.equal((await ask({ requested_end: addDays(later, 1) })).status, 409, 'one open request at a time')

    // the platform superadmin gets an email naming the tenant, the dates and the message
    assert.equal(w.mail.length, 1)
    assert.equal(w.mail[0]!.to, 'root@platform.example')
    assert.match(w.mail[0]!.subject, /Alpha Sdn Bhd/)
    assert.match(w.mail[0]!.text, /PO to follow/)
    assert.ok((await w.audits()).includes('contract.extension_requested'))

    // both see it: the tenant superadmin its own tenant's requests, the platform superadmin any tenant's
    for (const h of [w.bossH, w.saH]) {
      const list = await json(await w.call('GET', `/tenants/${w.a}/contract-requests`, h))
      assert.equal(list.requests.length, 1)
      assert.equal(list.requests[0].requested_by, 'alpha-boss')
    }
    assert.equal((await w.call('GET', `/tenants/${w.a}/contract-requests`, w.bBossH)).status, 403)
    assert.equal((await w.call('GET', `/tenants/${w.a}/contract-requests`, w.staffH)).status, 403)
    // the Tenants page shows the open request on its row
    const rows = (await json(await w.call('GET', '/tenants', w.saH))).tenants
    assert.equal(rows.find((x: any) => x.tenant_id === w.a).extension_request.requested_end, later)
    assert.equal(rows.find((x: any) => x.tenant_id === w.b).extension_request, null)

    // withdrawn by the tenant superadmin: it can ask again
    assert.equal((await w.call('POST', `/tenants/${w.a}/contract-requests/${created.request.request_id}/withdraw`, w.bossH)).status, 200)
    assert.equal((await w.call('POST', `/tenants/${w.a}/contract-requests/${created.request.request_id}/withdraw`, w.bossH)).status, 409, 'only an open one')
    assert.equal((await ask({ requested_end: later })).status, 201)
  } finally { w.t.close() }
})

test('a tenant with no last day has nothing to extend', async () => {
  const w = await world()
  try {
    assert.equal((await w.call('POST', `/tenants/${w.b}/contract-requests`, w.bBossH, { requested_end: addDays(w.today, 100) })).status, 409)
  } finally { w.t.close() }
})

test('approved: the new last day is set (undoing a contract suspension) and the requester is told', async () => {
  const w = await world()
  try {
    const later = addDays(w.today, 385)
    const { request } = await json(await w.call('POST', `/tenants/${w.a}/contract-requests`, w.bossH, { requested_end: later }))
    const decide = (what: string, body: unknown, h = w.saH, id = request.request_id) => w.call('POST', `/tenants/${w.a}/contract-requests/${id}/${what}`, h, body)
    assert.equal((await decide('approve', {}, w.bossH)).status, 403, 'the platform superadmin only')
    // the contract ran out meanwhile and the night suspended the tenant
    await w.t.db.update(tenants).set({ contractEnd: addDays(w.today, -40), isActive: false, suspensionReason: 'contract',
      deletionDueAt: new Date(Date.now() + 50 * 86_400_000), deletionRequestedBy: 'contract', deletionReason: 'Contract ended' }).where(eq(tenants.tenantId, w.a))
    assert.equal((await decide('approve', { contract_end: addDays(w.today, -1) })).status, 400, 'a last day still ahead')
    const shorter = addDays(w.today, 200)
    const r = await decide('approve', { contract_end: shorter, note: 'Six months agreed' })
    assert.equal(r.status, 200)
    const t = await w.tenant(w.a)
    assert.equal(t.contractEnd, shorter, 'the platform superadmin may set another date than the one asked for')
    assert.equal(t.isActive, true)
    assert.equal(t.suspensionReason, null)
    assert.equal(t.deletionDueAt, null)
    const [row] = await w.t.db.select().from(contractRequests)
    assert.equal(row!.status, 'approved')
    assert.equal(row!.approvedEnd, shorter)
    assert.equal(row!.decidedBy, w.sa)
    assert.equal(row!.decisionNote, 'Six months agreed')
    assert.equal((await decide('decline', { note: 'x' })).status, 409, 'decided once')
    // the requester: an email and a notice of their own
    const toBoss = w.mail.filter((m) => m.to === 'boss@alpha.example')
    assert.equal(toBoss.length, 1)
    assert.match(toBoss[0]!.text, /approved/)
    const notices = await w.t.db.select().from(tenantNotices).where(eq(tenantNotices.userId, w.boss))
    assert.equal(notices.length, 1)
    assert.equal(notices[0]!.kind, 'contract_request')
    const audits = await w.audits()
    assert.ok(audits.includes('contract.extension_approved'))
    assert.ok(audits.includes('tenant.contract'))
  } finally { w.t.close() }
})

test('declined with a note; the requester is told; a request of another tenant is not found', async () => {
  const w = await world()
  try {
    const { request } = await json(await w.call('POST', `/tenants/${w.a}/contract-requests`, w.bossH, { requested_end: addDays(w.today, 385) }))
    assert.equal((await w.call('POST', `/tenants/${w.b}/contract-requests/${request.request_id}/decline`, w.saH, { note: 'x' })).status, 404)
    assert.equal((await w.call('POST', `/tenants/${w.a}/contract-requests/${request.request_id}/decline`, w.saH, { note: ' ' })).status, 400, 'a note')
    assert.equal((await w.call('POST', `/tenants/${w.a}/contract-requests/${request.request_id}/decline`, w.saH, { note: 'Please contact us about pricing first' })).status, 200)
    assert.equal((await w.tenant(w.a)).contractEnd, addDays(w.today, 20), 'the contract unchanged')
    const list = await json(await w.call('GET', `/tenants/${w.a}/contract-requests`, w.bossH))
    assert.equal(list.requests[0].status, 'declined')
    assert.equal(list.requests[0].decision_note, 'Please contact us about pricing first')
    assert.match(w.mail.find((m) => m.to === 'boss@alpha.example')!.text, /pricing first/)
    assert.ok((await w.audits()).includes('contract.extension_declined'))
  } finally { w.t.close() }
})
