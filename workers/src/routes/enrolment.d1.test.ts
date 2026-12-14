// The install-code routes (routes/enrolment.ts) on D1. Expected values come from the Postgres SQL of fbbbea5
// (the atomic use count with now(), the newest-first list, RETURNING rows).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedTenant, seedUser } from '../db/testing/seed'
import { agents, auditLogs, enrolmentTokens } from '../db/schema.d1'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as Record<string, any>

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'owner' })
  const h = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'owner' })
  const mint = async (body: Record<string, unknown> = { name: 'Laptops' }) => {
    const res = await callApi(env, 'POST', '/api/v1/enrolment/tokens', { headers: h, body })
    return { res, body: await json(res) }
  }
  const enrol = (token: string, body: Record<string, unknown> = {}) =>
    callApi(env, 'POST', '/api/v1/enrolment/enrol', { body: { token, ...body } })
  return { t, env, tenantId, userId, h, mint, enrol }
}

test('enrolment with a valid token creates the agent and asset; a used token is refused', async () => {
  const w = await world()
  try {
    const made = await w.mint({ name: 'Laptops', max_uses: 1, days: 3 })
    assert.equal(made.res.status, 201)
    assert.match(made.body.token, /^[0-9a-f]{64}$/)
    assert.equal(made.body.state, 'active')
    assert.match(made.body.expires_at, ISO)
    assert.match(made.body.created_at, ISO)
    assert.equal(made.body.uses, 0)
    assert.equal(made.body.max_uses, 1)
    // only the hash is stored
    const stored = await w.t.db.select().from(enrolmentTokens)
    assert.equal(stored.length, 1)
    assert.notEqual(stored[0]!.tokenHash, made.body.token)

    const first = await w.enrol(made.body.token, { name: 'pc-01' })
    assert.equal(first.status, 201)
    const out = await json(first)
    assert.equal(out.name, 'pc-01')
    assert.equal(out.kind, 'host')
    assert.match(out.api_key, /^[0-9a-f]+$/)
    const [agent] = await w.t.db.select().from(agents).where(eq(agents.agentId, out.agent_id))
    assert.equal(agent!.tenantId, w.tenantId)
    assert.deepEqual(agent!.config, { enrolled_with: made.body.token_id })
    assert.match(agent!.createdAt.toISOString(), ISO)
    const [tok] = await w.t.db.select().from(enrolmentTokens)
    assert.equal(tok!.uses, 1)
    assert.ok(tok!.lastUsedAt instanceof Date)
    const audits = await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'agent.enrolled'))
    assert.equal(audits.length, 1)
    assert.deepEqual((audits[0]!.newState as any).install_code, 'Laptops')
    assert.equal((audits[0]!.newState as any).uses, 1)

    // the limit of one use is reached: the same code is refused and makes no second agent
    const second = await w.enrol(made.body.token, { name: 'pc-02' })
    assert.equal(second.status, 403)
    assert.equal((await w.t.db.select().from(agents)).length, 1)
    assert.equal((await w.t.db.select().from(enrolmentTokens))[0]!.uses, 1)
  } finally { w.t.close() }
})

test('enrolment refuses an unknown, expired, withdrawn or wrong-kind code', async () => {
  const w = await world()
  try {
    assert.equal((await w.enrol('a'.repeat(64))).status, 403)
    assert.equal((await w.enrol('nothex')).status, 400)
    const a = await w.mint({ name: 'Expiring' })
    // the code ran out a minute ago: the now() check of the atomic count must refuse it too
    w.t.raw.prepare("UPDATE enrolment_tokens SET expires_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-1 minutes')").run()
    assert.equal((await w.enrol(a.body.token)).status, 403)
    const b = await w.mint({ name: 'Phones', kind: 'mobile' })
    assert.equal((await w.enrol(b.body.token, { kind: 'host' })).status, 403)
    const ok = await w.enrol(b.body.token, { kind: 'mobile' })
    assert.equal(ok.status, 201)
    assert.equal((await json(ok)).kind, 'mobile')
    const c = await w.mint({ name: 'Withdrawn' })
    assert.equal((await callApi(w.env, 'DELETE', `/api/v1/enrolment/tokens/${c.body.token_id}`, { headers: w.h })).status, 200)
    assert.equal((await w.enrol(c.body.token)).status, 403)
    assert.equal((await w.t.db.select().from(agents)).length, 1)
  } finally { w.t.close() }
})

test('the token list is newest first, with ISO dates and states, and revoking returns the row', async () => {
  const w = await world()
  try {
    const first = await w.mint({ name: 'First' })
    w.t.raw.prepare("UPDATE enrolment_tokens SET created_at = '2026-01-01T00:00:00.000Z' WHERE name = 'First'").run()
    const second = await w.mint({ name: 'Second', max_uses: 5 })
    const list = await json(await callApi(w.env, 'GET', '/api/v1/enrolment/tokens', { headers: w.h }))
    assert.deepEqual(list.tokens.map((x: any) => x.name), ['Second', 'First'])
    assert.ok(list.tokens.every((x: any) => ISO.test(x.created_at) && ISO.test(x.expires_at)))
    assert.equal(list.tokens[0].last_used_at, null)
    assert.equal(list.tokens[0].revoked_at, null)
    assert.equal('token' in list.tokens[0], false)
    const del = await callApi(w.env, 'DELETE', `/api/v1/enrolment/tokens/${first.body.token_id}`, { headers: w.h })
    const out = await json(del)
    assert.equal(out.state, 'revoked')
    assert.match(out.revoked_at, ISO)
    assert.equal((await callApi(w.env, 'DELETE', `/api/v1/enrolment/tokens/${first.body.token_id}`, { headers: w.h })).status, 404)
    assert.equal((await callApi(w.env, 'DELETE', '/api/v1/enrolment/tokens/not-a-uuid', { headers: w.h })).status, 404)
    const audits = await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'agent.install_code_revoked'))
    assert.equal(audits.length, 1)
    assert.ok(second.body.token_id)
  } finally { w.t.close() }
})
