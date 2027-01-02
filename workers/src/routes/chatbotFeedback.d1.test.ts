// POST /chatbot/feedback (Plan B): thumbs up or down on an answer, stored without the question or answer text.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedTenant, seedUser } from '../db/testing/seed'
import { kbFeedback } from '../db/schema.d1'

test('a rating is stored once per answer; a bad rating is refused; it needs a signed-in chatbot user', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
    const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
    const body = { answer_key: '1735689600000', rating: 'up', tools: ['search_knowledge'], sources: [{ type: 'knowledge', key: 'kb-001' }] }
    assert.equal((await callApi(env, 'POST', '/api/v1/chatbot/feedback', { headers, body })).status, 204)
    assert.equal((await callApi(env, 'POST', '/api/v1/chatbot/feedback', { headers, body: { ...body, rating: 'down' } })).status, 204)
    const rows = await t.db.select().from(kbFeedback)
    assert.equal(rows.length, 1)
    assert.equal(rows[0]!.rating, 'down')
    assert.equal((await callApi(env, 'POST', '/api/v1/chatbot/feedback', { headers, body: { ...body, rating: 'meh' } })).status, 400)
    assert.equal((await callApi(env, 'POST', '/api/v1/chatbot/feedback', { headers, body: { ...body, question: 'secret text' } })).status, 400, 'no question text accepted')
    assert.equal((await callApi(env, 'POST', '/api/v1/chatbot/feedback', { body })).status, 401)
  } finally { t.close() }
})

test('the Knowledge review API is gone for everyone, the platform superadmin included', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
    const headers = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
    assert.equal((await callApi(env, 'GET', '/api/v1/knowledge/review', { headers })).status, 404)
    assert.equal((await callApi(env, 'DELETE', '/api/v1/knowledge/learned/1', { headers })).status, 404)
    assert.equal((await callApi(env, 'POST', '/api/v1/knowledge/learn', { headers })).status, 404)
  } finally { t.close() }
})
