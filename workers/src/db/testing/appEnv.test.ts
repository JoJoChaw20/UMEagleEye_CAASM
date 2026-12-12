import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from './sqliteDb'
import { authHeaders, callApi, testEnv } from './appEnv'
import { seedTenant, seedUser } from './seed'

test('authHeaders for a seeded user passes the auth middleware on D1', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'alice' })
    const res = await callApi(env, 'GET', '/api/v1/auth/me', { headers: await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'alice' }) })
    assert.equal(res.status, 200)
    assert.equal(((await res.json()) as { username: string }).username, 'alice')
    assert.equal((await callApi(env, 'GET', '/api/v1/auth/me')).status, 401)
  } finally { t.close() }
})
