// Spreadsheet lists on D1 (routes/spreadsheets.ts). The upload that applies rows goes through
// syncIntegration, which belongs to the integrations area; here the guarded paths of the upload are run.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedTenant, seedUser } from '../db/testing/seed'
import { integrations } from '../db/schema.d1'

const json = async (r: Response) => (await r.json()) as any

test('spreadsheet lists: create, reuse a name in any case, list newest first, remove only a never-applied one', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const otherTenant = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
    const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
    const call = (method: string, path: string, body?: unknown) => callApi(env, method, `/api/v1/spreadsheets${path}`, { headers, body })

    const first = await call('POST', '', { name: 'Asset list' })
    assert.equal(first.status, 201)
    const a = await json(first)
    assert.equal(a.existing, false)
    const again = await json(await call('POST', '', { name: 'ASSET LIST' }))
    assert.deepEqual([again.spreadsheet_id, again.name, again.existing], [a.spreadsheet_id, 'Asset list', true])
    const b = await json(await call('POST', '', { name: 'Printers' }))
    assert.equal((await call('POST', '', { name: '' })).status, 400)

    // the list is newest first; one that was applied carries its counts and file name
    await t.db.update(integrations).set({ updatedAt: new Date(Date.now() - 60_000), lastSyncAt: new Date(), lastCounts: { created: 3 } as never, settings: { file_name: 'a.csv' } }).where(eq(integrations.integrationId, a.spreadsheet_id))
    const list = await json(await call('GET', ''))
    assert.deepEqual(list.spreadsheets.map((s: any) => s.name), ['Printers', 'Asset list'])
    assert.deepEqual(list.spreadsheets[1].last_counts, { created: 3 })
    assert.equal(list.spreadsheets[1].file_name, 'a.csv')
    assert.match(list.spreadsheets[1].last_upload_at, /^\d{4}-\d{2}-\d{2}T/)
    assert.equal(list.spreadsheets[0].last_upload_at, null)

    assert.equal((await call('DELETE', `/${a.spreadsheet_id}`)).status, 409, 'an applied list stays')
    assert.equal((await call('DELETE', `/${b.spreadsheet_id}`)).status, 200)
    assert.equal((await json(await call('GET', ''))).spreadsheets.length, 1)

    // the upload: unknown list, and a file with no rows
    assert.equal((await call('POST', `/${crypto.randomUUID()}/upload`, { csv: 'x' })).status, 404)
    const empty = await call('POST', `/${a.spreadsheet_id}/upload`, { csv: '' })
    assert.equal(empty.status, 400)
    assert.ok((await json(empty)).parse)

    // another tenant sees nothing of it
    const otherUser = await seedUser(t.db, { tenantId: otherTenant, role: 'tenant_superadmin', username: 'other' })
    const oh = await authHeaders(env, { userId: otherUser, role: 'tenant_superadmin', tenantId: otherTenant, username: 'other' })
    assert.deepEqual((await json(await callApi(env, 'GET', '/api/v1/spreadsheets', { headers: oh }))).spreadsheets, [])
    assert.equal((await callApi(env, 'POST', `/api/v1/spreadsheets/${a.spreadsheet_id}/upload`, { headers: oh, body: { csv: 'x' } })).status, 404)
  } finally { t.close() }
})
