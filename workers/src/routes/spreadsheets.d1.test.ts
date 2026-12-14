// Spreadsheet lists on D1 (routes/spreadsheets.ts). The upload that applies rows goes through
// syncIntegration (services/integrationSync.ts); the success path is tested at the end of this file.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedTenant, seedUser } from '../db/testing/seed'
import { assetAddresses, assets, auditLogs, integrations, sourceRecords } from '../db/schema.d1'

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

async function sheetWorld() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  await env.KV_CACHE.put(`relationships:rebuilding:${tenantId}`, '1')
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const call = (method: string, path: string, body?: unknown) => callApi(env, method, `/api/v1/spreadsheets${path}`, { headers, body })
  const sheet = await json(await call('POST', '', { name: 'Register' }))
  return { t, env, tenantId, call, id: sheet.spreadsheet_id as string }
}

test('a spreadsheet upload previews, then applies: rows become assets, an address matches a device, a second upload changes nothing', async () => {
  const w = await sheetWorld()
  try {
    const known = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'printer-1', ipAddress: '10.0.0.9' })
    await w.t.db.insert(assetAddresses).values({ assetId: known, tenantId: w.tenantId, ipAddress: '10.0.0.9' })
    const csv = ['Name,Serial number,Asset tag,IP address,Owner,Status',
      'Laptop A,SNA1,TAG-A,,alice@example.com,In use', 'Laptop B,SNB1,TAG-B,,bob@example.com,In stock', 'Printer,,,10.0.0.9,,Active'].join('\n')
    const preview = await json(await w.call('POST', `/${w.id}/upload`, { csv, file_name: 'reg.csv' }))
    assert.equal(preview.applied, false)
    assert.deepEqual([preview.parse.rows, preview.parse.read, preview.parse.error_count], [3, 3, 0])
    assert.deepEqual([preview.summary.ok, preview.summary.added, preview.summary.assets_created, preview.summary.listed_matched], [true, 3, 2, 1])
    assert.equal((await w.t.db.select().from(sourceRecords)).length, 0, 'a preview writes nothing')
    assert.equal((await w.t.db.select().from(assets)).length, 1)

    const res = await w.call('POST', `/${w.id}/upload`, { csv, file_name: 'reg.csv', apply: true })
    assert.equal(res.status, 200)
    const applied = await json(res)
    assert.equal(applied.applied, true)
    assert.deepEqual([applied.summary.ok, applied.summary.records, applied.summary.added, applied.summary.assets_created, applied.summary.purged], [true, 3, 3, 2, 0])
    const all = await w.t.db.select().from(assets).where(eq(assets.tenantId, w.tenantId))
    assert.deepEqual(all.map((a) => a.hostname).sort(), ['Laptop A', 'Laptop B', 'printer-1'])
    const a = all.find((x) => x.hostname === 'Laptop A')!
    assert.deepEqual([a.owner, a.assetTag, a.serialNumber, a.lifecycle, a.inMyAssets], ['alice@example.com', 'TAG-A', 'SNA1', 'in_use', true])
    assert.equal(all.find((x) => x.hostname === 'Laptop B')!.lifecycle, 'in_stock')
    const recs = await w.t.db.select().from(sourceRecords)
    assert.equal(recs.find((r) => r.externalId.includes('Printer') || (r.data as any).name === 'Printer')!.assetId, known, 'the address matched the device that holds it')
    const [sheet] = await w.t.db.select().from(integrations).where(eq(integrations.integrationId, w.id))
    assert.deepEqual([sheet!.settings, sheet!.lastSyncOk], [{ file_name: 'reg.csv' }, true])
    const audits = await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'spreadsheet.upload'))
    assert.equal(audits.length, 1)
    assert.equal((audits[0]!.newState as any).file_name, 'reg.csv')
    // the list shows the counts
    const list = await json(await w.call('GET', ''))
    assert.equal(list.spreadsheets[0].file_name, 'reg.csv')
    assert.equal(list.spreadsheets[0].last_counts.assets_created, 2)

    // the same file again: nothing is added or changed
    const again = await json(await w.call('POST', `/${w.id}/upload`, { csv, file_name: 'reg.csv', apply: true }))
    assert.deepEqual([again.summary.added, again.summary.changed, again.summary.removed, again.summary.assets_created, again.summary.assets_updated], [0, 0, 0, 0, 0])
    assert.equal((await w.t.db.select().from(assets).where(eq(assets.tenantId, w.tenantId))).length, 3)
  } finally { w.t.close() }
})

test('a spreadsheet upload at its largest (20,000 rows) stays inside 1,000 statements, 5,000 new assets at a time', async () => {
  const w = await sheetWorld()
  try {
    const rows = ['Name,Serial number,Asset tag,Owner,Location']
    for (let i = 0; i < 20_000; i++) rows.push(`host-${i},SN${String(i).padStart(6, '0')},TAG-${i},user${i}@example.com,Floor ${i % 9}`)
    const csv = rows.join('\n')
    const from = w.t.stats.statements
    const res = await w.call('POST', `/${w.id}/upload`, { csv, file_name: 'big.csv', apply: true })
    assert.equal(res.status, 200)
    const body = await json(res)
    const used = w.t.stats.statements - from
    assert.deepEqual([body.parse.read, body.summary.records, body.summary.added, body.summary.assets_created], [20_000, 20_000, 20_000, 5000])
    assert.ok(used < 130, `${used} statements for a 20,000 row upload (the invocation allows 1,000)`)
    assert.equal((await w.t.db.select().from(assets).where(eq(assets.tenantId, w.tenantId))).length, 5000)
    // the next upload of the same file makes the next 5,000 (the records already exist)
    const from2 = w.t.stats.statements
    const next = await json(await w.call('POST', `/${w.id}/upload`, { csv, file_name: 'big.csv', apply: true }))
    assert.deepEqual([next.summary.added, next.summary.assets_created], [0, 5000])
    assert.ok(w.t.stats.statements - from2 < 130, `${w.t.stats.statements - from2} statements for the second upload`)
  } finally { w.t.close() }
})
