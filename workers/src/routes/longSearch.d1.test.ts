// Search terms longer than D1's LIKE/GLOB pattern limit (50 bytes) give the rows Neon's ILIKE gave, on every user search.
// D1 refused such a pattern ("LIKE or GLOB pattern too complex"); the shim now refuses it too (db/testing/d1Shim.ts), so
// these requests 500 unless the search matches without a long LIKE pattern (db/d1Sql.ts ciLike).
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { cveFindings, ctiIndicators, integrations, sourceRecords } from '../db/schema.d1'
import { PRESETS } from '../lib/actions'
import { TOOLS, runTool, type ToolUser } from '../mcp/tools'

// A SHA-256: 64 characters, so `%term%` is 66 bytes
const L = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
// The same with one character as `_`: a one-character wildcard in Postgres ILIKE where the code does not escape the text
const W = L.slice(0, 10) + '_' + L.slice(11)
const NOPE = L.slice(0, 63) + 'x'
const json = async (r: Response) => {
  const body = (await r.json()) as any
  assert.equal(r.status, 200, JSON.stringify(body))
  return body
}

async function world() {
  const t = testDb()
  const env = testEnv(t, { REPORTS_BUCKET: { get: async () => null } as never })
  const tenantId = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const get = async (path: string) => json(await callApi(env, 'GET', `/api/v1${path}`, { headers }))
  const long = await seedAsset(t.db, { tenantId, hostname: `srv-${L.toUpperCase()}`, ipAddress: '10.0.0.7', deviceType: 'server' })
  const plain = await seedAsset(t.db, { tenantId, hostname: 'web-01', ipAddress: '10.0.0.5', deviceType: 'server' })
  return { t, env, tenantId, userId, get, long, plain }
}

test('the asset list finds a 64-character hostname or search term, any case, with ILIKE wildcards', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const names = async (qs: string) => (await w.get(`/assets?${qs}`)).items.map((i: any) => i.hostname)
    const want = [`srv-${L.toUpperCase()}`]
    assert.deepEqual(await names(`hostname=${L}`), want)
    assert.deepEqual(await names(`search=${L}`), want)
    assert.deepEqual(await names(`search=${W}`), want)
    assert.deepEqual(await names(`search=${NOPE}`), [])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('the alert list and an alert\'s CVE list find a 64-character term', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const pkg = await seedEvent(w.t.db, { assetId: w.plain, eventType: 'cve_detected', severity: 'high', details: { package_name: `lib-${L}` } } as never)
    await seedEvent(w.t.db, { assetId: w.plain, eventType: 'exposure', severity: 'medium', details: {} } as never)
    const ids = async (q: string) => (await w.get(`/events?q=${q}`)).items.map((i: any) => i.event_id)
    assert.deepEqual(await ids(L.toUpperCase()), [pkg])
    assert.deepEqual(await ids(W), [pkg])
    assert.deepEqual(await ids(NOPE), [])
    for (const cveId of [`CVE-${L}`, 'CVE-B']) {
      await w.t.db.insert(cveFindings).values({ eventId: pkg, assetId: w.plain, cveId, packageName: 'x', severity: 'high' } as never)
    }
    assert.deepEqual((await w.get(`/events/${pkg}/cves?q=${L.toUpperCase()}`)).items.map((i: any) => i.cve_id), [`CVE-${L}`])
    assert.deepEqual((await w.get(`/events/${pkg}/cves?q=${NOPE}`)).items, [])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('the SBOM package search and an SBOM\'s package list find a 64-character name', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    w.t.raw.prepare(`INSERT INTO sboms (sbom_id, asset_id, generated_at) VALUES ('s1', ?, '2026-12-01T00:00:00.000Z')`).run(w.plain)
    for (const n of [`pkg-${L}`, 'openssl']) {
      w.t.raw.prepare(`INSERT INTO dependencies (asset_id, sbom_id, name, version, package_manager) VALUES (?, 's1', ?, '1.0', 'deb')`).run(w.plain, n)
    }
    const search = async (q: string) => (await w.get(`/sboms/packages/search?q=${q}`)).items.map((i: any) => i.name)
    assert.deepEqual(await search(L.toUpperCase()), [`pkg-${L}`])
    assert.deepEqual(await search(W), [], 'the package search escapes the text: _ is a literal there')
    const deps = async (q: string) => (await w.get(`/sboms/s1/dependencies?search=${q}`)).items.map((i: any) => i.name)
    assert.deepEqual(await deps(L.toUpperCase()), [`pkg-${L}`])
    assert.deepEqual(await deps(W), [`pkg-${L}`])
    assert.deepEqual(await deps(NOPE), [])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('the listed-only source records find a 64-character term', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const [reg] = await w.t.db.insert(integrations).values({ tenantId: w.tenantId, kind: 'snipeit', name: 'Register', enabled: true }).returning()
    for (const [ext, name] of [['r1', `rec-${L}`], ['r2', 'laptop']]) {
      await w.t.db.insert(sourceRecords).values({ integrationId: reg!.integrationId, tenantId: w.tenantId, externalId: ext!, data: { status: 'active', name }, hash: ext! })
    }
    const ext = async (q: string) => (await w.get(`/sources/listed?search=${q}`)).items.map((i: any) => i.external_id)
    assert.deepEqual(await ext(L.toUpperCase()), ['r1'])
    assert.deepEqual(await ext(W), [])                                // a typed _ is a literal here (N1), not a wildcard
    assert.deepEqual(await ext(NOPE), [])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('the IoC Feed (value, source and family filters) and the match summary find a 64-character term', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const feed = `Feed-${L}`
    await w.t.db.insert(ctiIndicators).values({ source: feed, indicatorType: 'domain', value: `${L}.example`, malwareFamily: `fam-${L}`, lastSeen: new Date() })
    await w.t.db.insert(ctiIndicators).values({ source: 'ThreatFox', indicatorType: 'domain', value: 'evil.example', malwareFamily: 'Emotet', lastSeen: new Date() })
    const values = async (qs: string) => (await w.get(`/cti/indicators?${qs}`)).items.map((i: any) => i.value)
    assert.deepEqual(await values(`q=${L.toUpperCase()}`), [`${L}.example`])
    assert.deepEqual(await values(`q=${W}`), [`${L}.example`])
    assert.deepEqual(await values(`q=${NOPE}`), [])
    assert.deepEqual(await values(`source=${L}`), [`${L}.example`])
    assert.deepEqual(await values(`family=FAM-${L}`), [`${L}.example`])
    assert.deepEqual(await values(`family=fam-${W}`), [`${L}.example`])
    await seedEvent(w.t.db, { assetId: w.plain, eventType: 'cti_match', severity: 'high', status: 'open', details: { indicator_value: `${L}.example` } } as never)
    await seedEvent(w.t.db, { assetId: w.plain, eventType: 'cti_match', severity: 'low', status: 'open', details: { indicator_value: 'evil.example' } } as never)
    assert.equal((await w.get(`/cti/matches/summary?q=${L.toUpperCase()}`)).matches, 1)
    assert.equal((await w.get(`/cti/matches/summary?q=${W}`)).matches, 1)
    assert.equal((await w.get(`/cti/matches/summary?q=${NOPE}`)).matches, 0)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('the chat tool search_assets finds a 64-character term', async () => {
  const w = await world()
  try {
    const user: ToolUser = { userId: w.userId, role: 'tenant_superadmin', tenantId: w.tenantId, actions: [...new Set(PRESETS.flatMap((p) => p.actions))] }
    const run = (args: unknown) => runTool({ db: w.t.db, env: w.env, user, tenantId: w.tenantId }, TOOLS.find((x) => x.name === 'search_assets')!, args) as Promise<any>
    assert.deepEqual((await run({ query: L })).assets.map((a: any) => a.hostname), [`srv-${L.toUpperCase()}`])
    assert.equal((await run({ query: W })).count, 0, 'the tool escapes the text: _ is a literal there')
    assert.equal((await run({ query: NOPE })).count, 0)
  } finally { w.t.close() }
})
