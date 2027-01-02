// routes/sbom.ts on D1. Expected values come from the Postgres code of 3583cf4 (7-parameter 500-row dependency inserts,
// LATERAL joins in /computers, ILIKE in the search, `|| ::jsonb` baseline merge, inArray lists of tenant assets).
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { agents, assets, cveFindings, dependencies, events, sboms, scanResults } from '../db/schema.d1'

before(() => { mock.method(console, 'log', () => {}); mock.method(console, 'warn', () => {}) })
after(() => { mock.restoreAll() })

const json = async (r: Response) => (await r.json()) as Record<string, any>
const KEY = 'agent-key-for-the-test'
const sha = async (s: string) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))).map((b) => b.toString(16).padStart(2, '0')).join('')
type T = ReturnType<typeof testDb>
const BUDGET = 1000

/** A tenant with a signed-in superadmin, one computer (asset + agent bound to it) and a running SBOM scan of it. */
async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  await env.KV_CACHE.put(`relationships:rebuilding:${tenantId}`, '1')
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'owner' })
  const h = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'owner' })
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'pc-01', ipAddress: '10.0.0.5', criticalityScore: 5 })
  const agent = (await t.db.insert(agents).values({ tenantId, name: 'pc-01', apiKeyHash: await sha(KEY), kind: 'host', hostAssetId: assetId, status: 'online',
    lastHeartbeat: new Date() }).returning())[0]!
  const stored = new Map<string, string>()
  ;(env as any).REPORTS_BUCKET = {
    put: async (k: string, v: string) => { stored.set(k, v) },
    get: async (k: string) => (stored.has(k) ? { body: stored.get(k) } : null),
    delete: async (k: string) => { stored.delete(k) },
  }
  const scan = async (o: Partial<typeof scanResults.$inferInsert> = {}) =>
    (await t.db.insert(scanResults).values({ agentId: agent.agentId, tenantId, scanType: 'sbom', subnet: assetId, status: 'running', rawResults: [], ...o }).returning())[0]!
  const asAgent = (method: string, path: string, body?: unknown) =>
    callApi(env, method, `/api/v1/sboms${path}`, { body, headers: { Authorization: `Bearer ${KEY}`, 'X-Agent-ID': agent.agentId } })
  const asUser = (method: string, path: string, body?: unknown) => callApi(env, method, `/api/v1/sboms${path}`, { body, headers: h })
  return { t, env, tenantId, userId, h, assetId, agent, scan, asAgent, asUser, stored }
}
type W = Awaited<ReturnType<typeof world>>

const comps = (n: number) => Array.from({ length: n }, (_, i) => ({
  type: 'library', name: `pkg-${String(i % 1500).padStart(4, '0')}`, version: `1.${Math.floor(i / 1500)}.${i % 7}`,
  purl: i % 5 === 0 ? undefined : `pkg:${i % 2 ? 'deb' : 'npm'}/pkg-${i % 1500}@1.0`,
  licenses: i % 3 === 0 ? [{ license: { id: 'MIT' } }] : undefined,
}))
const doc = (components: unknown[]) => ({ bomFormat: 'CycloneDX', specVersion: '1.5', metadata: { tools: { components: [{ name: 'syft', version: '1.0' }] } }, components })
const ingestBody = (w: W, scanId: string, components: unknown[], extra: Record<string, unknown> = {}) =>
  ({ agent_id: w.agent.agentId, scan_id: scanId, sbom: doc(components), ...extra })

test('the agent routes check the agent key before the body is read: a wrong key on a malformed body is a 401, not a 400', async () => {
  const w = await world()
  try {
    for (const path of ['/agent-start', '/ingest', '/ingest-cve']) {
      const noKey = await callApi(w.env, 'POST', `/api/v1/sboms${path}`, { body: { not: 'valid' } })
      assert.equal(noKey.status, 401, `${path} without a key`)
      const wrong = await callApi(w.env, 'POST', `/api/v1/sboms${path}`,
        { body: { not: 'valid' }, headers: { Authorization: 'Bearer wrong', 'X-Agent-ID': w.agent.agentId } })
      assert.equal(wrong.status, 401, `${path} with a wrong key`)
      // the right key reaches the validator, which refuses the body
      assert.equal((await w.asAgent('POST', path, { not: 'valid' })).status, 400, `${path} with the right key`)
    }
  } finally { w.t.close() }
})

test('an SBOM upload of 2,000 components stays within the D1 limits and lists back in Neon order', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const scan = await w.scan()
    const components = [...comps(2000), { type: 'operating-system', name: 'debian', version: '12' }, { type: 'file', name: 'f', version: '1' }, { type: 'library', name: 'noversion' }]
    const from = w.t.stats.statements
    const res = await w.asAgent('POST', '/ingest', ingestBody(w, scan.scanId, components, { scope: ['/usr'], run: { mode: 'full', seconds: 3, folders: 2, listed: 2, unchanged: 0, kept: [], missing: [] } }))
    assert.equal(res.status, 201, JSON.stringify(await res.clone().json()))
    const body = await json(res)
    assert.equal(body.dependencies_inserted, 2000, 'operating-system, file and unversioned components are left out')
    assert.equal(body.stored_in_r2, true)
    assert.equal(body.baseline_packages_completed, 0)
    const used = w.t.stats.statements - from
    assert.ok(used < 25, `${used} statements for 2,000 components (14 measured)`)
    assert.deepEqual(errors.messages, [])

    // the scan record completes with the count
    const [done] = await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, scan.scanId))
    assert.deepEqual([done!.status, done!.hostsDiscovered, done!.failureReason], ['completed', 2000, null])
    assert.ok(done!.completedAt instanceof Date)

    // listed back: name, version, then id; paged
    const sbomId = body.sbom_id as string
    const p1 = await json(await w.asUser('GET', `/${sbomId}/dependencies?limit=1000&page=1`))
    const p2 = await json(await w.asUser('GET', `/${sbomId}/dependencies?limit=1000&page=2`))
    assert.equal(p1.total, 2000)
    assert.equal(p1.items.length, 1000)
    assert.equal(p2.items.length, 1000)
    const all = [...p1.items, ...p2.items]
    const key = (d: any) => [d.name, d.version]
    for (let i = 1; i < all.length; i++) {
      const [a, b] = [all[i - 1], all[i]]
      const cmp = key(a).join('\u0000') < key(b).join('\u0000') ? -1 : key(a).join('\u0000') === key(b).join('\u0000') ? (a.dependency_id < b.dependency_id ? -1 : 1) : 1
      assert.ok(cmp < 0, `row ${i} out of order: ${a.name}@${a.version} then ${b.name}@${b.version}`)
    }
    assert.equal(new Set(all.map((d: any) => d.dependency_id)).size, 2000)
    const mit = all.find((d: any) => Array.isArray(d.licenses))
    assert.deepEqual(mit.licenses, ['MIT'], 'licences come back as a JSON array of names')
    assert.ok(all.some((d: any) => d.licenses === null))
    assert.ok(all.some((d: any) => d.package_manager === null && d.purl === null), 'a package with no purl has no package manager')
    assert.deepEqual(new Set(all.map((d: any) => d.package_manager)), new Set([null, 'deb', 'npm']))
    // the package-manager filter counts every package of the SBOM, whatever the filter
    const pm = await json(await w.asUser('GET', `/${sbomId}/dependencies?package_manager=system&limit=5`))
    assert.equal(pm.total, 400)
    assert.deepEqual(new Set(pm.package_managers.map((x: any) => x.package_manager)), new Set(['deb', 'npm', 'system']))
    assert.deepEqual(pm.package_managers.map((x: any) => x.count), [...pm.package_managers.map((x: any) => x.count)].sort((a, b) => b - a))
    assert.equal(pm.package_managers.reduce((n: number, x: any) => n + x.count, 0), 2000)
    assert.ok(pm.items.every((d: any) => d.package_manager === null))
    // search: case-insensitive, wildcard characters of the person's text act as in ILIKE
    const s1 = await json(await w.asUser('GET', `/${sbomId}/dependencies?search=PKG-000&limit=1000`))
    assert.ok(s1.total > 0 && s1.items.every((d: any) => d.name.startsWith('pkg-000')))
    const s2 = await json(await w.asUser('GET', `/${sbomId}/dependencies?search=pkg-00_1`))
    assert.ok(s2.total > 0 && s2.items.every((d: any) => /^pkg-00.1$/.test(d.name)))
  } finally { errors.restore(); w.t.close() }
})

test('an upload at the largest SBOM stays inside 1,000 statements', async () => {
  const w = await world()
  try {
    const scan = await w.scan()
    // no cap in the schema: the request body is the limit. 50,000 components is about 10 MB of CycloneDX.
    const n = 50_000
    await w.t.db.update(assets).set({ baselineState: { ports: [22], packages_known: false } as never }).where(eq(assets.assetId, w.assetId))
    const from = w.t.stats.statements
    const res = await w.asAgent('POST', '/ingest', ingestBody(w, scan.scanId, Array.from({ length: n }, (_, i) => ({
      type: 'library', name: `package-${i}`, version: `${i % 9}.0`, purl: `pkg:npm/package-${i}@${i % 9}.0`, licenses: [{ license: { id: 'MIT' } }],
    }))))
    assert.equal(res.status, 201)
    const body = await json(res)
    assert.equal(body.dependencies_inserted, n)
    assert.equal(body.baseline_packages_completed, 0, 'a package map over 1 MB is not merged into the asset row (D1 rows hold 2 MB)')
    const used = w.t.stats.statements - from
    assert.ok(used < 130, `${used} statements for ${n} components (110 measured: 100 dependency chunks of 500 rows, the rest fixed; the invocation allows ${BUDGET})`)
    const [{ c }] = w.t.raw.prepare('SELECT count(*) AS c FROM dependencies').all() as any
    assert.equal(Number(c), n)
    const [a] = await w.t.db.select().from(assets).where(eq(assets.assetId, w.assetId))
    assert.deepEqual(a!.baselineState, { ports: [22], packages_known: false, packages_skipped: { packages: n, bytes: (a!.baselineState as any).packages_skipped.bytes } }, 'the rest is untouched, and the skip is marked')
    assert.ok((a!.baselineState as any).packages_skipped.bytes > 1_000_000)
  } finally { w.t.close() }
})

test('R2 down and a document over one D1 value: the packages are stored, the document is left out and the summary says so; no 500', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    ;(w.env as any).REPORTS_BUCKET.put = async () => { throw new Error('R2 down') }
    const scan = await w.scan()
    const big = Array.from({ length: 2000 }, (_, i) => ({ ...comps(2000)[i]!, description: 'd'.repeat(1000) }))     // 2 MB of CycloneDX
    const res = await w.asAgent('POST', '/ingest', ingestBody(w, scan.scanId, big))
    assert.equal(res.status, 201)
    const out = await json(res)
    assert.equal(out.dependencies_inserted, 2000); assert.equal(out.stored_in_r2, false)
    const [row] = await w.t.db.select().from(sboms).where(eq(sboms.assetId, w.assetId))
    const raw = row!.rawData as any
    assert.equal(raw.components, undefined)
    assert.equal(raw.stored_in, 'omitted'); assert.equal(raw.document_omitted, true); assert.ok(raw.document_bytes > 1_500_000); assert.equal(raw.component_count, 2000)
    assert.ok(Buffer.byteLength(JSON.stringify(raw)) < 5_000)
    const meta = await json(await w.asUser('GET', `/${out.sbom_id}`))
    assert.equal(meta.stored_in_r2, false); assert.equal(meta.component_count, 2000)
    const dl = await w.asUser('GET', `/${out.sbom_id}/download`)
    assert.equal(dl.status, 404)
    assert.match((await json(dl)).detail, /too large/)
  } finally { errors.restore(); w.t.close() }
})

test('an upload replaces the asset\'s earlier SBOM, completes an unknown baseline, and keeps the document in the database when R2 fails', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    await w.t.db.update(assets).set({ baselineState: { ports: [22, 80], hostname: 'pc-01', packages_known: false } as never }).where(eq(assets.assetId, w.assetId))
    const first = await w.scan()
    const r1 = await json(await w.asAgent('POST', '/ingest', ingestBody(w, first.scanId, comps(10))))
    assert.equal(r1.baseline_packages_completed > 0, true)
    const [a] = await w.t.db.select().from(assets).where(eq(assets.assetId, w.assetId))
    const base = a!.baselineState as any
    assert.deepEqual(base.ports, [22, 80], 'the rest of the baseline is untouched')
    assert.equal(base.hostname, 'pc-01')
    assert.equal(base.packages_known, true)
    assert.equal(typeof base.packages, 'object')
    assert.equal(Object.keys(base.packages).length, 10)
    // a second upload: the first SBOM and its packages are gone (cascade); the baseline is known so it is not rewritten
    const second = await w.scan()
    ;(w.env as any).REPORTS_BUCKET.put = async () => { throw new Error('R2 down') }
    const r2 = await json(await w.asAgent('POST', '/ingest', ingestBody(w, second.scanId, comps(3))))
    assert.equal(r2.stored_in_r2, false)
    assert.equal(r2.baseline_packages_completed, 0)
    const rows = await w.t.db.select().from(sboms).where(eq(sboms.assetId, w.assetId))
    assert.equal(rows.length, 1)
    assert.equal(rows[0]!.sbomId, r2.sbom_id)
    assert.equal(rows[0]!.r2Path, null)
    assert.equal(((rows[0]!.rawData as any).components as unknown[]).length, 3, 'the whole document is kept in the database')
    const text = (w.t.raw.prepare('SELECT raw_data AS r FROM sboms WHERE sbom_id = ?').get(r2.sbom_id) as { r: string }).r
    assert.equal(text, JSON.stringify(doc(comps(3))), 'stored byte for byte as sent')
    assert.equal((await w.t.db.select().from(dependencies).where(eq(dependencies.assetId, w.assetId))).length, 3)
    // the download serves the database copy
    const dl = await w.asUser('GET', `/${r2.sbom_id}/download`)
    assert.equal(dl.status, 200)
    assert.equal((await json(dl)).components.length, 3)
    assert.ok(errors.messages.some((m) => /R2 put failed/.test(m)))
    assert.deepEqual(errors.unexpected([/R2 put failed/]), [])
  } finally { errors.restore(); w.t.close() }
})

test('ingest guards: credentials, cancelled scan, foreign scan, missing asset', async () => {
  const w = await world()
  try {
    const scan = await w.scan()
    const call = (headers: Record<string, string>, body: unknown) => callApi(w.env, 'POST', '/api/v1/sboms/ingest', { body, headers })
    assert.equal((await call({}, ingestBody(w, scan.scanId, []))).status, 401)
    assert.equal((await call({ Authorization: 'Bearer wrong', 'X-Agent-ID': w.agent.agentId }, ingestBody(w, scan.scanId, []))).status, 401)
    assert.equal((await w.asAgent('POST', '/ingest', ingestBody(w, crypto.randomUUID(), []))).status, 404)
    const cancelled = await w.scan({ status: 'cancelled' })
    assert.equal((await w.asAgent('POST', '/ingest', ingestBody(w, cancelled.scanId, []))).status, 409)
    const other = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'other' })
    const foreign = await w.scan({ subnet: other })
    assert.equal((await w.asAgent('POST', '/ingest', ingestBody(w, foreign.scanId, []))).status, 409)
    // an agent not bound to a computer
    const loose = (await w.t.db.insert(agents).values({ tenantId: w.tenantId, name: 'loose', apiKeyHash: await sha(KEY), kind: 'host' }).returning())[0]!
    const res = await callApi(w.env, 'POST', '/api/v1/sboms/agent-start', { body: { trigger: 'schedule' }, headers: { Authorization: `Bearer ${KEY}`, 'X-Agent-ID': loose.agentId } })
    assert.equal(res.status, 409)
    // an upload with no components still completes
    const ok = await w.asAgent('POST', '/ingest', ingestBody(w, scan.scanId, []))
    assert.equal(ok.status, 201)
    assert.equal((await json(ok)).dependencies_inserted, 0)
  } finally { w.t.close() }
})

test('agent-start and agent-status: schedule run, queued job, replaced pending jobs, stale job for another device', async () => {
  const w = await world()
  try {
    // a scheduled full run creates a record and cancels the pending job
    const pending = await w.scan({ status: 'pending' })
    const start = await w.asAgent('POST', '/agent-start', { trigger: 'schedule', mode: 'full' })
    assert.equal(start.status, 201)
    const { scan_id } = await json(start)
    const [rec] = await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, scan_id))
    assert.deepEqual([rec!.status, rec!.subnet, rec!.scanType, rec!.networkInfo], ['running', w.assetId, 'sbom', { sbom_mode: 'full' }])
    const [cancelled] = await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, pending.scanId))
    assert.deepEqual([cancelled!.status, cancelled!.failureReason], ['cancelled', 'Replaced by a scheduled full SBOM run'])
    assert.ok(cancelled!.completedAt instanceof Date)
    // a quick run leaves the pending job alone
    const job = await w.scan({ status: 'pending' })
    assert.equal((await w.asAgent('POST', '/agent-start', { trigger: 'schedule', mode: 'quick' })).status, 201)
    assert.equal((await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, job.scanId)))[0]!.status, 'pending')
    // the queued job is marked running; a second start is refused
    const go = await w.asAgent('POST', '/agent-start', { trigger: 'dashboard', scan_id: job.scanId, mode: 'quick' })
    assert.deepEqual(await json(go), { scan_id: job.scanId, status: 'running' })
    const [running] = await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, job.scanId))
    assert.deepEqual(running!.networkInfo, { sbom_mode: 'quick' })
    assert.equal((await w.asAgent('POST', '/agent-start', { trigger: 'dashboard', scan_id: job.scanId })).status, 409)
    // a job for another device fails and says so
    const other = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'other' })
    const foreign = await w.scan({ status: 'pending', subnet: other })
    assert.equal((await w.asAgent('POST', '/agent-start', { trigger: 'dashboard', scan_id: foreign.scanId })).status, 409)
    const [failed] = await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, foreign.scanId))
    assert.equal(failed!.status, 'failed')
    assert.match(failed!.failureReason!, /different device/)
    assert.equal((await w.asAgent('POST', '/agent-start', { trigger: 'dashboard', scan_id: crypto.randomUUID() })).status, 404)
    // status
    assert.deepEqual(await json(await w.asAgent('GET', `/agent-status/${job.scanId}`)), { status: 'running' })
    assert.equal((await w.asAgent('GET', `/agent-status/${crypto.randomUUID()}`)).status, 404)
    assert.equal((await callApi(w.env, 'GET', `/api/v1/sboms/agent-status/${job.scanId}`, {})).status, 401)
  } finally { w.t.close() }
})

/** n computers of one tenant, each with an SBOM of 2 packages (one statement per table, the test's own seeding). */
function bulkComputers(t: T, tenantId: string, n: number, prefix = 'host') {
  t.raw.prepare(`INSERT INTO assets (asset_id, tenant_id, hostname, ip_address)
    WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?)
    SELECT '${prefix}-' || i, ?, '${prefix}' || i, '10.9.' || (i / 256) || '.' || (i % 256) FROM n`).run(n, tenantId)
  t.raw.prepare(`INSERT INTO sboms (sbom_id, asset_id, raw_data, generated_at)
    SELECT 's-' || asset_id, asset_id, '{"component_count":2,"scope":["/a"]}', '2026-12-01T00:00:00.000Z' FROM assets WHERE asset_id LIKE '${prefix}-%'`).run()
  t.raw.prepare(`INSERT INTO dependencies (asset_id, sbom_id, name, version, package_manager)
    SELECT asset_id, 's-' || asset_id, 'zlib', '1', 'deb' FROM assets WHERE asset_id LIKE '${prefix}-%'
    UNION ALL SELECT asset_id, 's-' || asset_id, 'curl', '2', NULL FROM assets WHERE asset_id LIKE '${prefix}-%'`).run()
}

test('list, stats and get over a tenant with more than 100 computers; another tenant sees none of it', async () => {
  const w = await world()
  try {
    bulkComputers(w.t, w.tenantId, 150)
    const other = await seedTenant(w.t.db)
    bulkComputers(w.t, other, 3, 'foreign')
    const list = await json(await w.asUser('GET', '?page_size=100&page=1'))
    assert.equal(list.total, 150)
    assert.equal(list.items.length, 100)
    const item = list.items[0]
    assert.deepEqual(Object.keys(item).sort(), ['asset_hostname', 'asset_id', 'asset_ip', 'component_count', 'format', 'format_version', 'generated_at', 'generated_by', 'run', 'scope', 'sbom_id', 'stored_in_r2', 'tool_used'].sort())
    assert.match(item.asset_hostname, /^host\d+$/)
    assert.equal(item.component_count, 2)
    assert.deepEqual(item.scope, ['/a'])
    assert.equal(item.stored_in_r2, false)
    assert.equal(item.generated_at, '2026-12-01T00:00:00.000Z')
    const page2 = await json(await w.asUser('GET', '?page_size=100&page=2'))
    assert.equal(page2.items.length, 50)
    const one = await json(await w.asUser('GET', `?asset_id=host-7`))
    assert.deepEqual([one.total, one.items.length], [1, 1])

    const stats = await json(await w.asUser('GET', '/stats/summary'))
    assert.deepEqual(stats, { total_sboms: 150, total_dependencies: 300, assets_scanned: 150, by_package_manager: { deb: 150, system: 150 }, latest_scan: '2026-12-01T00:00:00.000Z' })
    // a tenant with no computers: zeros
    const nobody = await seedTenant(w.t.db)
    const uid = await seedUser(w.t.db, { tenantId: nobody, role: 'tenant_superadmin', username: 'nobody' })
    const nh = await authHeaders(w.env, { userId: uid, role: 'tenant_superadmin', tenantId: nobody, username: 'nobody' })
    const empty = await json(await callApi(w.env, 'GET', '/api/v1/sboms/stats/summary', { headers: nh }))
    assert.deepEqual(empty, { total_sboms: 0, total_dependencies: 0, assets_scanned: 0, by_package_manager: {}, latest_scan: null })
    assert.deepEqual(await json(await callApi(w.env, 'GET', '/api/v1/sboms', { headers: nh })), { items: [], total: 0, page: 1, page_size: 15 })

    // one SBOM, metadata and the other tenant's refused
    const got = await json(await w.asUser('GET', `/s-host-1`))
    assert.deepEqual([got.sbom_id, got.asset_id, got.component_count, got.generated_by], ['s-host-1', 'host-1', 2, null])
    assert.equal((await w.asUser('GET', '/s-foreign-1')).status, 404)
    assert.equal((await w.asUser('GET', '/s-foreign-1/dependencies')).status, 404)
    assert.equal((await w.asUser('GET', '/s-foreign-1/download')).status, 404)
    // the download of an SBOM kept in the database, and one whose file is gone from R2
    w.t.raw.prepare(`UPDATE sboms SET r2_path = 'gone.json', raw_data = '{"stored_in":"r2"}' WHERE sbom_id = 's-host-2'`).run()
    assert.equal((await w.asUser('GET', '/s-host-2/download')).status, 404)
    assert.equal((await w.asUser('GET', '/s-host-1/download')).status, 200)
    // a superadmin sees every tenant's, and can narrow to one
    const sid = await seedUser(w.t.db, { tenantId: null, role: 'superadmin', username: 'root' })
    const sh = await authHeaders(w.env, { userId: sid, role: 'superadmin', tenantId: null, username: 'root' })
    const all = await json(await callApi(w.env, 'GET', '/api/v1/sboms?page_size=1', { headers: sh }))
    assert.equal(all.total, 153)
    const narrowed = await json(await callApi(w.env, 'GET', `/api/v1/sboms?tenant_id=${other}`, { headers: sh }))
    assert.equal(narrowed.total, 3)
    const gstats = await json(await callApi(w.env, 'GET', '/api/v1/sboms/stats/summary', { headers: sh }))
    assert.equal(gstats.total_sboms, 153)
    assert.equal((await json(await callApi(w.env, 'GET', `/api/v1/sboms/stats/summary?tenant_id=${other}`, { headers: sh }))).total_dependencies, 6)
    assert.equal((await callApi(w.env, 'GET', '/api/v1/sboms/s-foreign-1', { headers: sh })).status, 200)
  } finally { w.t.close() }
})

test('active SBOM scans: only pending and running, newest first, scoped to the tenant', async () => {
  const w = await world()
  try {
    const old = await w.scan({ status: 'pending', startedAt: new Date(Date.now() - 3600_000) })
    const now = await w.scan({ status: 'running' })
    await w.scan({ status: 'completed' })
    await w.scan({ scanType: 'active', status: 'running', subnet: '10.0.0.0/24' })
    const otherTenant = await seedTenant(w.t.db)
    await w.t.db.insert(scanResults).values({ tenantId: otherTenant, scanType: 'sbom', status: 'running', subnet: 'x', rawResults: [] })
    const res = await json(await w.asUser('GET', '/scans/active'))
    assert.deepEqual(res.items.map((i: any) => i.scan_id), [now.scanId, old.scanId])
    assert.deepEqual(Object.keys(res.items[0]).sort(), ['asset_id', 'completed_at', 'failure_reason', 'scan_id', 'started_at', 'status'])
    assert.equal(res.items[0].asset_id, w.assetId)
    assert.equal(res.items[0].completed_at, null)
    assert.match(res.items[0].started_at, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/)
  } finally { w.t.close() }
})

test('/computers: one row per computer with its latest SBOM, CVE and package counts, latest job; typed JSON; NULL hostnames last', async () => {
  const w = await world()
  try {
    // pc-01 (agent + SBOM + alerts + job); a computer with an SBOM but no agent; an agent with no SBOM; a retired agent's computer; a phone agent
    const t0 = new Date('2026-12-01T00:00:00.000Z'), t1 = new Date('2026-12-02T00:00:00.000Z')
    w.t.raw.prepare(`INSERT INTO sboms (sbom_id, asset_id, raw_data, generated_at, format_version) VALUES ('old', ?, '{"component_count":1}', ?, '1.4')`).run(w.assetId, t0.toISOString())
    w.t.raw.prepare(`INSERT INTO sboms (sbom_id, asset_id, raw_data, generated_at, format_version) VALUES ('new', ?, ?, ?, '1.5')`)
      .run(w.assetId, JSON.stringify({ stored_in: 'r2', component_count: 7, scope: ['/usr', '/opt'], generated_by: 'syft 1.0', run: { mode: 'quick', seconds: 2 } }), t1.toISOString())
    const noAgent = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'Zeta' })
    w.t.raw.prepare(`INSERT INTO sboms (sbom_id, asset_id, raw_data, generated_at) VALUES ('z', ?, '{"components":[{},{},{}]}', ?)`).run(noAgent, t1.toISOString())
    const bare = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'alpha' })
    await w.t.db.insert(agents).values({ tenantId: w.tenantId, name: 'alpha', apiKeyHash: 'x', kind: 'host', hostAssetId: bare })
    const nameless = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: null, ipAddress: '10.1.1.1' })
    await w.t.db.insert(agents).values({ tenantId: w.tenantId, name: 'n', apiKeyHash: 'x', kind: 'host', hostAssetId: nameless })
    const retired = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'retired' })
    await w.t.db.insert(agents).values({ tenantId: w.tenantId, name: 'r', apiKeyHash: 'x', kind: 'host', hostAssetId: retired, retiredAt: new Date() })
    const phone = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'phone' })
    await w.t.db.insert(agents).values({ tenantId: w.tenantId, name: 'p', apiKeyHash: 'x', kind: 'mobile', hostAssetId: phone })
    // two agents on pc-01: the latest heartbeat wins, a never-heard-from agent loses
    await w.t.db.insert(agents).values({ tenantId: w.tenantId, name: 'pc-01-silent', apiKeyHash: 'x', kind: 'host', hostAssetId: w.assetId, lastHeartbeat: null })
    // alerts: package alerts (events) and findings
    // e1 exploited (P2, KEV); e2 a high past its 30 days; a P4 (judged unlikely here) past its 7-day review is no late fix
    const e1 = await seedEvent(w.t.db, { assetId: w.assetId, severity: 'critical', details: { shape: 'package', kev: true } })
    const e2 = await seedEvent(w.t.db, { assetId: w.assetId, severity: 'high', details: { shape: 'package' }, firstSeen: new Date(Date.now() - 40 * 86400_000) })
    await seedEvent(w.t.db, { assetId: w.assetId, severity: 'high', status: 'resolved', details: { shape: 'package' } })
    await seedEvent(w.t.db, { assetId: w.assetId, severity: 'medium', details: { shape: 'package', ai_triage: { exploitability: 'unlikely_on_this_host' } }, firstSeen: new Date(Date.now() - 40 * 86400_000) })
    const f = (eventId: string, cveId: string, sev: 'critical' | 'high', over: Partial<typeof cveFindings.$inferInsert> = {}) =>
      ({ eventId, assetId: w.assetId, cveId, packageName: 'p' + cveId, severity: sev, ...over })
    await w.t.db.insert(cveFindings).values([f(e1, 'CVE-1', 'critical', { kev: true }), f(e1, 'CVE-2', 'high'), f(e2, 'CVE-3', 'high'),
      f(e2, 'CVE-1', 'critical', { packageName: 'other', kev: true }), f(e2, 'CVE-9', 'high', { dismissed: true }), f(e2, 'CVE-8', 'high', { fixedAt: new Date() })])
    // jobs: the latest one per computer, with its mode
    await w.scan({ status: 'completed', startedAt: new Date(Date.now() - 7200_000), networkInfo: { sbom_mode: 'full' } })
    const job = await w.scan({ status: 'running', networkInfo: { sbom_mode: 'quick' } })

    const res = await json(await w.asUser('GET', '/computers'))
    assert.equal(res.stale_hours > 0, true)
    // ordering: lower(coalesce(hostname, ip)): 10.1.1.1, alpha, pc-01, retired, zeta ... (phone and retired-agent computers appear only with
    // an SBOM or an open package alert)
    assert.deepEqual(res.items.map((i: any) => i.hostname), [null, 'alpha', 'pc-01', 'Zeta'])
    // a computer whose SBOM is gone but whose package alert is open is listed, so the page counts what the Alerts page shows
    await seedEvent(w.t.db, { assetId: retired, severity: 'high', details: { shape: 'package' } })
    const again = await json(await w.asUser('GET', '/computers'))
    const r = again.items.find((i: any) => i.hostname === 'retired')
    assert.deepEqual([r?.sbom, r?.packages.open, r?.state], [null, 1, 'none'])
    const pc = res.items.find((i: any) => i.hostname === 'pc-01')
    assert.equal(pc.asset_id, w.assetId)
    assert.equal(pc.agent.name, 'pc-01', 'the agent that spoke last')
    assert.equal(pc.agent.status, 'online')
    assert.match(pc.agent.last_heartbeat, /^\d{4}-\d{2}-\d{2}T/)
    assert.deepEqual(Object.keys(pc.sbom).sort(), ['component_count', 'format', 'format_version', 'generated_at', 'generated_by', 'run', 'sbom_id', 'scope', 'tool_used'])
    assert.equal(pc.sbom.sbom_id, 'new')
    assert.strictEqual(pc.sbom.component_count, 7)
    assert.deepEqual(pc.sbom.scope, ['/usr', '/opt'])
    assert.deepEqual(pc.sbom.run, { mode: 'quick', seconds: 2 }, 'a JSON object, not text')
    assert.equal(pc.sbom.generated_by, 'syft 1.0')
    assert.deepEqual(pc.cves, { open: 3, critical: 1, high: 2, kev: 1 })
    assert.deepEqual(pc.packages, { open: 3, critical: 1, high: 1, exploited: 1, overdue: 1, unassigned: 3, exploited_unassigned: 1, overdue_unassigned: 1 })
    assert.equal(res.sla_policy.kev_exposed, 168, 'the targets in force, hours')
    assert.deepEqual(pc.job, { scan_id: job.scanId, status: 'running', failure_reason: null, started_at: pc.job.started_at, completed_at: null, mode: 'quick' })
    assert.equal(typeof pc.cves.open, 'number')
    const zeta = res.items.find((i: any) => i.hostname === 'Zeta')
    assert.equal(zeta.agent, null)
    assert.strictEqual(zeta.sbom.component_count, 3, 'counted from the components of an old, database-held document')
    assert.deepEqual([zeta.sbom.run, zeta.sbom.scope, zeta.sbom.generated_by], [null, [], null])
    assert.deepEqual([zeta.cves, zeta.packages, zeta.job], [{ open: 0, critical: 0, high: 0, kev: 0 }, { open: 0, critical: 0, high: 0, exploited: 0, overdue: 0, unassigned: 0, exploited_unassigned: 0, overdue_unassigned: 0 }, null])
    const alpha = res.items.find((i: any) => i.hostname === 'alpha')
    assert.equal(alpha.sbom, null)
    assert.equal(typeof alpha.state, 'string')
    // a signed-in user of another tenant sees none of these
    const otherTenant = await seedTenant(w.t.db)
    const uid = await seedUser(w.t.db, { tenantId: otherTenant, role: 'tenant_superadmin', username: 'o2' })
    const oh = await authHeaders(w.env, { userId: uid, role: 'tenant_superadmin', tenantId: otherTenant, username: 'o2' })
    assert.deepEqual((await json(await callApi(w.env, 'GET', '/api/v1/sboms/computers', { headers: oh }))).items, [])
    // a superadmin: every tenant, or one
    const sid = await seedUser(w.t.db, { tenantId: null, role: 'superadmin', username: 'root' })
    const sh = await authHeaders(w.env, { userId: sid, role: 'superadmin', tenantId: null, username: 'root' })
    assert.equal((await json(await callApi(w.env, 'GET', '/api/v1/sboms/computers', { headers: sh }))).items.length, 5)
    assert.equal((await json(await callApi(w.env, 'GET', `/api/v1/sboms/computers?tenant_id=${otherTenant}`, { headers: sh }))).items.length, 0)
  } finally { w.t.close() }
})

test('/computers lists every computer, no cap: the tiles add the rows up', async () => {
  const w = await world()
  try {
    bulkComputers(w.t, w.tenantId, 520)
    const res = await json(await w.asUser('GET', '/computers'))
    assert.equal(res.items.length, 521, "the 520 and the world's own computer")
    assert.deepEqual(res.items.slice(0, 3).map((i: any) => i.hostname), ['host0', 'host1', 'host10'], 'text order, not numeric')
  } finally { w.t.close() }
})

test('package search: exact name first, contains otherwise, latest SBOM only, version filter, wildcards in the text are literal, NULL hostnames last', async () => {
  const w = await world()
  try {
    const mk = async (hostname: string | null, inMy: boolean) => seedAsset(w.t.db, { tenantId: w.tenantId, hostname, ipAddress: '10.2.0.' + Math.floor(Math.random() * 200), inMyAssets: inMy })
    const a = await mk('web-b', true), b = await mk('web-a', false), c = await mk(null, true)
    const add = (asset: string, sbomId: string, at: string, deps: [string, string][]) => {
      w.t.raw.prepare(`INSERT INTO sboms (sbom_id, asset_id, generated_at) VALUES (?, ?, ?)`).run(sbomId, asset, at)
      for (const [n, v] of deps) w.t.raw.prepare(`INSERT INTO dependencies (asset_id, sbom_id, name, version, package_manager, purl) VALUES (?, ?, ?, ?, 'deb', ?)`).run(asset, sbomId, n, v, `pkg:deb/${n}@${v}`)
    }
    add(a, 'a-old', '2026-11-01T00:00:00.000Z', [['openssl', '1.0']])
    add(a, 'a-new', '2026-12-01T00:00:00.000Z', [['openssl', '3.0'], ['libssl-dev', '3.0'], ['OpenSSL-extra', '1']])
    add(b, 'b', '2026-12-01T00:00:00.000Z', [['openssl', '3.0'], ['my_pkg', '1'], ['myXpkg', '1'], ['100%', '1'], ['100abc', '1']])
    add(c, 'c', '2026-12-01T00:00:00.000Z', [['openssl', '3.0']])
    const search = (q: string, extra = '') => w.asUser('GET', `/packages/search?q=${encodeURIComponent(q)}${extra}`)
    const r = await json(await search('OPENSSL'))
    // exact (case-insensitive) matches first, then by name, version, hostname with NULL last
    assert.deepEqual(r.items.map((i: any) => `${i.name}@${i.version}@${i.hostname}`),
      ['openssl@3.0@web-a', 'openssl@3.0@web-b', 'openssl@3.0@null', 'libssl-dev@3.0@web-b'].filter((x) => !x.startsWith('libssl')).concat(['OpenSSL-extra@1@web-b']))
    assert.equal(r.total, 4)
    assert.equal(r.assets, 3)
    assert.equal(r.truncated, false)
    assert.equal(r.items.some((i: any) => i.version === '1.0'), false, 'an older SBOM is not searched')
    const row = r.items.find((i: any) => i.hostname === 'web-b' && i.name === 'openssl')
    assert.deepEqual(Object.keys(row).sort(), ['asset_id', 'hostname', 'in_my_assets', 'ip_address', 'name', 'package_manager', 'purl', 'sbom_generated_at', 'version'])
    assert.strictEqual(row.in_my_assets, true)
    assert.strictEqual(r.items.find((i: any) => i.hostname === 'web-a').in_my_assets, false)
    assert.equal(row.sbom_generated_at, '2026-12-01T00:00:00.000Z')
    assert.equal((await json(await search('ssl', '&version=3.0'))).total, 4)
    assert.deepEqual((await json(await search('openssl', '&version=3.0'))).items.map((i: any) => i.name), ['openssl', 'openssl', 'openssl'])
    // % and _ in the text are escaped: they match themselves only
    assert.deepEqual((await json(await search('my_pkg'))).items.map((i: any) => i.name), ['my_pkg'])
    assert.deepEqual((await json(await search('100%'))).items.map((i: any) => i.name), ['100%'])
    assert.equal((await search('x')).status, 400)
    // another tenant: nothing; a superadmin: everything or one tenant
    const otherTenant = await seedTenant(w.t.db)
    const uid = await seedUser(w.t.db, { tenantId: otherTenant, role: 'tenant_superadmin', username: 'o2' })
    const oh = await authHeaders(w.env, { userId: uid, role: 'tenant_superadmin', tenantId: otherTenant, username: 'o2' })
    assert.equal((await json(await callApi(w.env, 'GET', '/api/v1/sboms/packages/search?q=openssl', { headers: oh }))).total, 0)
    const sid = await seedUser(w.t.db, { tenantId: null, role: 'superadmin', username: 'root' })
    const sh = await authHeaders(w.env, { userId: sid, role: 'superadmin', tenantId: null, username: 'root' })
    assert.equal((await json(await callApi(w.env, 'GET', '/api/v1/sboms/packages/search?q=openssl', { headers: sh }))).total, 4)
    assert.equal((await json(await callApi(w.env, 'GET', `/api/v1/sboms/packages/search?q=openssl&tenant_id=${otherTenant}`, { headers: sh }))).total, 0)
  } finally { w.t.close() }
})

test('package search stops at 500 rows and says so', async () => {
  const w = await world()
  try {
    bulkComputers(w.t, w.tenantId, 520)
    const r = await json(await w.asUser('GET', '/packages/search?q=zlib'))
    assert.equal(r.items.length, 500)
    assert.equal(r.total, 500)
    assert.equal(r.truncated, true)
  } finally { w.t.close() }
})

test('delete by asset removes its SBOMs and packages, only inside the caller\'s tenant', async () => {
  const w = await world()
  try {
    bulkComputers(w.t, w.tenantId, 2)
    const other = await seedTenant(w.t.db)
    bulkComputers(w.t, other, 1, 'foreign')
    assert.equal((await w.asUser('DELETE', '/by-asset/foreign-0')).status, 404)
    assert.equal((await w.asUser('DELETE', `/by-asset/${crypto.randomUUID()}`)).status, 404)
    const res = await w.asUser('DELETE', '/by-asset/host-0')
    assert.deepEqual(await json(res), { deleted: 1 })
    const n = (q: string) => Number((w.t.raw.prepare(q).get() as any).c)
    assert.equal(n(`SELECT count(*) c FROM sboms WHERE asset_id = 'host-0'`), 0)
    assert.equal(n(`SELECT count(*) c FROM dependencies WHERE asset_id = 'host-0'`), 0)
    assert.equal(n(`SELECT count(*) c FROM sboms`), 2)
    assert.equal(n(`SELECT count(*) c FROM dependencies WHERE asset_id = 'foreign-0'`), 2)
  } finally { w.t.close() }
})

// ── ingest-cve ───────────────────────────────────────────────────────────────────────────────────────────────────────────
const finding = (i: number, over: Record<string, unknown> = {}) => ({
  cve_id: `CVE-2024-${String(i).padStart(5, '0')}`, severity: 'High', description: 'd'.repeat(40), cvss_base_score: 7.5, epss: 0.1,
  package_name: `pkg-${i}`, package_version: '1.0', package_type: 'deb', fix_versions: ['1.1'], cwe_ids: ['CWE-79'], ...over,
})

test('a CVE upload: alerts and findings are written, the next upload resolves what left and keeps a dismissal; secrets-free JSON', async () => {
  const w = await world()
  const errors = catchErrors()
  const fetchMock = mock.method(globalThis, 'fetch', async () => new Response(JSON.stringify({ data: [{ cve: 'CVE-2024-00001', epss: '0.5' }] })))
  try {
    const scan = await w.scan()
    const post = (findings: unknown[], extra: Record<string, unknown> = {}) =>
      w.asAgent('POST', '/ingest-cve', { agent_id: w.agent.agentId, scan_id: scan.scanId, findings, ...extra })
    const r1 = await post([finding(1, { epss: null }), finding(2), finding(3, { package_name: 'pkg-1', package_version: '2.0' })])
    assert.equal(r1.status, 201)
    const b1 = await json(r1)
    assert.deepEqual([b1.events_created, b1.events_updated, b1.events_resolved, b1.events_merged, b1.findings_total, b1.findings_stored], [2, 0, 0, 0, 3, 3])
    const evs = await w.t.db.select().from(events).where(eq(events.assetId, w.assetId))
    assert.equal(evs.length, 2)
    assert.ok(evs.every((e) => e.eventType === 'cve_detected' && e.status === 'open'))
    const fs = await w.t.db.select().from(cveFindings).where(eq(cveFindings.assetId, w.assetId))
    assert.equal(fs.find((f) => f.cveId === 'CVE-2024-00001')!.epss, '0.50000', 'EPSS looked up for a finding without one')
    // second upload: finding 2 gone, 1 dismissed earlier
    await w.t.db.update(cveFindings).set({ dismissed: true }).where(eq(cveFindings.cveId, 'CVE-2024-00001'))
    const r2 = await json(await post([finding(1, { epss: null }), finding(3, { package_name: 'pkg-1', package_version: '2.0' })]))
    // pkg-2 is gone; pkg-1 keeps only a CVE whose fix (1.1) is older than 2.0: nothing to do yet, resolved until a fix ships
    assert.deepEqual([r2.events_created, r2.events_resolved, r2.findings_stored], [0, 2, 2])
    const after = await w.t.db.select().from(cveFindings).where(eq(cveFindings.cveId, 'CVE-2024-00001'))
    assert.equal(after[0]!.dismissed, true)
    // present_keys of an older agent keep a finding left out of the list present
    const r3 = await json(await post([finding(1, { epss: null })], { present_keys: ['CVE-2024-00003::pkg-1'], total_findings: 40 }))
    assert.equal(r3.findings_total, 40)
    assert.equal(r3.findings_stored, 1)
    assert.equal(r3.events_resolved, 0)
    // an upload over the cap is refused before any write
    assert.equal((await post(Array.from({ length: 10001 }, (_, i) => finding(i)))).status, 400)
    assert.deepEqual(errors.unexpected([]), [])
  } finally { fetchMock.mock.restore(); errors.restore(); w.t.close() }
})

test('fewer alerts: one per source package, none for a package with no fix (its findings are kept), the tenant switch brings them back', async () => {
  const w = await world()
  const fetchMock = mock.method(globalThis, 'fetch', async () => new Response(JSON.stringify({ data: [] })))
  try {
    const scan = await w.scan()
    const kernel = (i: number, name: string, over: Record<string, unknown> = {}) =>
      finding(i, { package_name: name, package_version: '7.0.0-48.48', source_name: 'linux', fix_versions: [], ...over })
    const upload = [
      kernel(1, 'bpftool'), kernel(1, 'linux-perf'), kernel(2, 'linux-modules-7.0.0-48-generic'),     // linux: nothing fixable
      finding(3, { package_name: 'libssl3t64', source_name: 'openssl', package_version: '3.5.5' , fix_versions: ['3.5.6'] }),
      finding(4, { package_name: 'libssl3t64', source_name: 'openssl', package_version: '3.5.5', fix_versions: [] }),
    ]
    const r = await json(await w.asAgent('POST', '/ingest-cve', { agent_id: w.agent.agentId, scan_id: scan.scanId, findings: upload }))
    assert.deepEqual([r.events_created, r.findings_stored], [1, 5])
    const [ev] = await w.t.db.select().from(events).where(eq(events.assetId, w.assetId))
    const d = ev!.details as Record<string, any>
    assert.equal(d.package_name, 'openssl')
    assert.deepEqual(d.binary_packages, [{ name: 'libssl3t64', versions: ['3.5.5'] }])
    const fs = await w.t.db.select().from(cveFindings).where(eq(cveFindings.assetId, w.assetId))
    assert.deepEqual(fs.filter((x) => x.eventId === null).map((x) => x.packageName).sort(), ['bpftool', 'linux-modules-7.0.0-48-generic', 'linux-perf'])
    assert.ok(fs.every((x) => x.sourceName !== null))

    const list = await json(await w.asUser('GET', '/computers'))
    const pc = list.items.find((i: any) => i.asset_id === w.assetId)
    assert.deepEqual([pc.packages.open, pc.awaiting_fix], [1, { packages: 1, cves: 2 }])
    assert.deepEqual([list.no_fix_alerts, list.can_set_no_fix], [false, true])

    // the tenant switch: every vulnerable package alerts again, at once
    const on = await json(await callApi(w.env, 'PUT', `/api/v1/tenants/${w.tenantId}/no-fix-alerts`, { body: { alerts: true }, headers: w.h }))
    assert.deepEqual(on, { no_fix_alerts: true, alerts_changed: 1 })
    const linux = (await w.t.db.select().from(events).where(eq(events.assetId, w.assetId))).find((e) => (e.details as any).package_name === 'linux')!
    assert.equal(linux.status, 'open')
    const off = await json(await callApi(w.env, 'PUT', `/api/v1/tenants/${w.tenantId}/no-fix-alerts`, { body: { alerts: false }, headers: w.h }))
    assert.equal(off.alerts_changed, 1)
    const again = (await w.t.db.select().from(events).where(eq(events.eventId, linux.eventId)))[0]!
    assert.equal(again.status, 'resolved')
    assert.match(again.resolutionNote ?? '', /^No fix available yet/)
  } finally { fetchMock.mock.restore(); w.t.close() }
})

test('a cut upload keeps exactly the versions its key list names; an old version that is gone is fixed', async () => {
  const w = await world()
  const fetchMock = mock.method(globalThis, 'fetch', async () => new Response(JSON.stringify({ data: [] })))
  try {
    const scan = await w.scan()
    const post = (findings: unknown[], extra: Record<string, unknown> = {}) =>
      w.asAgent('POST', '/ingest-cve', { agent_id: w.agent.agentId, scan_id: scan.scanId, findings, ...extra })
    const old = finding(7, { package_name: 'requests', package_type: 'python', package_version: '2.25.0', fix_versions: ['2.33.0'] })
    const cur = finding(7, { package_name: 'requests', package_type: 'python', package_version: '2.32.5', fix_versions: ['2.33.0'] })
    await post([old, cur])
    // 2.25.0 deleted; the agent cut its upload and named what is present, with the version
    await post([], { present_keys: ['CVE-2024-00007::requests::2.32.5'], total_findings: 10_001 })
    const fs = await w.t.db.select().from(cveFindings).where(eq(cveFindings.assetId, w.assetId))
    assert.deepEqual(fs.map((x) => [x.packageVersion, x.fixedAt === null]).sort(), [['2.25.0', false], ['2.32.5', true]])

    // a finding left out of a cut upload takes the source package its key names, and joins that source's alert
    const ssh = (name: string) => finding(8, { package_name: name, package_version: '10.2', fix_versions: ['10.3'] })
    await post([ssh('openssh-client'), ssh('openssh-server')])                        // stored without a source
    const r = await json(await post([], { present_keys: ['CVE-2024-00008::openssh-client::10.2::openssh',
      'CVE-2024-00008::openssh-server::10.2::openssh', 'CVE-2024-00007::requests::2.32.5::'], total_findings: 10_001 }))
    assert.deepEqual([r.events_created, r.events_merged], [0, 1], 'the two per-binary alerts fold into one openssh alert')
    const sshEvents = (await w.t.db.select().from(events).where(eq(events.assetId, w.assetId)))
      .filter((e) => e.status === 'open' && String((e.details as any).package_name).startsWith('openssh'))
    assert.deepEqual(sshEvents.map((e) => (e.details as any).package_name), ['openssh'])
  } finally { fetchMock.mock.restore(); w.t.close() }
})

test('a CVE upload at the largest size (10,000 findings, 10,000 vulnerable packages) stays inside 1,000 statements', async () => {
  const w = await world()
  const fetchMock = mock.method(globalThis, 'fetch', async () => new Response(JSON.stringify({ data: [] })))
  try {
    const scan = await w.scan()
    const findings = Array.from({ length: 10_000 }, (_, i) => finding(i))
    const from = w.t.stats.statements
    const res = await w.asAgent('POST', '/ingest-cve', { agent_id: w.agent.agentId, scan_id: scan.scanId, findings })
    assert.equal(res.status, 201)
    const b = await json(res)
    assert.deepEqual([b.events_created, b.findings_stored], [10_000, 10_000])
    const used = w.t.stats.statements - from
    assert.ok(used < 80, `${used} statements for 10,000 findings (49 measured; the invocation allows ${BUDGET})`)
    // the same upload again: nothing created, still inside the budget
    const from2 = w.t.stats.statements
    const again = await json(await w.asAgent('POST', '/ingest-cve', { agent_id: w.agent.agentId, scan_id: scan.scanId, findings }))
    assert.deepEqual([again.events_created, again.events_updated], [0, 10_000])
    assert.ok(w.t.stats.statements - from2 < BUDGET, `${w.t.stats.statements - from2} statements for the repeat`)
  } finally { fetchMock.mock.restore(); w.t.close() }
})
