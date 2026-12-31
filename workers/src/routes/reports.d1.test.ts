// routes/reports.ts on D1. Postgres original (364f9c0): the snapshot's open-alert counts used
// `events.asset_id = ANY(ARRAY[<one parameter per asset>])`, count(*)::int and .returning().
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { postureMetrics } from '../db/schema.d1'
import app from '../index'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as any

async function world() {
  const t = testDb()
  const puts: Array<{ key: string; bytes: number }> = []
  const bucket = new Map<string, ArrayBuffer>()
  const env = testEnv(t, { REPORTS_BUCKET: {
    put: async (key: string, buf: ArrayBuffer) => { puts.push({ key, bytes: buf.byteLength }); bucket.set(key, buf) },
    get: async (key: string) => (bucket.has(key) ? { arrayBuffer: async () => bucket.get(key)! } : null),
    delete: async (key: string) => { bucket.delete(key) },
  } as never })
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const admin = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss', language: 'ms' } as never)
  const headers = await authHeaders(env, { userId: admin, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const otherAdmin = await seedUser(t.db, { tenantId: other, role: 'tenant_superadmin', username: 'boss2' })
  const otherHeaders = await authHeaders(env, { userId: otherAdmin, role: 'tenant_superadmin', tenantId: other, username: 'boss2' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saHeaders = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const call = (method: string, path: string, opts: { body?: unknown; headers?: Record<string, string> } = {}) =>
    callApi(env, method, `/api/v1/reports${path}`, { headers: opts.headers ?? headers, body: opts.body })
  return { t, env, tenantId, other, admin, headers, otherHeaders, saHeaders, puts, call }
}

test('POST /reports/snapshot counts the tenant open critical and high alerts, however many assets it has (150 here)', async () => {
  const w = await world()
  try {
    const ids: string[] = []
    for (let i = 0; i < 150; i++) ids.push(await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: `h${i}`, criticalityScore: i < 40 ? 9 : 5 }))
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'gone', criticalityScore: 10, lifecycle: 'retired' })      // out of service: not counted
    const other = await seedAsset(w.t.db, { tenantId: w.other, hostname: 'o' })
    const ev = (assetId: string, severity: string, over: Record<string, unknown> = {}) => seedEvent(w.t.db, { assetId, eventType: 'exposure', severity, ...over } as never)
    for (let i = 0; i < 7; i++) await ev(ids[i]!, 'critical')
    await ev(ids[8]!, 'critical', { status: 'resolved' })
    await ev(ids[0]!, 'critical', { status: 'in_progress' })
    for (let i = 0; i < 3; i++) await ev(ids[i]!, 'high')
    await ev(other, 'critical')
    w.t.stats.statements = 0
    const res = await w.call('POST', '/snapshot')
    assert.equal(res.status, 201)
    const b = await json(res)
    assert.equal(b.message, 'Snapshot saved')
    const s = b.snapshot
    // version 2 (services/postureScore.ts): no device seen in 30 days, so exposure 0; nothing late, on time 100;
    // none typed, seen or confirmed in My Assets, coverage 0: 0.25 x 100 = 25
    assert.equal(s.tenantId, w.tenantId)
    assert.deepEqual([s.totalAssets, s.totalCriticalAssets, s.openCriticalEvents], [150, 40, 8])
    assert.equal(s.overallScore, 25)
    assert.equal(typeof s.overallScore, 'number')
    assert.equal(Array.isArray(s.topRisks), true)
    assert.equal(s.topRisks.length, 5)
    assert.deepEqual(Object.keys(s.topRisks[0]).sort(), ['assetId', 'eventId', 'eventType', 'severity'])
    assert.match(s.timestamp, ISO)
    const [row] = await w.t.db.select().from(postureMetrics)
    assert.equal(row!.openCriticalEvents, 8)
    assert.ok(w.t.stats.statements < 20, `statements: ${w.t.stats.statements}`)
  } finally { w.t.close() }
})

test('POST /reports/snapshot: a tenant with no assets gets 100 and no top risks', async () => {
  const w = await world()
  try {
    const empty = await json(await w.call('POST', '/snapshot'))
    assert.deepEqual([empty.snapshot.overallScore, empty.snapshot.totalAssets, empty.snapshot.topRisks], [100, 0, []])
  } finally { w.t.close() }
})

test('POST /reports/generate queues the report in the requester language; list, download and delete go through KV and R2', async () => {
  const w = await world()
  try {
    const res = await w.call('POST', '/generate', { body: { report_type: 'weekly' } })
    assert.equal(res.status, 202)
    const b = await json(res)
    assert.match(b.filename, /^report_weekly_\d+\.pdf$/)
    const sent = w.env.REPORT_QUEUE.sent as any[]
    assert.equal(sent.length, 1)
    assert.deepEqual([sent[0].type, sent[0].reportType, sent[0].language, sent[0].tenantId], ['report', 'weekly', 'ms', w.tenantId])
    assert.equal((await json(await w.call('POST', '/generate', { body: { report_type: 'monthly', language: 'en' } }))).report_type, 'monthly')
    assert.equal((w.env.REPORT_QUEUE.sent as any[])[1].language, 'en')

    // upload a PDF, then list / download / delete it
    const form = new FormData()
    form.append('pdf', new File([new Uint8Array([37, 80, 68, 70])], 'r.pdf', { type: 'application/pdf' }))
    form.append('report_type', 'executive')
    const upRes = await app.fetch!(new Request('http://localhost/api/v1/reports/upload', { method: 'POST', headers: w.headers, body: form }) as never, w.env,
      { waitUntil() {}, passThroughOnException() {} } as never) as Response
    assert.equal(upRes.status, 201)
    const up = await json(upRes)
    const { filename } = up
    assert.equal(up.report.display_name, `${(await w.t.db.query.tenants.findFirst({ where: (t, { eq }) => eq(t.tenantId, w.tenantId) }))!.name}_${filename}`, 'named with its organisation at once')
    const list = await json(await w.call('GET', '/list'))
    assert.equal(list.total, 3, 'the two queued reports and the upload, newest first')
    assert.equal(list.reports[0].filename, filename)
    assert.equal((await json(await w.call('GET', '/list', { headers: w.otherHeaders }))).total, 0, 'another tenant sees none')
    const dl = await w.call('GET', `/download/${filename}`)
    assert.equal(dl.status, 200)
    assert.equal((await dl.arrayBuffer()).byteLength, 4)
    assert.equal((await w.call('GET', `/download/${filename}`, { headers: w.otherHeaders })).status, 404)
    assert.equal((await w.call('DELETE', `/delete/${filename}`)).status, 200)
    assert.equal((await w.call('GET', `/download/${filename}`)).status, 404)
  } finally { w.t.close() }
})

test('GET /reports/data returns the report data of the tenant; a user with no organisation is refused', async () => {
  const w = await world()
  try {
    const a = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'srv', deviceType: 'server', criticalityScore: 9 })
    await seedEvent(w.t.db, { assetId: a, eventType: 'exposure', severity: 'critical' } as never)
    const res = await w.call('GET', '/data?type=executive')
    assert.equal(res.status, 200)
    const b = await json(res)
    assert.equal(b.report_type, 'executive')
    assert.equal(b.state.open_total, 1)
    assert.ok(b.executive && !b.weekly && !b.monthly)
    assert.equal(typeof b.state.posture.score, 'number')
    assert.equal(b.language, 'en')
    const all = await json(await w.call('GET', '/data?type=weekly', { headers: w.saHeaders }))
    assert.equal(all.report_type, 'weekly')
  } finally { w.t.close() }
})

// ── the superadmin's organisation choice (docs/plans/2026-12-31-reports-split-design.md §11, §13.4) ──
const upload = async (w: Awaited<ReturnType<typeof world>>, headers: Record<string, string>, fields: Record<string, string>) => {
  const form = new FormData()
  form.append('pdf', new File([new Uint8Array([37, 80, 68, 70])], 'r.pdf', { type: 'application/pdf' }))
  for (const [k, v] of Object.entries(fields)) form.append(k, v)
  return app.fetch!(new Request('http://localhost/api/v1/reports/upload', { method: 'POST', headers, body: form }) as never, w.env,
    { waitUntil() {}, passThroughOnException() {} } as never) as Promise<Response>
}

test('a superadmin who picks an organisation gets that organisation\'s report data', async () => {
  const w = await world()
  try {
    const a = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'srv' })
    await seedEvent(w.t.db, { assetId: a, eventType: 'exposure', severity: 'critical' } as never)
    const o = await seedAsset(w.t.db, { tenantId: w.other, hostname: 'o' })
    await seedEvent(w.t.db, { assetId: o, eventType: 'exposure', severity: 'critical' } as never)
    await seedEvent(w.t.db, { assetId: o, eventType: 'exposure', severity: 'high' } as never)
    const mine = await json(await w.call('GET', `/data?type=executive&tenant_id=${w.tenantId}`, { headers: w.saHeaders }))
    assert.equal(mine.state.open_total, 1)
    assert.ok(mine.organisation)
    const all = await json(await w.call('GET', '/data?type=executive&tenant_id=', { headers: w.saHeaders }))
    assert.equal(all.state.open_total, 3)
    assert.equal(all.organisation, null)
    // an organisation admin cannot read another organisation's
    const own = await json(await w.call('GET', `/data?type=executive&tenant_id=${w.other}`))
    assert.equal(own.state.open_total, 1)
    assert.equal((await w.call('GET', '/data?type=daily')).status, 400)
  } finally { w.t.close() }
})

// an organisation id that names no organisation must not give an empty report titled "every organisation"
test('a superadmin who names an organisation that does not exist is told so', async () => {
  const w = await world()
  try {
    const r = await w.call('GET', '/data?type=weekly&tenant_id=no-such-org', { headers: w.saHeaders })
    assert.equal(r.status, 404)
    assert.equal((await json(r)).detail, 'Organisation not found')
  } finally { w.t.close() }
})

// The superadmin's own reports (Reports page, 1. My reports): stored in the platform area, never inside an organisation,
// listed for the superadmin alone, deletable by the superadmin; the organisations' reports stay read-only to it
const platformUpload = async (w: Awaited<ReturnType<typeof world>>, headers: Record<string, string>, fields: Record<string, string>) => {
  const form = new FormData()
  form.append('pdf', new File([new Uint8Array([37, 80, 68, 70])], 'r.pdf', { type: 'application/pdf' }))
  for (const [k, v] of Object.entries(fields)) form.append(k, v)
  return app.fetch!(new Request('http://localhost/api/v1/reports/platform/upload', { method: 'POST', headers, body: form }) as never, w.env,
    { waitUntil() {}, passThroughOnException() {} } as never) as Promise<Response>
}

test('the superadmin keeps the reports it downloads in the platform area, apart from every organisation', async () => {
  const w = await world()
  try {
    const res = await platformUpload(w, w.saHeaders, { report_type: 'weekly', title: 'Portfolio summary (Weekly Summary)', tenant_id: w.tenantId })
    assert.equal(res.status, 201)
    const b = await json(res)
    assert.match(b.filename, /^platform_weekly_\d+\.pdf$/)
    assert.ok(b.r2_key.startsWith('reports/platform/'), b.r2_key)
    assert.deepEqual(w.puts.map((p) => p.key), [b.r2_key])
    // its language is kept, so the Reports page can filter by it; one that is not English or Malay is refused
    const ms = await json(await platformUpload(w, w.saHeaders, { report_type: 'weekly', language: 'ms' }))
    assert.equal(ms.report.language, 'ms')
    assert.equal((await platformUpload(w, w.saHeaders, { report_type: 'weekly', language: 'fr' })).status, 400)
    // the saved record comes back, so the page lists it at once (KV's list takes a few seconds to show a new key)
    assert.deepEqual([b.report.filename, b.report.scope, b.report.title, b.report.tenant_id], [b.filename, 'platform', 'Portfolio summary (Weekly Summary)', null])
    const mine = (await json(await w.call('GET', '/list', { headers: w.saHeaders }))).reports.find((r: any) => r.filename === b.filename)
    assert.deepEqual([mine.scope, mine.tenant_id, mine.title, mine.report_type, mine.status], ['platform', null, 'Portfolio summary (Weekly Summary)', 'weekly', 'completed'])
    assert.equal((await json(await w.call('GET', '/list'))).total, 0, 'an organisation never sees it, whatever tenant_id was sent')
    // only the superadmin; a type that is not a report and an empty file are refused
    assert.equal((await platformUpload(w, w.headers, { report_type: 'weekly' })).status, 403)
    assert.equal((await platformUpload(w, w.saHeaders, { report_type: 'daily' })).status, 400)
    const long = await json(await platformUpload(w, w.saHeaders, { report_type: 'monthly', title: 'x'.repeat(500) }))
    const listed = (await json(await w.call('GET', '/list', { headers: w.saHeaders }))).reports.find((r: any) => r.filename === long.filename)
    assert.equal(listed.title.length, 120, 'a title is cut to 120 characters')
  } finally { w.t.close() }
})

test('the superadmin deletes its own reports only; an organisation\'s report stays', async () => {
  const w = await world()
  try {
    const own = await json(await platformUpload(w, w.saHeaders, { report_type: 'executive', title: 'Executive Briefing - lh network' }))
    const theirs = await json(await upload(w, w.headers, { report_type: 'weekly' }))
    // an all-organisations report stored under global before the superadmin became read-only counts as its own
    await (w.env as any).KV_CACHE.put('report:report_monthly_1.pdf', JSON.stringify({
      filename: 'report_monthly_1.pdf', report_type: 'monthly', created_at: '2026-12-01T00:00:00.000Z', r2_key: 'reports/global/report_monthly_1.pdf', tenant_id: null, status: 'completed' }))
    assert.equal((await w.call('DELETE', `/platform/${theirs.filename}`, { headers: w.saHeaders })).status, 404)
    assert.equal((await w.call('DELETE', `/delete/${theirs.filename}`, { headers: w.saHeaders })).status, 403, 'read-only inside organisations')
    assert.equal((await w.call('DELETE', `/platform/${own.filename}`)).status, 403, 'an organisation admin')
    assert.equal((await w.call('DELETE', `/platform/${own.filename}`, { headers: w.saHeaders })).status, 200)
    assert.equal((await w.call('DELETE', '/platform/report_monthly_1.pdf', { headers: w.saHeaders })).status, 200)
    assert.equal((await w.call('DELETE', '/platform/no-such.pdf', { headers: w.saHeaders })).status, 404)
    const left = (await json(await w.call('GET', '/list', { headers: w.saHeaders }))).reports.map((r: any) => r.filename)
    assert.deepEqual(left, [theirs.filename])
    assert.equal((await w.call('GET', `/download/${theirs.filename}`, { headers: w.saHeaders })).status, 200, 'and can still download it')
  } finally { w.t.close() }
})

test('a superadmin cannot store a report (read-only), sees every organisation\'s and the all-organisations ones; others see their own', async () => {
  const w = await world()
  try {
    // the superadmin is read-only inside organisations: it downloads what it builds, it stores nothing
    assert.equal((await upload(w, w.saHeaders, { report_type: 'monthly', tenant_id: w.tenantId })).status, 403)
    // an organisation admin's tenant_id is ignored: always their own
    const mine = await upload(w, w.headers, { report_type: 'weekly', tenant_id: w.other })
    assert.equal(mine.status, 201)
    const kept = await json(mine)
    assert.ok(kept.r2_key.startsWith(`reports/${w.tenantId}/`))
    assert.deepEqual([kept.report.filename, kept.report.tenant_id, kept.report.status], [kept.filename, w.tenantId, 'completed'])
    assert.equal((await json(await upload(w, w.headers, { report_type: 'monthly', language: 'ms' }))).report.language, 'ms')
    assert.equal((await upload(w, w.headers, { report_type: 'monthly', language: 'fr' })).status, 400)
    // an all-organisations report (stored under global before the superadmin became read-only)
    await (w.env as any).KV_CACHE.put('report:report_monthly_1.pdf', JSON.stringify({
      filename: 'report_monthly_1.pdf', report_type: 'monthly', created_at: '2026-12-01T00:00:00.000Z', r2_key: 'reports/global/report_monthly_1.pdf', tenant_id: null, status: 'completed' }))
    assert.deepEqual((await json(await w.call('GET', '/list'))).reports.map((r: any) => r.tenant_id), [w.tenantId, w.tenantId])
    assert.equal((await json(await w.call('GET', '/list', { headers: w.otherHeaders }))).total, 0)
    assert.deepEqual((await json(await w.call('GET', '/list', { headers: w.saHeaders }))).reports.map((r: any) => r.tenant_id), [w.tenantId, w.tenantId, null])
    // a type that is not a report is refused
    assert.equal((await upload(w, w.headers, { report_type: 'daily' })).status, 400)
  } finally { w.t.close() }
})

test('GET /reports/list gives a report kept before its language was recorded the language of its PDF, and keeps it', async () => {
  const w = await world()
  try {
    const { REPORT_TEXT } = await import('../../../frontend/src/utils/reportText.js')
    const pdf = (line: string) => new TextEncoder().encode(`%PDF-1.3\nBT (${line}) Tj ET\n`).buffer
    await w.env.REPORTS_BUCKET.put('reports/t/old.pdf', pdf(REPORT_TEXT.ms.page(1, 3)) as never)
    const old = { filename: 'report_weekly_1.pdf', report_type: 'weekly', created_at: new Date().toISOString(), r2_key: 'reports/t/old.pdf', tenant_id: w.tenantId, status: 'completed' }
    await w.env.KV_CACHE.put('report:report_weekly_1.pdf', JSON.stringify(old))
    const listed = (await json(await w.call('GET', '/list'))).reports.find((r: any) => r.filename === old.filename)
    assert.equal(listed.language, 'ms')
    assert.equal(JSON.parse((await w.env.KV_CACHE.get('report:report_weekly_1.pdf'))!).language, 'ms', 'kept, so it is read once')
  } finally { w.t.close() }
})

test('an organisation report, old or new, is listed and downloaded as "<organisation>_<file>"; its stored name stays', async () => {
  const w = await world()
  try {
    const { tenants } = await import('../db/schema.d1')
    const { eq } = await import('drizzle-orm')
    await w.t.db.update(tenants).set({ name: 'lab network' }).where(eq(tenants.tenantId, w.tenantId))
    await w.env.REPORTS_BUCKET.put('reports/t/old.pdf', new Uint8Array([37, 80, 68, 70]).buffer as never)
    const old = { filename: 'report_weekly_1798702531936.pdf', report_type: 'weekly', created_at: new Date().toISOString(), r2_key: 'reports/t/old.pdf', tenant_id: w.tenantId, status: 'completed', language: 'en' }
    await w.env.KV_CACHE.put(`report:${old.filename}`, JSON.stringify(old))
    const named = 'lab network_report_weekly_1798702531936.pdf'
    for (const headers of [w.headers, w.saHeaders]) {
      const listed = (await json(await w.call('GET', '/list', { headers }))).reports.find((r: any) => r.filename === old.filename)
      assert.equal(listed.display_name, named, 'the tenant superadmin and the platform superadmin see the same name')
      const dl = await w.call('GET', `/download/${old.filename}`, { headers })
      assert.equal(dl.status, 200)
      assert.equal(dl.headers.get('Content-Disposition'), `attachment; filename="${named}"; filename*=UTF-8''${encodeURIComponent(named)}`)
    }
    assert.ok(await w.env.KV_CACHE.get(`report:${old.filename}`), 'still stored under its own name')
    await w.t.db.update(tenants).set({ name: "Ali's (Sdn) Bhd" }).where(eq(tenants.tenantId, w.tenantId))
    assert.equal((await w.call('GET', `/download/${old.filename}`)).headers.get('Content-Disposition'),
      `attachment; filename="Ali's (Sdn) Bhd_${old.filename}"; filename*=UTF-8''Ali%27s%20%28Sdn%29%20Bhd_${old.filename}`, 'quote and brackets encoded')
  } finally { w.t.close() }
})
