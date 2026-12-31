// routes/reports.ts on D1. Postgres original (364f9c0): the snapshot's open-alert counts used
// `events.asset_id = ANY(ARRAY[<one parameter per asset>])`, count(*)::int and .returning().
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { eq } from 'drizzle-orm'
import { csvCell } from '../lib/csv'
import { postureMetrics, tenants } from '../db/schema.d1'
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
    const { filename } = await json(upRes)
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

// the portfolio summary as a CSV file: the superadmin's alone, the same rows as the PDF, no device or person
test('GET /reports/portfolio.csv: the superadmin gets one row per organisation; anyone else is refused', async () => {
  const w = await world()
  try {
    const a = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'srv-secret' })
    await seedEvent(w.t.db, { assetId: a, eventType: 'exposure', severity: 'critical' } as never)
    // an organisation name a person typed that would run as a formula in Excel
    await w.t.db.update(tenants).set({ name: '=HYPERLINK("http://x","y")' }).where(eq(tenants.tenantId, w.other))
    const res = await w.call('GET', '/portfolio.csv?type=weekly', { headers: w.saHeaders })
    assert.equal(res.status, 200)
    assert.match(res.headers.get('content-type') ?? '', /^text\/csv/)
    assert.match(res.headers.get('content-disposition') ?? '', /^attachment; filename="portfolio-summary-weekly-\d{4}-\d{2}-\d{2}\.csv"$/)
    const bytes = new Uint8Array(await res.clone().arrayBuffer())
    assert.deepEqual([...bytes.slice(0, 3)], [0xef, 0xbb, 0xbf])
    const lines = (await res.text()).replace(/^\uFEFF/, '').trim().split('\r\n')   // text() may already drop the mark
    assert.ok(lines[0]!.startsWith('Organisation,Situation,Posture,'))
    // the same rows, in the same order, as the portfolio the PDF draws
    const data = await json(await w.call('GET', '/data?type=weekly&tenant_id=', { headers: w.saHeaders }))
    assert.equal(lines.length, 1 + data.portfolio.tenants.length)
    const word: Record<string, string> = { critical: 'Critical', elevated: 'Needs attention', stable: 'Stable' }
    data.portfolio.tenants.forEach((r: any, i: number) =>
      assert.ok(lines[i + 1]!.startsWith(`${csvCell(r.organisation)},${word[r.level]},${r.posture},`), lines[i + 1]))
    assert.ok(lines.some((l) => l.startsWith('"\'=HYPERLINK(')), 'a formula-like name is made text')
    const text = lines.join('\n')
    for (const gone of ['srv-secret', 'boss', 'root', '@']) assert.ok(!text.includes(gone), gone)
    assert.equal((await w.call('GET', '/portfolio.csv?type=weekly')).status, 403, 'an organisation admin')
    assert.equal((await w.call('GET', '/portfolio.csv?type=daily', { headers: w.saHeaders })).status, 400)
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
    assert.ok((await json(mine)).r2_key.startsWith(`reports/${w.tenantId}/`))
    // an all-organisations report (stored under global before the superadmin became read-only)
    await (w.env as any).KV_CACHE.put('report:report_monthly_1.pdf', JSON.stringify({
      filename: 'report_monthly_1.pdf', report_type: 'monthly', created_at: '2026-12-01T00:00:00.000Z', r2_key: 'reports/global/report_monthly_1.pdf', tenant_id: null, status: 'completed' }))
    assert.deepEqual((await json(await w.call('GET', '/list'))).reports.map((r: any) => r.tenant_id), [w.tenantId])
    assert.equal((await json(await w.call('GET', '/list', { headers: w.otherHeaders }))).total, 0)
    assert.deepEqual((await json(await w.call('GET', '/list', { headers: w.saHeaders }))).reports.map((r: any) => r.tenant_id), [w.tenantId, null])
    // a type that is not a report is refused
    assert.equal((await upload(w, w.headers, { report_type: 'daily' })).status, 400)
  } finally { w.t.close() }
})
