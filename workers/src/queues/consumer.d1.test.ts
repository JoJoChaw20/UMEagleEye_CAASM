// queues/consumer.ts on D1: the report job (services/reportData.ts end to end, then the PDF) and the drift_check job.
// Postgres original (364f9c0) used getDb(env.DATABASE_URL). Jobs of other areas (advisory, cti_ingest, service_cves,
// malicious_packages) are covered by those areas' own D1 tests.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { handleQueue } from './consumer'

function msg(body: unknown) {
  const m = { body, acked: 0, retried: 0, ack() { m.acked++ }, retry() { m.retried++ } }
  return m
}
const batch = (...messages: ReturnType<typeof msg>[]) => ({ messages }) as unknown as MessageBatch<unknown>

test('a queued report is built from D1 data, stored in R2 and listed in KV as completed', async () => {
  const t = testDb()
  const puts: Array<{ key: string; bytes: number }> = []
  try {
    const env = testEnv(t, { REPORTS_BUCKET: { put: async (key: string, buf: ArrayBuffer) => { puts.push({ key, bytes: buf.byteLength }) } } as never })
    const tenantId = await seedTenant(t.db)
    const asset = await seedAsset(t.db, { tenantId, hostname: 'srv', deviceType: 'server', criticalityScore: 9, isInternetFacing: true })
    await seedEvent(t.db, { assetId: asset, eventType: 'exposure', severity: 'critical', details: { title: 'RDP', port: 3389, fix: 'Close it' } } as never)
    const errs: string[] = []
    const orig = console.error
    console.error = (...a: unknown[]) => { errs.push(a.map(String).join(' ')) }
    const m = msg({ type: 'report', reportType: 'monthly', filename: 'r.pdf', r2Key: 'reports/x/r.pdf', requestedBy: 'u', tenantId, language: 'ms' })
    t.stats.statements = 0
    try { await handleQueue(batch(m), env) } finally { console.error = orig }
    assert.deepEqual(errs, [])
    assert.equal(m.acked, 1)
    assert.deepEqual(puts.map((p) => p.key), ['reports/x/r.pdf'])
    assert.ok(puts[0]!.bytes > 1000)
    const meta = JSON.parse((await (env.KV_CACHE as any).get('report:r.pdf')) as string)
    // the report's language is kept, so the Reports page can filter by it
    assert.deepEqual([meta.status, meta.tenant_id, meta.report_type, meta.language], ['completed', tenantId, 'monthly', 'ms'])
    assert.match(meta.created_at, /^\d{4}-\d{2}-\d{2}T/)
    assert.ok(t.stats.statements < 120, `a report job is ${t.stats.statements} statements`)
  } finally { t.close() }
})

test('a drift_check job checks the assets of its messages together and acknowledges them', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const ids: string[] = []
    for (let i = 0; i < 300; i++) ids.push(await seedAsset(t.db, { tenantId, hostname: `h${i}` }))
    const m1 = msg({ type: 'drift_check', assetIds: ids.slice(0, 150) })
    const m2 = msg({ type: 'drift_check', assetIds: ids.slice(100), assetId: ids[0] })
    const logs: string[] = []
    const orig = console.log
    console.log = (...a: unknown[]) => { logs.push(a.map(String).join(' ')) }
    t.stats.statements = 0
    try { await handleQueue(batch(m1, m2), env) } finally { console.log = orig }
    assert.deepEqual([m1.acked, m2.acked, m1.retried, m2.retried], [1, 1, 0, 0])
    assert.ok(logs.some((l) => l.includes('[drift_check] 300 asset(s) checked')))
    assert.ok(t.stats.statements < 100, `a drift_check job is ${t.stats.statements} statements`)
  } finally { t.close() }
})

test('an unknown job type is acknowledged', async () => {
  const t = testDb()
  try {
    const m = msg({ type: 'whatever' })
    await handleQueue(batch(m), testEnv(t))
    assert.equal(m.acked, 1)
  } finally { t.close() }
})

test('a kb_learn_data message is handled and acknowledged, with no graph sync signal', async () => {
  const t = testDb()
  const origFetch = globalThis.fetch
  let calls = 0
  globalThis.fetch = (async () => { calls++; throw new Error('no network in tests') }) as typeof fetch
  try {
    const env = testEnv(t)
    const m = msg({ type: 'kb_learn_data' })
    await handleQueue(batch(m), env)
    assert.deepEqual([m.acked, m.retried], [1, 0])
    assert.equal(calls, 0)
    assert.ok(!env.ADVISORY_QUEUE.sent.some((b) => (b as { type?: string }).type === 'kg_sync'))
  } finally { globalThis.fetch = origFetch; t.close() }
})
