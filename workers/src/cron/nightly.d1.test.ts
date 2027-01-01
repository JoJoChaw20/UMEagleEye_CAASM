// The nightly job as a chain of queue messages (cron/nightly.ts): the cron sends ONE message, the consumer runs one unit
// per invocation and sends the next. D1 counts every statement of an invocation toward 1,000, so the chain test drives
// the consumer message by message at a realistic size and checks each invocation against that limit.
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedTenant } from '../db/testing/seed'
import { catchErrors } from '../db/testing/pending'
import { integrations } from '../db/schema.d1'
import { sealSecret } from '../lib/secretBox'
import { handleCron } from './triggers'
import { handleQueue } from '../queues/consumer'
import { NIGHTLY_STEPS } from './nightly'
import { tenants } from '../db/schema.d1'
import { eq } from 'drizzle-orm'

before(() => { mock.method(console, 'log', () => {}); mock.method(console, 'warn', () => {}) })
after(() => { mock.restoreAll() })

type T = ReturnType<typeof testDb>
type Env = ReturnType<typeof testEnv>
const BUDGET = 1000
const TENANTS = 4
const CONNECTORS_PER_TENANT = 3     // 12 first syncs
const RECORDS_PER_CONNECTOR = 300
const ASSETS_PER_TENANT = 1500
// 00:00 on 15 December in Malaysia: not the 1st
const NORMAL_NIGHT = '2026-12-14T16:00:00.000Z'
// 00:00 on Monday 21 December in Malaysia: the week of 14 December has just ended
const MONDAY_NIGHT = '2026-12-20T16:00:00.000Z'
// 00:00 on 1 December in Malaysia
const MONTH_NIGHT = '2026-11-30T16:00:00.000Z'

function msg(body: unknown) {
  const m = { body, acked: 0, retried: 0, ack() { m.acked++ }, retry() { m.retried++ } }
  return m
}
const batch = (...messages: ReturnType<typeof msg>[]) => ({ messages }) as unknown as MessageBatch<unknown>

interface Step { step: string; cursor: string | null; statements: number; acked: number; retried: number }

/** Feeds each captured nightly message back to the consumer, one invocation each, until none is left. */
async function drain(t: T, env: Env, first: unknown): Promise<{ steps: Step[]; other: unknown[] }> {
  const queue = env.ADVISORY_QUEUE.sent
  const steps: Step[] = []
  const other: unknown[] = []
  let inbox: unknown[] = [first]
  for (let guard = 0; inbox.length; guard++) {
    assert.ok(guard < 400, 'the chain does not end')
    assert.equal(inbox.length, 1, 'chained messages are sent one at a time')
    const body = inbox.shift() as { step: string; cursor: string | null }
    const m = msg(body)
    const from = t.stats.statements
    await handleQueue(batch(m), env)
    steps.push({ step: body.step, cursor: body.cursor, statements: t.stats.statements - from, acked: m.acked, retried: m.retried })
    const sent = queue.splice(0)
    inbox = sent.filter((s) => (s as { type?: string }).type === 'nightly')
    other.push(...sent.filter((s) => (s as { type?: string }).type !== 'nightly'))
  }
  return { steps, other }
}

const cronMessage = (env: Env, scheduledTime: string) =>
  handleCron({ cron: '0 16 * * *', scheduledTime: Date.parse(scheduledTime) } as ScheduledController, env)
    .then(() => env.ADVISORY_QUEUE.sent.splice(0))

/** n assets of a tenant and an open alert on a third of them: one statement each (the test's own seeding). */
function bulk(t: T, tenantId: string, n: number) {
  t.raw.prepare(`INSERT INTO assets (tenant_id, hostname, ip_address, device_type)
    WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?)
    SELECT ?, 'h' || i, '10.' || (i / 256) || '.' || (i % 256) || '.1', 'workstation' FROM n`).run(n, tenantId)
  t.raw.prepare(`INSERT INTO events (asset_id, event_type, severity)
    SELECT asset_id, 'exposure', 'high' FROM assets WHERE tenant_id = ? AND rowid % 3 = 0`).run(tenantId)
}

async function connector(t: T, env: Env, tenantId: string, n: number): Promise<string> {
  const row = (await t.db.insert(integrations).values({
    tenantId, kind: 'snipeit', name: `Snipe ${n}`, settings: { url: `https://snipe${n}.example.com` },
    secret: await sealSecret(`token-${n}`, env.INTEGRATION_KEY), secretHint: 'xxxx',
  }).returning())[0]!
  return row.integrationId
}

/** Each connector's server lists RECORDS_PER_CONNECTOR devices with serials of its own. */
function snipeServers() {
  return mock.method(globalThis, 'fetch', async (url: string) => {
    const host = /https:\/\/snipe(\d+)\./.exec(String(url))?.[1]
    const archived = String(url).includes('status=Archived')
    const rows = archived ? [] : Array.from({ length: RECORDS_PER_CONNECTOR }, (_, i) => ({
      id: i + 1, name: `dev-${host}-${i}`, serial: `S${host}-${i}`, asset_tag: `T${host}-${i}`,
      status_label: { name: 'Deployed', status_meta: 'deployed' },
    }))
    return new Response(JSON.stringify({ total: rows.length, rows }))
  })
}

async function world(opts: { connectors?: boolean } = {}) {
  const t = testDb()
  const env = testEnv(t, { INTEGRATION_KEY: Buffer.alloc(32, 7).toString('base64') })
  const tenantIds: string[] = []
  const connectorIds: string[] = []
  for (let i = 0; i < TENANTS; i++) {
    // tenants a quarter old: the first night records the 12 weeks they lack (the most the weekly step ever writes)
    const id = await seedTenant(t.db, { createdAt: new Date(Date.parse(NORMAL_NIGHT) - 100 * 86400_000) })
    tenantIds.push(id)
    bulk(t, id, ASSETS_PER_TENANT)
    if (opts.connectors !== false) for (let c = 0; c < CONNECTORS_PER_TENANT; c++) connectorIds.push(await connector(t, env, id, i * CONNECTORS_PER_TENANT + c))
  }
  // a spreadsheet and a disabled connector are not synced by the night
  await t.db.insert(integrations).values({ tenantId: tenantIds[0]!, kind: 'spreadsheet', name: 'sheet' })
  await t.db.insert(integrations).values({ tenantId: tenantIds[0]!, kind: 'snipeit', name: 'off', enabled: false })
  return { t, env, tenantIds, connectorIds }
}

const kvLast = async (env: Env, step: string) => JSON.parse((await env.KV_CACHE.get(`cron:last:${step}`)) as string) as { ok: boolean; at: string; summary?: string; error?: string }

test('the 16:00 cron sends one nightly message and runs no step itself', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    await seedTenant(t.db)
    t.stats.statements = 0
    const sent = await cronMessage(env, NORMAL_NIGHT)
    assert.deepEqual(sent, [{ type: 'nightly', step: 'tenant-contracts', cursor: null, scheduledAt: NORMAL_NIGHT, acc: {} }])
    assert.equal(t.stats.statements, 0, 'no step ran in the cron invocation')
    assert.equal((t.raw.prepare('SELECT count(*) AS n FROM posture_metrics').get() as { n: number }).n, 0)
    assert.equal(await env.KV_CACHE.get('cron:last:posture-snapshot'), null)
    assert.equal(env.REPORT_QUEUE.sent.length, 0)
  } finally { t.close() }
})

test('the whole night chained: every step for every tenant and connector in order, each invocation under 1,000 statements', async () => {
  const w = await world()
  const errors = catchErrors()
  const servers = snipeServers()
  try {
    const [first] = await cronMessage(w.env, NORMAL_NIGHT)
    const { steps, other } = await drain(w.t, w.env, first)

    // (a) order and coverage: the steps in the ruled order, one unit per tenant / connector
    const order = steps.map((s) => s.step).filter((s, i, a) => s !== a[i - 1])
    assert.deepEqual(order, NIGHTLY_STEPS.filter((s) => s !== 'monthly-report'), 'the 1st is the only night with a monthly report')
    assert.deepEqual(NIGHTLY_STEPS, ['tenant-contracts', 'tenant-deletion', 'posture-snapshot', 'retention', 'alert-hygiene', 'rescore', 'integration-sync', 'asset-archive',
      'discovery', 'retired-active', 'security-baseline', 'weekly-history', 'monthly-report', 'relationships'])
    const units = (s: string) => steps.filter((x) => x.step === s).length
    const perTenant = ['retired-active', 'security-baseline', 'relationships']
    for (const s of perTenant) assert.equal(units(s), TENANTS, `${s}: a unit per tenant`)
    assert.equal(units('rescore'), TENANTS * Math.ceil(ASSETS_PER_TENANT / 500), 'a tenant rescored 500 assets at a time')
    assert.equal(units('posture-snapshot'), TENANTS + 1, 'the platform, then each tenant')
    assert.equal(units('discovery'), TENANTS + 1, 'each tenant, then the weekly scans')
    assert.equal(units('integration-sync'), w.connectorIds.length, 'a unit per enabled connected integration')
    for (const s of ['retention', 'alert-hygiene', 'asset-archive', 'weekly-history']) assert.equal(units(s), 1, `${s}: one unit`)
    // tenants and connectors in a stable (id) order
    for (const s of [...perTenant, 'posture-snapshot', 'integration-sync', 'rescore']) {
      const cursors = steps.filter((x) => x.step === s && x.cursor).map((x) => x.cursor!.replace(/^>/, '').split('|')[0]!)
      assert.deepEqual(cursors, [...cursors].sort(), `${s} walks ids in order`)
    }
    // the work happened
    assert.equal((w.t.raw.prepare('SELECT count(*) AS n FROM posture_metrics').get() as { n: number }).n, TENANTS + 1)
    const sources = w.t.raw.prepare('SELECT count(DISTINCT integration_id) AS i, count(*) AS n FROM source_records').get() as { i: number; n: number }
    assert.deepEqual([sources.i, sources.n], [w.connectorIds.length, w.connectorIds.length * RECORDS_PER_CONNECTOR])
    assert.equal((w.t.raw.prepare('SELECT count(*) AS n FROM integrations WHERE last_sync_ok = 1').get() as { n: number }).n, w.connectorIds.length)
    assert.equal(other.filter((o) => (o as { type: string }).type === 'report').length, 0, 'no report is due on an ordinary night with no history')

    // (b) every invocation inside the D1 limit; (c) it ended and each unit was acknowledged, never retried
    const max: Record<string, number> = {}
    for (const s of steps) { max[s.step] = Math.max(max[s.step] ?? 0, s.statements); assert.ok(s.statements < BUDGET, `${s.step} unit used ${s.statements} statements`) }
    if (process.env.NIGHTLY_REPORT) process.stdout.write(`# max statements per unit ${JSON.stringify(max)}\n`)
    assert.ok(steps.every((s) => s.acked === 1 && s.retried === 0))

    // (d) the step lines
    for (const s of NIGHTLY_STEPS.filter((x) => x !== 'monthly-report')) {
      const last = await kvLast(w.env, s)
      assert.equal(last.ok, true, `${s}: ${last.error}`)
      assert.match(last.at, /^\d{4}-\d{2}-\d{2}T/)
    }
    assert.equal((await kvLast(w.env, 'posture-snapshot')).summary, `Posture snapshot saved (platform and ${TENANTS} tenant(s))`)
    assert.equal((await kvLast(w.env, 'integration-sync')).summary, `${w.connectorIds.length} integration(s) synced, 0 failed`)
    assert.match((await kvLast(w.env, 'relationships')).summary!, new RegExp(`for ${TENANTS} tenant\\(s\\)$`))
    assert.equal(await w.env.KV_CACHE.get('cron:last:monthly-report'), null)
    assert.deepEqual(errors.messages, [])
  } finally { servers.mock.restore(); errors.restore(); w.t.close() }
})

test('a unit that throws does not end the chain, is not retried, and shows in the step line', async () => {
  const w = await world()
  const errors = catchErrors()
  const servers = snipeServers()
  try {
    const bad = [...w.connectorIds].sort()[4]!
    const kv = w.env.KV_CACHE as unknown as { get: (k: string) => Promise<unknown> }
    const realGet = kv.get.bind(kv)
    kv.get = async (k: string) => { if (k === `integration-sync:${bad}`) throw new Error('KV unavailable for this connector'); return realGet(k) }
    const [first] = await cronMessage(w.env, NORMAL_NIGHT)
    const { steps } = await drain(w.t, w.env, first)

    assert.ok(steps.every((s) => s.acked === 1 && s.retried === 0), 'no unit is retried')
    assert.equal(steps.filter((s) => s.step === 'integration-sync').length, w.connectorIds.length, 'every connector still had its unit')
    const last = await kvLast(w.env, 'integration-sync')
    assert.equal(last.ok, false)
    assert.match(last.error!, /KV unavailable for this connector/)
    const synced = w.t.raw.prepare('SELECT count(DISTINCT integration_id) AS n FROM source_records').get() as { n: number }
    assert.equal(synced.n, w.connectorIds.length - 1, 'the other connectors synced')
    for (const s of ['asset-archive', 'discovery', 'security-baseline', 'weekly-history', 'relationships']) assert.equal((await kvLast(w.env, s)).ok, true, `${s} still ran`)
    assert.ok(errors.messages.some((m) => m.includes('[integration-sync] failed')))
  } finally { servers.mock.restore(); errors.restore(); w.t.close() }
})

test('a connector whose tool refuses the sign-in is a failed sync, not a failed unit', async () => {
  const w = await world({ connectors: false })
  const errors = catchErrors()
  const servers = mock.method(globalThis, 'fetch', async () => new Response('no', { status: 401 }))
  try {
    await connector(w.t, w.env, w.tenantIds[0]!, 1)
    const [first] = await cronMessage(w.env, NORMAL_NIGHT)
    const { steps } = await drain(w.t, w.env, first)
    assert.ok(steps.every((s) => s.retried === 0))
    const last = await kvLast(w.env, 'integration-sync')
    assert.deepEqual([last.ok, last.summary], [true, '0 integration(s) synced, 1 failed'])
  } finally { servers.mock.restore(); errors.restore(); w.t.close() }
})

test('a unit run twice (at-least-once delivery) leaves the same data', async () => {
  const w = await world({ connectors: false })
  const servers = snipeServers()
  try {
    const id = await connector(w.t, w.env, w.tenantIds[0]!, 1)
    const job = { type: 'nightly', step: 'integration-sync', cursor: null, scheduledAt: NORMAL_NIGHT, acc: {} }
    const snap = () => JSON.stringify([
      w.t.raw.prepare('SELECT count(*) AS n FROM assets').get(), w.t.raw.prepare('SELECT count(*) AS n FROM asset_identifiers').get(),
      w.t.raw.prepare('SELECT external_id, hash, asset_id FROM source_records ORDER BY external_id').all()])
    const m1 = msg(job)
    await handleQueue(batch(m1), w.env)
    const once = snap()
    w.env.ADVISORY_QUEUE.sent.splice(0)
    await handleQueue(batch(msg(job)), w.env)
    assert.equal(snap(), once, 'the repeat changes nothing')
    assert.equal(w.t.raw.prepare('SELECT count(*) AS n FROM source_records WHERE integration_id = ?').get(id) !== undefined, true)
    assert.equal((w.t.raw.prepare('SELECT count(*) AS n FROM assets').get() as { n: number }).n, TENANTS * ASSETS_PER_TENANT + RECORDS_PER_CONNECTOR)
  } finally { servers.mock.restore(); w.t.close() }
})

test('the monthly reports are queued on the 1st in Malaysia, by the cron time, even when the units run later', async () => {
  const w = await world({ connectors: false })
  try {
    // the real clock is not the 1st: only the scheduled time in the message can make this a monthly night
    const [first] = await cronMessage(w.env, MONTH_NIGHT)
    const { steps } = await drain(w.t, w.env, first)
    assert.equal(steps.filter((s) => s.step === 'monthly-report').length, 1)
    assert.ok(steps.every((s) => s.statements < BUDGET))
    const sent = w.env.REPORT_QUEUE.sent as { filename: string; reportType: string; tenantId: string; r2Key: string; requestedBy: string; language: string }[]
    assert.equal(sent.length, TENANTS)
    for (const id of w.tenantIds) {
      const m = sent.find((s) => s.tenantId === id)!
      assert.deepEqual([m.reportType, m.filename, m.r2Key, m.requestedBy, m.language],
        ['monthly', `report_monthly_2026-11_${id.slice(0, 8)}.pdf`, `reports/${id}/report_monthly_2026-11_${id.slice(0, 8)}.pdf`, 'schedule', 'en'])
    }
    assert.match((await kvLast(w.env, 'monthly-report')).summary!, new RegExp(`^${TENANTS} monthly report\\(s\\) queued$`))
  } finally { w.t.close() }

  const other = await world({ connectors: false })
  try {
    const [first] = await cronMessage(other.env, NORMAL_NIGHT)
    await drain(other.t, other.env, first)
    assert.equal(other.env.REPORT_QUEUE.sent.length, 0)
  } finally { other.t.close() }
})

test('the weekly reports are queued for the week that ended at the cron time (Monday 00:00 Malaysia), in each tenant\'s language', async () => {
  const w = await world({ connectors: false })
  try {
    await w.t.db.update(tenants).set({ reportLanguage: 'ms' }).where(eq(tenants.tenantId, w.tenantIds[0]!))
    // the real clock is not that Monday: only the scheduled time in the message can make the week live
    const [first] = await cronMessage(w.env, MONDAY_NIGHT)
    const { other } = await drain(w.t, w.env, first)
    const sent = other as { type: string; reportType: string; filename: string; r2Key: string; requestedBy: string; tenantId: string; language: string }[]
    assert.equal(sent.length, TENANTS, 'one weekly report per tenant')
    for (const id of w.tenantIds) {
      const m = sent.filter((x) => x.tenantId === id)
      assert.equal(m.length, 1)
      const name = `weekly_2026-12-14_to_2026-12-20_${id.slice(0, 8)}.pdf`   // the dates it covers (not 2026-W51)
      assert.deepEqual([m[0]!.type, m[0]!.reportType, m[0]!.filename, m[0]!.r2Key, m[0]!.requestedBy, m[0]!.language],
        ['report', 'weekly', name, name, 'schedule', id === w.tenantIds[0] ? 'ms' : 'en'])
    }
    assert.match((await kvLast(w.env, 'weekly-history')).summary!, new RegExp(`${TENANTS} weekly report\\(s\\) queued$`))
  } finally { w.t.close() }
})

test('an unknown step ends the chain without a retry', async () => {
  const t = testDb()
  const errors = catchErrors()
  try {
    const env = testEnv(t)
    const m = msg({ type: 'nightly', step: 'nope', cursor: null, scheduledAt: NORMAL_NIGHT, acc: {} })
    await handleQueue(batch(m), env)
    assert.deepEqual([m.acked, m.retried, env.ADVISORY_QUEUE.sent.length], [1, 0, 0])
  } finally { errors.restore(); t.close() }
})

test('a suspended organisation is skipped by the night: no per-tenant unit, no sync, no weekly or monthly report', async () => {
  const small = async () => {
    const t = testDb()
    const env = testEnv(t, { INTEGRATION_KEY: Buffer.alloc(32, 7).toString('base64') })
    const ids: string[] = []
    for (let i = 0; i < 2; i++) {
      const id = await seedTenant(t.db, { createdAt: new Date(Date.parse(NORMAL_NIGHT) - 100 * 86400_000) })
      ids.push(id)
      bulk(t, id, 10)
      await connector(t, env, id, i)
    }
    const [active, suspended] = [...ids].sort()
    await t.db.update(tenants).set({ isActive: false }).where(eq(tenants.tenantId, suspended!))
    return { t, env, active: active!, suspended: suspended! }
  }
  const servers = snipeServers()
  try {
    for (const night of [NORMAL_NIGHT, MONDAY_NIGHT, MONTH_NIGHT]) {
      const w = await small()
      try {
        const [first] = await cronMessage(w.env, night)
        const { steps, other } = await drain(w.t, w.env, first)
        for (const s of ['retired-active', 'security-baseline', 'relationships', 'rescore']) {
          assert.deepEqual(steps.filter((x) => x.step === s).map((x) => x.cursor?.replace(/^>/, '').split('|')[0] ?? null).filter((c) => c === w.suspended), [], `${night} ${s}`)
          assert.equal(steps.filter((x) => x.step === s).length, 1, `${night} ${s}: the active organisation only`)
        }
        assert.equal(steps.filter((x) => x.step === 'posture-snapshot').length, 2, 'the platform, then the active organisation')
        assert.equal(steps.filter((x) => x.step === 'integration-sync').length, 1, 'the active organisation\'s connector only')
        const synced = w.t.raw.prepare('SELECT tenant_id FROM integrations WHERE last_sync_ok = 1').all() as { tenant_id: string }[]
        assert.deepEqual(synced.map((r) => r.tenant_id), [w.active])
        const reports = [...other, ...(w.env.REPORT_QUEUE.sent as unknown[])] as { type?: string; tenantId?: string }[]
        assert.deepEqual(reports.filter((r) => r.tenantId === w.suspended), [], `${night}: no report for the suspended one`)
        if (night !== NORMAL_NIGHT) assert.ok(reports.some((r) => r.tenantId === w.active), `${night}: the active one still gets its report`)
      } finally { w.t.close() }
    }
  } finally { servers.mock.restore() }
})

test('the night applies the contract rule, then removes a tenant whose deletion has fallen due', async () => {
  const t = testDb()
  const servers = snipeServers()
  try {
    const env = testEnv(t, { REPORTS_BUCKET: { delete: async () => {}, list: async () => ({ objects: [], truncated: false }) } as never })
    const night = new Date(NORMAL_NIGHT)
    const keep = await seedTenant(t.db, { name: 'Keep' })
    bulk(t, keep, 5)
    // its contract ended 31 days before the night (Malaysia date 2026-12-15): suspended, deletion planned for day 90
    const ended = await seedTenant(t.db, { name: 'Ended', contractEnd: '2026-11-14' } as never)
    // deactivated and its deletion due a minute before the night
    const due = await seedTenant(t.db, { name: 'Due', isActive: false, deletionDueAt: new Date(night.getTime() - 60_000), deletionRequestedBy: 'x', deletionReason: 'left' } as never)
    bulk(t, due, 5)
    const [first] = await cronMessage(env, NORMAL_NIGHT)
    const { steps } = await drain(t, env, first)
    assert.equal(steps.filter((s) => s.step === 'tenant-deletion').length, 1, 'one unit: the due tenant')
    const row = (id: string) => t.raw.prepare('SELECT is_active, suspension_reason, deletion_due_at, deleted_at FROM tenants WHERE tenant_id = ?').get(id) as Record<string, unknown>
    assert.equal(row(ended).is_active, 0)
    assert.equal(row(ended).suspension_reason, 'contract')
    assert.equal(row(ended).deletion_due_at, '2027-02-11T16:00:00.000Z', 'day 90 after 2026-11-14, Malaysia midnight')
    assert.equal(row(ended).deleted_at, null, 'not before its day')
    assert.ok(row(due).deleted_at, 'the due tenant is deleted')
    const assetsOf = (id: string) => (t.raw.prepare('SELECT count(*) AS n FROM assets WHERE tenant_id = ?').get(id) as { n: number }).n
    assert.equal(assetsOf(due), 0)
    assert.equal(assetsOf(keep), 5, 'another tenant untouched')
    assert.equal(row(keep).is_active, 1)
  } finally { servers.mock.restore(); t.close() }
})
