// cron/triggers.ts on D1: the nightly posture job. Postgres original (364f9c0) used getDb(env.DATABASE_URL); every step that
// reads or writes through db is now D1. The nightly steps run as a chain of queue messages (cron/nightly.ts, tested at scale in
// nightly.d1.test.ts); this test sends the cron and feeds the chain to the consumer until it ends.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { handleCron } from './triggers'
import { handleQueue } from '../queues/consumer'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

test('the scheduled posture job writes one posture_metrics row with an ISO timestamp (platform and each tenant)', async () => {
  const t = testDb()
  const errors = catchErrors()
  const logs: string[] = []
  const origLog = console.log
  console.log = (...a: unknown[]) => { logs.push(a.map(String).join(' ')) }
  try {
    const env = testEnv(t)
    const a = await seedTenant(t.db)
    const b = await seedTenant(t.db)
    const asset = await seedAsset(t.db, { tenantId: a, hostname: 'big', criticalityScore: 9 })
    await seedEvent(t.db, { assetId: asset, eventType: 'exposure', severity: 'critical' } as never)
    const kv = (env as any).KV_CACHE
    t.stats.statements = 0
    await handleCron({ cron: '0 16 * * *' } as ScheduledController, env)
    const queue = (env as any).ADVISORY_QUEUE.sent as { type?: string }[]
    assert.deepEqual(queue.map((q) => q.type), ['nightly'], 'the cron only queues the night')
    assert.equal(t.stats.statements, 0, 'and runs no step itself')
    for (let guard = 0; queue.some((q) => q.type === 'nightly'); guard++) {
      assert.ok(guard < 100, 'the chain ends')
      const body = queue.splice(0).find((q) => q.type === 'nightly')
      const m = { body, ack() {}, retry() { throw new Error('a nightly unit was retried') } }
      await handleQueue({ messages: [m] } as unknown as MessageBatch<unknown>, env)
    }
    const rows = t.raw.prepare('SELECT tenant_id, overall_score, open_critical_events, total_assets, timestamp FROM posture_metrics').all() as any[]
    assert.equal(rows.length, 3, 'one platform row and one per tenant')
    for (const r of rows) assert.match(r.timestamp, ISO)
    const mine = rows.find((r) => r.tenant_id === a)
    assert.deepEqual([mine.overall_score, mine.open_critical_events, mine.total_assets], [33, 1, 1], 'version 2: exposure 0 (never seen), on time 100, coverage 33 (reviewed only)')
    assert.equal(rows.filter((r) => r.tenant_id === null).length, 1)
    assert.equal(rows.find((r) => r.tenant_id === b).total_assets, 0)
    const last = JSON.parse((await kv.get('cron:last:posture-snapshot')) as string)
    assert.equal(last.ok, true)
    assert.ok(logs.some((l) => l.includes('Posture snapshot saved (platform and 2 tenant(s))')))
    for (const n of ['retention', 'alert-hygiene', 'rescore', 'integration-sync', 'asset-archive', 'discovery', 'retired-active', 'security-baseline', 'weekly-history', 'relationships']) {
      assert.equal(JSON.parse((await kv.get(`cron:last:${n}`)) as string).ok, true, `${n} ran on D1`)
    }
    assert.deepEqual(errors.messages, [])
    assert.ok(t.stats.statements < 200, `the nightly posture run is ${t.stats.statements} statements`)
    // the retention step ran on D1 too
    assert.equal(JSON.parse((await kv.get('cron:last:retention')) as string).ok, true)
    assert.equal(JSON.parse((await kv.get('cron:last:weekly-history')) as string).ok, true)
  } finally { console.log = origLog; errors.restore(); t.close() }
})
