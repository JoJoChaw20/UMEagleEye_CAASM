// The jobs waiting for an agent (services/pendingJobs.ts) on D1. Expected values come from the Postgres code of e2e48f7
// (now() - interval '10 minutes', make_interval, ->> 'not_before' ::timestamptz, asset_id::text = subnet, LIMIT 5).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { agents, scanResults } from '../db/schema.d1'
import { expireStaleActiveScans, hasQueuedJobs, pendingJobsFor } from './pendingJobs'

const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000)
type T = ReturnType<typeof testDb>

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const mkAgent = async (name = 'pc') => (await t.db.insert(agents).values({ tenantId, name, apiKeyHash: 'k' }).returning())[0]!
  const agent = await mkAgent()
  const job = async (over: Partial<typeof scanResults.$inferInsert>, agentId = agent.agentId) =>
    (await t.db.insert(scanResults).values({ agentId, tenantId, subnet: '10.0.0.0/24', hostsDiscovered: 0, rawResults: [], ...over }).returning())[0]!
  const row = async (id: string) => (await t.db.select().from(scanResults).where(eq(scanResults.scanId, id)))[0]!
  return { t, tenantId, agent, mkAgent, job, row }
}

test('a passive scan pending over 10 minutes fails with its reason; a younger one stays', async () => {
  const w = await world()
  try {
    const old = await w.job({ scanType: 'passive', status: 'pending', startedAt: ago(11) })
    const young = await w.job({ scanType: 'passive', status: 'pending', startedAt: ago(9) })
    const got = await pendingJobsFor(w.t.db, w.agent.agentId)
    assert.deepEqual(got.map((j) => j.scanId), [young.scanId])
    const failed = await w.row(old.scanId)
    assert.equal(failed.status, 'failed')
    assert.equal(failed.failureReason, 'Passive scan was not picked up by the agent within 10 minutes')
    assert.ok(failed.completedAt instanceof Date)
  } finally { w.t.close() }
})

test('SBOM, inventory, crawl and update jobs expire on their own clocks', async () => {
  const w = await world()
  try {
    const mobile = await w.mkAgent('phone')
    const cases = {
      sbomPendingOld: await w.job({ scanType: 'sbom', status: 'pending', startedAt: ago(91) }),
      sbomPendingNew: await w.job({ scanType: 'sbom', status: 'pending', startedAt: ago(89) }),
      sbomRunningOld: await w.job({ scanType: 'sbom', status: 'running', startedAt: ago(181) }),
      sbomRunningNew: await w.job({ scanType: 'sbom', status: 'running', startedAt: ago(170) }),
      invPendingOld: await w.job({ scanType: 'inventory', status: 'pending', startedAt: ago(31) }),
      invPendingNew: await w.job({ scanType: 'inventory', status: 'pending', startedAt: ago(29) }),
      invRunningOld: await w.job({ scanType: 'inventory', status: 'running', startedAt: ago(16) }),
      invRunningNew: await w.job({ scanType: 'inventory', status: 'running', startedAt: ago(14) }),
      snmpPendingOld: await w.job({ scanType: 'snmp', status: 'pending', startedAt: ago(31) }),
      snmpRunningOld: await w.job({ scanType: 'snmp', status: 'running', startedAt: ago(31) }),
      snmpNew: await w.job({ scanType: 'snmp', status: 'running', startedAt: ago(29) }),
      updPendingOld: await w.job({ scanType: 'update', status: 'pending', startedAt: ago(121) }),
      updPendingNew: await w.job({ scanType: 'update', status: 'pending', startedAt: ago(119) }),
      updRunningOld: await w.job({ scanType: 'update', status: 'running', startedAt: ago(46) }),
      updRunningNew: await w.job({ scanType: 'update', status: 'running', startedAt: ago(44) }),
    }
    // the phone's inventory job waits 2 hours; a phone's running one still 15 minutes
    const phonePending = await w.job({ scanType: 'inventory', status: 'pending', startedAt: ago(100) }, mobile.agentId)
    const phonePendingOld = await w.job({ scanType: 'inventory', status: 'pending', startedAt: ago(121) }, mobile.agentId)
    await pendingJobsFor(w.t.db, mobile.agentId, 'mobile')
    assert.equal((await w.row(phonePending.scanId)).status, 'pending')
    assert.equal((await w.row(phonePendingOld.scanId)).status, 'failed')
    await pendingJobsFor(w.t.db, w.agent.agentId)
    const status = async (k: keyof typeof cases) => (await w.row(cases[k].scanId)).status
    const reason = async (k: keyof typeof cases) => (await w.row(cases[k].scanId)).failureReason
    assert.equal(await status('sbomPendingOld'), 'failed')
    assert.match((await reason('sbomPendingOld'))!, /did not pick up this SBOM job within 90 minutes/)
    assert.equal(await status('sbomPendingNew'), 'pending')
    assert.equal(await status('sbomRunningOld'), 'failed')
    assert.match((await reason('sbomRunningOld'))!, /did not finish within 3 hours/)
    assert.equal(await status('sbomRunningNew'), 'running')
    assert.equal(await status('invPendingOld'), 'failed')
    assert.match((await reason('invPendingOld'))!, /did not pick up this inventory job within 30 minutes/)
    assert.equal(await status('invPendingNew'), 'pending')
    assert.equal(await status('invRunningOld'), 'failed')
    assert.equal(await reason('invRunningOld'), 'The inventory did not arrive within 15 minutes')
    assert.equal(await status('invRunningNew'), 'running')
    assert.equal(await status('snmpPendingOld'), 'failed')
    assert.match((await reason('snmpPendingOld'))!, /network agent did not pick up this crawl/)
    assert.equal(await status('snmpRunningOld'), 'failed')
    assert.equal(await reason('snmpRunningOld'), 'The crawl did not finish within 30 minutes')
    assert.equal(await status('snmpNew'), 'running')
    assert.equal(await status('updPendingOld'), 'failed')
    assert.match((await reason('updPendingOld'))!, /did not pick up this update within 2 hours/)
    assert.equal(await status('updPendingNew'), 'pending')
    assert.equal(await status('updRunningOld'), 'failed')
    assert.equal(await reason('updRunningOld'), 'The new build did not check in within 45 minutes')
    assert.equal(await status('updRunningNew'), 'running')
  } finally { w.t.close() }
})

test('active scans nobody picked up in 2 hours fail, with the new-device reason for an investigation', async () => {
  const w = await world()
  try {
    const asset = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'a', ipAddress: '10.0.0.9' })
    const eventId = await seedEvent(w.t.db, { assetId: asset, eventType: 'new_device', severity: 'low', details: { ip: '10.0.0.9' } })
    const plain = await w.job({ scanType: 'active', status: 'pending', startedAt: ago(121) })
    const inv = await w.job({ scanType: 'active', status: 'pending', startedAt: ago(121), subnet: '10.0.0.9',
      networkInfo: { trigger: 'new_device', event_id: eventId, asset_id: asset, not_before: ago(130).toISOString() } })
    const fresh = await w.job({ scanType: 'active', status: 'pending', startedAt: ago(119) })
    await pendingJobsFor(w.t.db, w.agent.agentId)
    assert.equal((await w.row(plain.scanId)).failureReason, 'The agent did not pick up this scan within 2 hours (it was offline or closed)')
    assert.equal((await w.row(inv.scanId)).failureReason, 'The agent did not pick up this new-device scan within 2 hours')
    assert.equal((await w.row(fresh.scanId)).status, 'pending')
    // the alert records the failed investigation (recordInvestigationFailure)
    const ev = (w.t.raw.prepare('SELECT details FROM events WHERE event_id = ?').get(eventId) as { details: string }).details
    assert.equal(JSON.parse(ev).investigation.status, 'failed')
  } finally { w.t.close() }
})

test('expireStaleActiveScans honours its scope: another agent\'s old scan is left alone', async () => {
  const w = await world()
  try {
    const other = await w.mkAgent('other')
    const mine = await w.job({ scanType: 'active', status: 'pending', startedAt: ago(200) })
    const theirs = await w.job({ scanType: 'active', status: 'pending', startedAt: ago(200) }, other.agentId)
    await expireStaleActiveScans(w.t.db, eq(scanResults.agentId, w.agent.agentId))
    assert.equal((await w.row(mine.scanId)).status, 'failed')
    assert.equal((await w.row(theirs.scanId)).status, 'pending')
    await expireStaleActiveScans(w.t.db, undefined)
    assert.equal((await w.row(theirs.scanId)).status, 'failed')
  } finally { w.t.close() }
})

test('hands out at most 5 jobs; a new-device scan waits for its not_before; SBOM and inventory jobs need their asset', async () => {
  const w = await world()
  try {
    const asset = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'a', ipAddress: '10.0.0.9' })
    const future = await w.job({ scanType: 'active', status: 'pending', networkInfo: { trigger: 'new_device', not_before: new Date(Date.now() + 600_000).toISOString() } })
    const due = await w.job({ scanType: 'active', status: 'pending', networkInfo: { trigger: 'new_device', not_before: ago(1).toISOString() } })
    const sbomOk = await w.job({ scanType: 'sbom', status: 'pending', subnet: asset })
    const sbomGone = await w.job({ scanType: 'sbom', status: 'pending', subnet: '00000000-0000-4000-8000-000000000000' })
    const invGone = await w.job({ scanType: 'inventory', status: 'pending', subnet: 'not-an-asset' })
    const running = await w.job({ scanType: 'active', status: 'running' })
    const got = (await pendingJobsFor(w.t.db, w.agent.agentId)).map((j) => j.scanId)
    assert.ok(got.includes(due.scanId) && got.includes(sbomOk.scanId))
    for (const gone of [future, sbomGone, invGone, running]) assert.ok(!got.includes(gone.scanId), `${gone.scanType} ${gone.status} must not be handed out`)
    // typed like Neon: Date, parsed JSON
    const first = (await pendingJobsFor(w.t.db, w.agent.agentId)).find((j) => j.scanId === due.scanId)!
    assert.ok(first.startedAt instanceof Date)
    assert.equal((first.networkInfo as { trigger: string }).trigger, 'new_device')
    assert.ok(Array.isArray(first.rawResults))
    for (let i = 0; i < 8; i++) await w.job({ scanType: 'passive', status: 'pending' })
    assert.equal((await pendingJobsFor(w.t.db, w.agent.agentId)).length, 5)
  } finally { w.t.close() }
})

// Controller ruling (Task 8 fix round 1): Neon never claimed jobs (plain SELECT ... LIMIT 5; a job stays pending until /start), so the
// brief's "one caller only" premise did not match it. This pins what Neon did: per-agent scoping, and a re-poll sees the same jobs.
test('pending jobs are scoped to their own agent, and the same agent polling again sees the same jobs (no claim, as on Neon)', async () => {
  const w = await world()
  try {
    const second = await w.mkAgent('second')
    const mine = [await w.job({ scanType: 'active', status: 'pending' }), await w.job({ scanType: 'passive', status: 'pending' })]
    const theirs = [await w.job({ scanType: 'active', status: 'pending' }, second.agentId), await w.job({ scanType: 'passive', status: 'pending' }, second.agentId)]
    const [a, b] = await Promise.all([pendingJobsFor(w.t.db, w.agent.agentId), pendingJobsFor(w.t.db, second.agentId)])
    assert.deepEqual(a.map((j) => j.scanId).sort(), mine.map((j) => j.scanId).sort())
    assert.deepEqual(b.map((j) => j.scanId).sort(), theirs.map((j) => j.scanId).sort())
    assert.ok(a.every((j) => j.agentId === w.agent.agentId) && b.every((j) => j.agentId === second.agentId))
    // the job stays pending until its agent says it started (POST /scans/:id/start): two polls of one agent see the same job, as on Neon
    const [c, d] = await Promise.all([pendingJobsFor(w.t.db, w.agent.agentId), pendingJobsFor(w.t.db, w.agent.agentId)])
    assert.deepEqual(c.map((j) => j.scanId).sort(), d.map((j) => j.scanId).sort())
  } finally { w.t.close() }
})

test('hasQueuedJobs sees a pending job, also one not due yet, and nothing else', async () => {
  const w = await world()
  try {
    assert.equal(await hasQueuedJobs(w.t.db, w.agent.agentId), false)
    await w.job({ scanType: 'active', status: 'running' })
    assert.equal(await hasQueuedJobs(w.t.db, w.agent.agentId), false)
    await w.job({ scanType: 'active', status: 'pending', networkInfo: { trigger: 'new_device', not_before: new Date(Date.now() + 600_000).toISOString() } })
    assert.equal(await hasQueuedJobs(w.t.db, w.agent.agentId), true)
    assert.equal(await hasQueuedJobs(w.t.db, '00000000-0000-4000-8000-000000000001'), false)
  } finally { w.t.close() }
})
void ({} as T)
