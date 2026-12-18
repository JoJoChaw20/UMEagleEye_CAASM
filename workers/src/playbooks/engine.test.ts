// The playbook engine and step handlers on D1 (the test D1 stand-in refuses a Date as a bound parameter, as D1 does, so a
// run that completes here binds none). Expected values come from the Postgres engine of the pg-era branch.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { eq, sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { advisories, agents, auditLogs, events, playbookRunStepsD1, playbookRunsD1, scanResults } from '../db/schema.d1'
import { newId, rows } from '../db/d1Sql'
import { approveGate, cancelRun, nudgeStalledRuns, rejectGate, runStep, startRun, type Caller, type QueueLike } from './engine'
import { STEP_HANDLERS } from './steps'
import type { PlaybookStepMessage } from './types'

function recordingQueue() {
  const sent: { body: PlaybookStepMessage; opts?: { delaySeconds?: number } }[] = []
  const queue: QueueLike = { send: async (body, opts) => { sent.push({ body, opts }) } }
  return { sent, queue }
}
const failingQueue: QueueLike = { send: async () => { throw new Error('queue unavailable') } }

async function world(eventType = 'cve_detected') {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'web-01', ipAddress: '10.0.0.5', deviceType: 'server' })
  const eventId = await seedEvent(t.db, { assetId, eventType: eventType as 'cve_detected', details: { cve_id: 'CVE-2024-1' } })
  const [adv] = await t.db.insert(advisories).values({ eventId, summary: 's', recommendedAction: 'r' }).returning()
  const user: Caller = { userId, role: 'tenant_superadmin', tenantId }
  const q = recordingQueue()
  return { t, db: t.db, tenantId, userId, assetId, eventId, advisoryId: adv!.advisoryId, user, ...q }
}

const stepsOf = (w: Awaited<ReturnType<typeof world>>, runId: string) =>
  w.db.select().from(playbookRunStepsD1).where(eq(playbookRunStepsD1.run_id, runId)).orderBy(playbookRunStepsD1.step_index)
const runOf = async (w: Awaited<ReturnType<typeof world>>, runId: string) =>
  (await w.db.select().from(playbookRunsD1).where(eq(playbookRunsD1.run_id, runId)))[0]!
const msg = (runId: string, stepIndex: number): PlaybookStepMessage => ({ type: 'playbook_step', runId, stepIndex })

test('startRun writes the run, its five steps and an audit record, and queues step 0', async () => {
  const w = await world()
  const r = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId, context: 'patched' })
  assert.equal(r.ok, true)
  const runId = (r as { runId: string }).runId
  const run = await runOf(w, runId)
  assert.equal(run.status, 'running')
  assert.equal(run.playbook_id, 'verify-package-cve')
  assert.equal(run.target_id, w.advisoryId)
  assert.equal(run.event_id, w.eventId)
  assert.equal(run.context, 'patched')
  assert.equal(run.steps_snapshot.length, 5)
  const steps = await stepsOf(w, runId)
  assert.deepEqual(steps.map(s => [s.step_index, s.kind, s.status]),
    [[0, 'recheck', 'pending'], [1, 'wait_for_scan', 'pending'], [2, 'check_still_detected', 'pending'], [3, 'approval', 'pending'], [4, 'close_advisory', 'pending']])
  const audit = await w.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'playbook_run_started'))
  assert.equal(audit.length, 1)
  assert.equal(audit[0]!.targetEntity, runId)
  assert.deepEqual(audit[0]!.newState, { playbook: 'verify-package-cve', advisory_id: w.advisoryId })
  assert.deepEqual(w.sent.map(s => s.body), [msg(runId, 0)])
})

test('startRun refuses a second run for the same advisory (409 with the run id), a foreign tenant, a type a re-scan cannot verify, and the tenant cap', async () => {
  const w = await world()
  const first = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId })
  const again = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId })
  assert.deepEqual(again, { ok: false, status: 409, error: 'A verification playbook is already running for this advisory.', runId: (first as { runId: string }).runId })
  assert.equal((await w.db.select().from(playbookRunsD1)).length, 1, 'the refused start left nothing behind')
  assert.equal((await w.db.select().from(playbookRunStepsD1)).length, 5)

  const other = await seedTenant(w.db)
  const stranger = await seedUser(w.db, { tenantId: other, role: 'tenant_superadmin', username: 'outsider' })
  const refused = await startRun(w.db, w.queue, { userId: stranger, role: 'tenant_superadmin', tenantId: other }, { advisory_id: w.advisoryId })
  assert.equal(refused.ok === false && refused.status, 404)
  assert.equal((await startRun(w.db, w.queue, { ...w.user, tenantId: null }, { advisory_id: w.advisoryId })).ok, false)

  const asset2 = await seedAsset(w.db, { tenantId: w.tenantId, hostname: 'w2', ipAddress: '10.0.0.6' })
  const ev = await seedEvent(w.db, { assetId: asset2, eventType: 'new_device' })
  const [adv] = await w.db.insert(advisories).values({ eventId: ev, summary: 's', recommendedAction: 'r' }).returning()
  const unsupported = await startRun(w.db, w.queue, w.user, { advisory_id: adv!.advisoryId })
  assert.equal(unsupported.ok === false && unsupported.status, 400)

  // ten active runs is the cap; the eleventh is refused and writes nothing
  for (let i = 0; i < 9; i++) {
    const a = await seedAsset(w.db, { tenantId: w.tenantId, hostname: `h${i}`, ipAddress: `10.1.0.${i}` })
    const e = await seedEvent(w.db, { assetId: a, eventType: 'cve_detected' })
    const [ad] = await w.db.insert(advisories).values({ eventId: e, summary: 's', recommendedAction: 'r' }).returning()
    assert.equal((await startRun(w.db, w.queue, w.user, { advisory_id: ad!.advisoryId })).ok, true)
  }
  const a = await seedAsset(w.db, { tenantId: w.tenantId, hostname: 'h11', ipAddress: '10.2.0.1' })
  const e = await seedEvent(w.db, { assetId: a, eventType: 'cve_detected' })
  const [ad] = await w.db.insert(advisories).values({ eventId: e, summary: 's', recommendedAction: 'r' }).returning()
  const capped = await startRun(w.db, w.queue, w.user, { advisory_id: ad!.advisoryId })
  assert.equal(capped.ok === false && capped.status, 429)
  assert.equal((await w.db.select().from(playbookRunsD1)).length, 10)
  assert.equal((await w.db.select().from(playbookRunStepsD1)).length, 50)
})

test('open mcp-fix runs do not count toward the tenant cap, real playbook runs still do', async () => {
  const w = await world()
  for (let i = 0; i < 10; i++) {
    const a = await seedAsset(w.db, { tenantId: w.tenantId, hostname: `m${i}`, ipAddress: `10.3.0.${i}` })
    const e = await seedEvent(w.db, { assetId: a, eventType: 'cve_detected' })
    const [ad] = await w.db.insert(advisories).values({ eventId: e, summary: 's', recommendedAction: 'r' }).returning()
    await w.db.insert(playbookRunsD1).values({
      run_id: newId(), tenant_id: w.tenantId, playbook_id: 'mcp-fix', playbook_name: 'Advisory fix (MCP)', steps_snapshot: [{}] as never,
      target_type: 'advisory', target_id: ad!.advisoryId, event_id: e, asset_id: a, status: i % 2 ? 'running' : 'awaiting_detection', started_by: w.userId,
    } as never)
  }
  const ok = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId })
  assert.equal(ok.ok, true, 'ten open mcp-fix runs do not block a verification start')
  for (let i = 0; i < 9; i++) {
    const a = await seedAsset(w.db, { tenantId: w.tenantId, hostname: `v${i}`, ipAddress: `10.4.0.${i}` })
    const e = await seedEvent(w.db, { assetId: a, eventType: 'cve_detected' })
    const [ad] = await w.db.insert(advisories).values({ eventId: e, summary: 's', recommendedAction: 'r' }).returning()
    assert.equal((await startRun(w.db, w.queue, w.user, { advisory_id: ad!.advisoryId })).ok, true)
  }
  const a = await seedAsset(w.db, { tenantId: w.tenantId, hostname: 'vx', ipAddress: '10.5.0.1' })
  const e = await seedEvent(w.db, { assetId: a, eventType: 'cve_detected' })
  const [ad] = await w.db.insert(advisories).values({ eventId: e, summary: 's', recommendedAction: 'r' }).returning()
  const capped = await startRun(w.db, w.queue, w.user, { advisory_id: ad!.advisoryId })
  assert.equal(capped.ok === false && capped.status, 429)
})

test('startRun marks the run failed when the first step cannot be queued', async () => {
  const w = await world()
  await assert.rejects(startRun(w.db, failingQueue, w.user, { advisory_id: w.advisoryId }), /queue unavailable/)
  const [run] = await w.db.select().from(playbookRunsD1)
  assert.equal(run!.status, 'failed')
  assert.match(run!.error!, /first step could not be queued/)
  assert.ok(run!.completed_at instanceof Date)
})

test('runStep claims a step once, merges the output JSON into playbook_run_steps.output and keeps it when the next message is lost', async () => {
  const w = await world()
  const { runId } = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId }) as { runId: string }
  await w.db.update(playbookRunStepsD1).set({ output: { keep: 'me', n: 1 } }).where(eq(playbookRunStepsD1.run_id, runId))
  let calls = 0
  const handlers = { ...STEP_HANDLERS, recheck: async () => { calls++; return { kind: 'done' as const, output: { n: 2, scan_id: 'scan-1', nested: { a: [1, 2] } } } } }

  assert.equal(await runStep(w.db, failingQueue, msg(runId, 0), { handlers }), 'ran')
  assert.equal(calls, 1)
  const [s0] = await stepsOf(w, runId)
  assert.equal(s0!.status, 'done')
  assert.deepEqual(s0!.output, { keep: 'me', n: 2, scan_id: 'scan-1', nested: { a: [1, 2] } })
  assert.equal(s0!.scan_id, 'scan-1')
  assert.equal(s0!.attempts, 1)
  assert.ok(s0!.started_at instanceof Date && s0!.finished_at instanceof Date)
  assert.equal((await runOf(w, runId)).current_step, 1, 'the saved run moved on although the send failed')

  // a duplicate delivery of the same message finds nothing to claim
  assert.equal(await runStep(w.db, w.queue, msg(runId, 0), { handlers }), 'skipped')
  assert.equal(calls, 1)
  // a message for a step the run is not at is skipped too
  assert.equal(await runStep(w.db, w.queue, msg(runId, 3), { handlers }), 'skipped')
  assert.equal(await runStep(w.db, w.queue, msg(newId(), 0), { handlers }), 'skipped')
})

test('runStep gives the step back on a thrown error and fails it on the third delivery', async () => {
  const w = await world()
  const { runId } = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId }) as { runId: string }
  const handlers = { ...STEP_HANDLERS, recheck: async () => { throw new Error('boom') } }
  await assert.rejects(runStep(w.db, w.queue, msg(runId, 0), { handlers, deliveryAttempt: 1 }), /boom/)
  assert.equal((await stepsOf(w, runId))[0]!.status, 'pending')
  assert.equal(await runStep(w.db, w.queue, msg(runId, 0), { handlers, deliveryAttempt: 3 }), 'ran')
  const run = await runOf(w, runId)
  assert.equal(run.status, 'failed')
  assert.match(run.error!, /failed three times: boom/)
  assert.equal((await stepsOf(w, runId))[0]!.attempts, 2)
  assert.deepEqual((await stepsOf(w, runId)).slice(1).map(s => s.status), ['skipped', 'skipped', 'skipped', 'skipped'])
})

test('a stale running step is claimed again, a fresh one is not', async () => {
  const w = await world()
  const { runId } = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId }) as { runId: string }
  w.t.raw.exec(`UPDATE playbook_run_steps SET status = 'running', attempts = 1 WHERE run_id = '${runId}' AND step_index = 0`)
  const handlers = { ...STEP_HANDLERS, recheck: async () => ({ kind: 'done' as const, output: {} }) }
  assert.equal(await runStep(w.db, w.queue, msg(runId, 0), { handlers }), 'skipped')
  w.t.raw.exec(`UPDATE playbook_run_steps SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-3 minutes') WHERE run_id = '${runId}' AND step_index = 0`)
  assert.equal(await runStep(w.db, w.queue, msg(runId, 0), { handlers }), 'ran')
  assert.equal((await stepsOf(w, runId))[0]!.attempts, 2)
})

test('a whole run on D1: re-check, wait, check, approval, close (no Date reaches a bound parameter)', async () => {
  // the harness refuses a Date as a bound parameter; this is the guard the run below relies on
  const probe = testDb()
  await assert.rejects(async () => probe.db.all(sql`SELECT ${new Date()} AS d`), /Date/)

  const w = await world()
  await w.db.insert(agents).values({ tenantId: w.tenantId, name: 'agent-1', apiKeyHash: 'x', status: 'online', hostAssetId: w.assetId, kind: 'host' })
  const { runId } = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId }) as { runId: string }

  // 0 recheck queues a scan job for the device's agent
  assert.equal(await runStep(w.db, w.queue, msg(runId, 0)), 'ran')
  const [scan] = await w.db.select().from(scanResults)
  assert.equal(scan!.scanType, 'sbom')
  assert.equal(scan!.status, 'pending')
  assert.equal(scan!.subnet, w.assetId)
  assert.deepEqual(scan!.networkInfo, { playbook_run_id: runId })
  const s0 = (await stepsOf(w, runId))[0]!
  assert.equal(s0.scan_id, scan!.scanId)
  assert.equal((s0.output as Record<string, unknown>).reused, false)
  assert.deepEqual(w.sent.at(-1)!.body, msg(runId, 1))

  // 1 wait_for_scan: the job is still pending, so the step waits (30 s on the first look)
  assert.equal(await runStep(w.db, w.queue, msg(runId, 1)), 'ran')
  assert.deepEqual(w.sent.at(-1), { body: msg(runId, 1), opts: { delaySeconds: 30 } })
  assert.equal((await stepsOf(w, runId))[1]!.status, 'waiting')
  w.t.raw.exec(`UPDATE scan_results SET status = 'completed', completed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-1 hours') WHERE scan_id = '${scan!.scanId}'`)
  assert.equal(await runStep(w.db, w.queue, msg(runId, 1)), 'ran')
  assert.equal((await stepsOf(w, runId))[1]!.status, 'done')

  // 2 check_still_detected: an alert still open, scan older than the settle window, ends the run as still detected
  //   (a copy of the run does that below); here the alert is closed first, so the check clears
  w.t.raw.exec(`UPDATE events SET status = 'resolved' WHERE event_id = '${w.eventId}'`)
  assert.equal(await runStep(w.db, w.queue, msg(runId, 2)), 'ran')
  assert.equal((await stepsOf(w, runId))[2]!.status, 'done')

  // 3 approval opens the gate, naming the advisory it will close
  assert.equal(await runStep(w.db, w.queue, msg(runId, 3)), 'ran')
  assert.equal((await runOf(w, runId)).status, 'waiting_approval')
  assert.equal((await stepsOf(w, runId))[3]!.status, 'awaiting_approval')
  assert.deepEqual((await stepsOf(w, runId))[3]!.output, { open_advisories: 1, summary: 'Approving closes 1 open advisory of this alert.' })

  // approve, then 4 close_advisory resolves it and the run completes as closed
  assert.deepEqual(await approveGate(w.db, w.queue, w.user, runId, 3), { ok: true })
  assert.deepEqual(w.sent.at(-1)!.body, msg(runId, 4))
  assert.equal(await runStep(w.db, w.queue, msg(runId, 4)), 'ran')
  const run = await runOf(w, runId)
  assert.equal(run.status, 'completed')
  assert.equal(run.outcome, 'closed')
  assert.equal((await w.db.select().from(advisories))[0]!.status, 'resolved')
})

test('check_still_detected ends the run as still detected while the alert is open and the scan is old', async () => {
  const w = await world()
  const { runId } = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId }) as { runId: string }
  w.t.raw.exec(`UPDATE playbook_run_steps SET status = 'done', output = '{"completed_at":"2020-01-01T00:00:00.000Z"}' WHERE run_id = '${runId}' AND step_index = 1`)
  w.t.raw.exec(`UPDATE playbook_run_steps SET status = 'done' WHERE run_id = '${runId}' AND step_index = 0`)
  w.t.raw.exec(`UPDATE playbook_runs SET current_step = 2 WHERE run_id = '${runId}'`)
  assert.equal(await runStep(w.db, w.queue, msg(runId, 2)), 'ran')
  const run = await runOf(w, runId)
  assert.equal(run.status, 'completed')
  assert.equal(run.outcome, 'still_detected')
  const out = (await stepsOf(w, runId))[2]!.output as Record<string, unknown>
  assert.equal(out.alert_status, 'open')
  assert.equal(out.settling, false)
  assert.match(String(out.message), /Not closed/)
  assert.deepEqual((await stepsOf(w, runId)).slice(3).map(s => s.status), ['skipped', 'skipped'])
})

test('approveGate moves the run on once, audits it, and a second answer gets 409', async () => {
  const w = await world()
  const { runId } = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId }) as { runId: string }
  w.t.raw.exec(`UPDATE playbook_run_steps SET status = 'done' WHERE run_id = '${runId}' AND step_index < 3`)
  w.t.raw.exec(`UPDATE playbook_run_steps SET status = 'awaiting_approval' WHERE run_id = '${runId}' AND step_index = 3`)
  w.t.raw.exec(`UPDATE playbook_runs SET status = 'waiting_approval', current_step = 3 WHERE run_id = '${runId}'`)

  // another tenant's user cannot answer
  const other = await seedTenant(w.db)
  const intruder = await seedUser(w.db, { tenantId: other, role: 'tenant_superadmin', username: 'intruder' })
  const refused = await approveGate(w.db, failingQueue, { userId: intruder, role: 'tenant_superadmin', tenantId: other }, runId, 3)
  assert.equal(refused.ok === false && refused.status, 404)

  assert.deepEqual(await approveGate(w.db, failingQueue, w.user, runId, 3, 'looks good'), { ok: true }, 'saved even if the next step cannot be queued')
  const run = await runOf(w, runId)
  assert.equal(run.status, 'running')
  assert.equal(run.current_step, 4)
  const s3 = (await stepsOf(w, runId))[3]!
  assert.equal(s3.status, 'approved')
  assert.equal(s3.approval_by, w.userId)
  assert.equal(s3.approval_note, 'looks good')
  assert.ok(s3.approval_at instanceof Date)
  const audit = await w.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'playbook_gate_approved'))
  assert.equal(audit.length, 1)
  assert.deepEqual(audit[0]!.newState, { step_index: 3, note: 'looks good' })
  const again = await approveGate(w.db, w.queue, w.user, runId, 3)
  assert.deepEqual(again, { ok: false, status: 409, error: 'This approval was already answered, or the run is no longer waiting.' })
  assert.equal((await w.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'playbook_gate_approved'))).length, 1)
  assert.deepEqual(w.sent.filter(s => s.body.stepIndex === 4), [], 'the lost send queued nothing')
  assert.equal(await approveGate(w.db, w.queue, w.user, newId(), 3).then(r => r.ok === false && r.status), 404)
})

test('approveGate on the last step completes the run; the next step is queued otherwise', async () => {
  const w = await world()
  const { runId } = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId }) as { runId: string }
  w.t.raw.exec(`UPDATE playbook_run_steps SET status = 'awaiting_approval' WHERE run_id = '${runId}' AND step_index = 3`)
  w.t.raw.exec(`UPDATE playbook_runs SET status = 'waiting_approval', current_step = 3 WHERE run_id = '${runId}'`)
  assert.deepEqual(await approveGate(w.db, w.queue, w.user, runId, 3), { ok: true })
  assert.deepEqual(w.sent.at(-1)!.body, msg(runId, 4))

  // a one-step snapshot ends at the first approval
  const w2 = await world()
  const { runId: r2 } = await startRun(w2.db, w2.queue, w2.user, { advisory_id: w2.advisoryId }) as { runId: string }
  w2.t.raw.exec(`UPDATE playbook_runs SET status = 'waiting_approval', current_step = 4, steps_snapshot = '[{"kind":"approval","name":"a","purpose":"p"},{"kind":"x","name":"b","purpose":"p"},{"kind":"x","name":"b","purpose":"p"},{"kind":"x","name":"b","purpose":"p"},{"kind":"approval","name":"a","purpose":"p"}]' WHERE run_id = '${r2}'`)
  w2.t.raw.exec(`UPDATE playbook_run_steps SET status = 'awaiting_approval' WHERE run_id = '${r2}' AND step_index = 4`)
  assert.deepEqual(await approveGate(w2.db, w2.queue, w2.user, r2, 4), { ok: true })
  const done = await runOf(w2, r2)
  assert.equal(done.status, 'completed')
  assert.equal(done.current_step, 4)
  assert.ok(done.completed_at instanceof Date)
})

test('rejectGate rejects the run, skips the rest and audits; cancelRun skips open steps and audits', async () => {
  const w = await world()
  const { runId } = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId }) as { runId: string }
  w.t.raw.exec(`UPDATE playbook_run_steps SET status = 'done' WHERE run_id = '${runId}' AND step_index < 3`)
  w.t.raw.exec(`UPDATE playbook_run_steps SET status = 'awaiting_approval' WHERE run_id = '${runId}' AND step_index = 3`)
  w.t.raw.exec(`UPDATE playbook_runs SET status = 'waiting_approval', current_step = 3 WHERE run_id = '${runId}'`)
  assert.deepEqual(await rejectGate(w.db, w.user, runId, 3, 'not fixed'), { ok: true })
  const run = await runOf(w, runId)
  assert.equal(run.status, 'rejected')
  assert.equal(run.error, 'not fixed')
  assert.deepEqual((await stepsOf(w, runId)).map(s => s.status), ['done', 'done', 'done', 'rejected', 'skipped'])
  const audit = await w.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'playbook_gate_rejected'))
  assert.deepEqual(audit.map(a => a.newState), [{ step_index: 3, reason: 'not fixed' }])
  assert.equal(await rejectGate(w.db, w.user, runId, 3, 'again').then(r => r.ok === false && r.status), 409)

  const c = await world()
  const { runId: cr } = await startRun(c.db, c.queue, c.user, { advisory_id: c.advisoryId }) as { runId: string }
  assert.deepEqual(await cancelRun(c.db, c.user, cr), { ok: true })
  assert.equal((await runOf(c, cr)).status, 'cancelled')
  assert.deepEqual((await stepsOf(c, cr)).map(s => s.status), ['skipped', 'skipped', 'skipped', 'skipped', 'skipped'])
  assert.equal((await c.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'playbook_run_cancelled'))).length, 1)
  assert.equal(await cancelRun(c.db, c.user, cr).then(r => r.ok === false && r.status), 409)
  assert.equal(await cancelRun(c.db, c.user, newId()).then(r => r.ok === false && r.status), 404)
  assert.equal((await c.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'playbook_run_cancelled'))).length, 1)
})

test('a cancel that lands while a step runs wins: the step result is not saved', async () => {
  const w = await world()
  const { runId } = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId }) as { runId: string }
  const handlers = { ...STEP_HANDLERS, recheck: async () => {
    await cancelRun(w.db, w.user, runId)
    return { kind: 'done' as const, output: { late: true } }
  } }
  assert.equal(await runStep(w.db, w.queue, msg(runId, 0), { handlers }), 'ran')
  assert.equal((await runOf(w, runId)).status, 'cancelled')
  assert.deepEqual((await stepsOf(w, runId)).map(s => s.status), ['skipped', 'skipped', 'skipped', 'skipped', 'skipped'])
  assert.deepEqual((await stepsOf(w, runId))[0]!.output, {})
  assert.deepEqual(w.sent.map(s => s.body), [msg(runId, 0)], 'nothing queued after the cancel')
})

test('close_advisory resolves the alert\'s advisories, audits them, and only while the run is still running', async () => {
  const w = await world()
  const { runId } = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId }) as { runId: string }
  const [run] = await rows<never>(w.db, sql`SELECT * FROM playbook_runs WHERE run_id = ${runId}`, { steps_snapshot: 'json' })
  const approval = { kind: 'approval', approval_by: w.userId } as never
  const ctx = { db: w.db, now: Date.now(), run: run as never, step: {} as never, steps: [approval] }

  // the same problem is still open: nothing is closed
  const still = await STEP_HANDLERS.close_advisory(ctx)
  assert.equal(still.kind === 'end' && still.outcome, 'still_detected')
  assert.equal((await w.db.select().from(advisories))[0]!.status, 'open')

  w.t.raw.exec(`UPDATE events SET status = 'resolved' WHERE event_id = '${w.eventId}'`)
  // a cancel that landed after the step was claimed wins
  w.t.raw.exec(`UPDATE playbook_runs SET status = 'cancelled' WHERE run_id = '${runId}'`)
  const cancelled = await STEP_HANDLERS.close_advisory(ctx)
  assert.equal(cancelled.kind === 'end' && cancelled.outcome, 'nothing_to_close')
  assert.equal((await w.db.select().from(advisories))[0]!.status, 'open')
  assert.equal((await w.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'advisory_status_update'))).length, 0)

  w.t.raw.exec(`UPDATE playbook_runs SET status = 'running' WHERE run_id = '${runId}'`)
  const closed = await STEP_HANDLERS.close_advisory(ctx)
  assert.deepEqual(closed, { kind: 'end', outcome: 'closed', output: { closed: 1, advisory_ids: [w.advisoryId] } })
  const [adv] = await w.db.select().from(advisories)
  assert.equal(adv!.status, 'resolved')
  assert.ok(adv!.resolvedAt instanceof Date)
  const audit = await w.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'advisory_status_update'))
  assert.equal(audit.length, 1)
  assert.equal(audit[0]!.userId, w.userId)
  assert.equal(audit[0]!.targetEntity, w.advisoryId)
  assert.deepEqual(audit[0]!.previousState, { status: 'open' })
  assert.deepEqual(audit[0]!.newState, { status: 'resolved', via: 'playbook', run_id: runId, last_scanned: null, last_sbom: null })

  // nothing left to close the second time
  assert.deepEqual(await STEP_HANDLERS.close_advisory(ctx), { kind: 'end', outcome: 'nothing_to_close', output: { closed: 0 } })
})

test('nudgeStalledRuns re-sends the current step of a run stalled for 10 minutes, once', async () => {
  const w = await world()
  const { runId } = await startRun(w.db, w.queue, w.user, { advisory_id: w.advisoryId }) as { runId: string }
  const nudged = recordingQueue()
  assert.equal(await nudgeStalledRuns(w.db, nudged.queue, []), 0)
  assert.equal(await nudgeStalledRuns(w.db, nudged.queue, [runId]), 0, 'a fresh step is not stalled')
  w.t.raw.exec(`UPDATE playbook_run_steps SET status = 'running', updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-11 minutes') WHERE run_id = '${runId}' AND step_index = 0`)
  assert.equal(await nudgeStalledRuns(w.db, nudged.queue, [runId]), 1)
  assert.deepEqual(nudged.sent.map(s => s.body), [msg(runId, 0)])
  assert.equal((await stepsOf(w, runId))[0]!.status, 'pending')
  assert.equal(await nudgeStalledRuns(w.db, nudged.queue, [runId]), 0, 'the nudge marked it, so a second reader sends nothing')
})
