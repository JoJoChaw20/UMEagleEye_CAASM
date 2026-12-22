// lib/aiTriageSql.ts on the test D1: the import's statements close, mark and audit exactly as intended, and the
// next SBOM plan keeps the verdict; a later KEV reopens an AI-closed alert through the threat-intel refresh.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq, sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { auditLogs, ctiIndicators, cveFindings, events } from '../db/schema.d1'
import { cveSetHash, decide, type CurrentAlert, type Verdict } from './aiTriage'
import { importStatements } from './aiTriageSql'
import { KEV_SOURCE, refreshCveIntel } from '../services/threatIntel'

const run = { model: 'claude-opus-5-5', run: 'r1', at: '2026-12-22T06:00:00.000Z' }

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'pc', criticalityScore: 5 })
  const alertFor = async (name: string, cve: string) => {
    const [e] = await t.db.insert(events).values({ assetId, eventType: 'cve_detected', severity: 'high', compositeRiskScore: '50.00',
      details: { shape: 'package', package_type: 'npm', package_name: name, package_version: '1.0', cve_count: 1, fixable_count: 1, kev: false } }).returning()
    await t.db.insert(cveFindings).values({ eventId: e!.eventId, assetId, cveId: cve, packageType: 'npm', packageName: name, packageVersion: '1.0', severity: 'high', fixVersions: ['1.1'] })
    return e!.eventId
  }
  return { t, tenantId, assetId, alertFor }
}

const verdict = (eventId: string, cve: string, over: Partial<Verdict> = {}): Verdict => ({
  event_id: eventId, input_hash: cveSetHash([cve]), exploitability: 'unlikely_on_this_host', justification: 'vulnerable_code_not_in_execute_path',
  confidence: 'high', reason: 'only a dev dependency in a folder no running service loads', ...over,
})
const current = (eventId: string, assetId: string, cve: string): CurrentAlert =>
  ({ eventId, assetId, status: 'open', cveIds: [cve], kev: false, ctiMatch: false, touchedByPerson: false })

test('the import closes a high-confidence "unlikely", marks the rest, audits as the AI; a closed alert reopens on a new KEV', async () => {
  const w = await world()
  try {
    const closeId = await w.alertFor('lodash', 'CVE-2026-1001')
    const markId = await w.alertFor('axios', 'CVE-2026-1002')
    const actions = [
      { eventId: closeId, act: decide(verdict(closeId, 'CVE-2026-1001'), current(closeId, w.assetId, 'CVE-2026-1001'), run) },
      { eventId: markId, act: decide(verdict(markId, 'CVE-2026-1002', { confidence: 'medium' }), current(markId, w.assetId, 'CVE-2026-1002'), run) },
    ]
    for (const st of importStatements(actions, w.tenantId, run.model, run.at)) await w.t.db.run(sql.raw(st))

    const closed = (await w.t.db.select().from(events).where(eq(events.eventId, closeId)))[0]!
    assert.equal(closed.status, 'accepted_risk')
    assert.equal(closed.resolvedBy, null)
    assert.match(closed.resolutionNote ?? '', /^AI triage \(offline, claude-opus-5-5\): unlikely to be exploitable on this host\./)
    assert.deepEqual([(closed.details as any).ai_triage.closed, (closed.details as any).package_name], [true, 'lodash'])
    const marked = (await w.t.db.select().from(events).where(eq(events.eventId, markId)))[0]!
    assert.deepEqual([marked.status, (marked.details as any).ai_triage.confidence, (marked.details as any).ai_triage.closed], ['open', 'medium', false])
    const audit = await w.t.db.select().from(auditLogs).where(eq(auditLogs.targetEntity, closeId))
    assert.deepEqual(audit.map((a) => [a.userId, a.actorUsername, (a.newState as any).status]), [[null, 'ai-triage (offline, claude-opus-5-5)', 'accepted_risk']])

    // running the same statements again changes nothing: the closed alert is no longer open
    for (const st of importStatements(actions, w.tenantId, run.model, run.at)) await w.t.db.run(sql.raw(st))
    assert.equal((await w.t.db.select().from(auditLogs).where(eq(auditLogs.targetEntity, closeId))).length, 1)

    // CISA adds the CVE to KEV: the nightly refresh reopens the AI-closed alert and drops the verdict
    await w.t.db.insert(ctiIndicators).values({ source: KEV_SOURCE, indicatorType: 'cve', value: 'CVE-2026-1001' })
    await refreshCveIntel(w.t.db, { assetId: w.assetId })
    const reopened = (await w.t.db.select().from(events).where(eq(events.eventId, closeId)))[0]!
    assert.equal(reopened.status, 'open')
    assert.match(reopened.resolutionNote ?? '', /^Reopened: AI triage closed it as unlikely to be exploitable here, but CVE-2026-1001 is now exploited/)
    assert.equal((reopened.details as any).ai_triage, undefined)
  } finally { w.t.close() }
})
