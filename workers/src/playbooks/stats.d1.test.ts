// Playbook scores (playbooks/stats.ts): per verification playbook, over the last 30 or 90 days.
import test from 'node:test'
import assert from 'node:assert/strict'
import { sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedTenant } from '../db/testing/seed'
import { newId } from '../db/d1Sql'
import type { DB } from '../db/client'
import { playbookStats } from './stats'

const DAY = 86_400_000
async function run(db: DB, tenantId: string, o: { playbook?: string; outcome?: string | null; startedDaysAgo: number; hoursToFinish?: number; auto?: number; cameBack?: boolean }) {
  const start = new Date(Date.now() - o.startedDaysAgo * DAY)
  const end = o.hoursToFinish == null ? null : new Date(start.getTime() + o.hoursToFinish * 3_600_000).toISOString()
  await db.run(sql`INSERT INTO playbook_runs (run_id, tenant_id, playbook_id, playbook_name, target_type, target_id, status, outcome, started_at, completed_at, auto_started, resurfaced_at)
    VALUES (${newId()}, ${tenantId}, ${o.playbook ?? 'verify-package-cve'}, 'n', 'advisory', ${newId()}, ${end ? 'completed' : 'running'}, ${o.outcome ?? null},
            ${start.toISOString()}, ${end}, ${o.auto ?? 0}, ${o.cameBack ? new Date().toISOString() : null})`)
}

test('scores per playbook: checks, fixed first time, still there, came back, started automatically, median days to close', async () => {
  const t = testDb()
  try {
    const a = await seedTenant(t.db, { name: 'Alpha' })
    const b = await seedTenant(t.db, { name: 'Bravo' })
    await run(t.db, a, { outcome: 'closed', startedDaysAgo: 10, hoursToFinish: 24, auto: 1 })
    await run(t.db, a, { outcome: 'closed', startedDaysAgo: 5, hoursToFinish: 72, cameBack: true })
    await run(t.db, a, { outcome: 'closed', startedDaysAgo: 3, hoursToFinish: 48 })
    await run(t.db, a, { outcome: 'still_detected', startedDaysAgo: 2, hoursToFinish: 3, auto: 1 })
    await run(t.db, a, { startedDaysAgo: 1 })                                                   // still going
    await run(t.db, a, { outcome: 'closed', startedDaysAgo: 60, hoursToFinish: 24 })             // outside 30 days
    await run(t.db, a, { playbook: 'mcp-fix', outcome: 'closed', startedDaysAgo: 1, hoursToFinish: 1 })  // not a verification playbook
    await run(t.db, a, { playbook: 'verify-port-closed', outcome: 'closed', startedDaysAgo: 4, hoursToFinish: 12 })
    await run(t.db, b, { outcome: 'closed', startedDaysAgo: 1, hoursToFinish: 240 })

    const s30 = await playbookStats(t.db, { tenantId: a }, 30)
    assert.deepEqual(s30.map((x) => x.playbook_id), ['verify-package-cve', 'verify-port-closed', 'verify-windows-patch'], 'every playbook, zeros included')
    const pkg = s30[0]!
    assert.deepEqual({ ...pkg, playbook_name: undefined }, {
      playbook_id: 'verify-package-cve', playbook_name: undefined, runs: 5, closed: 3, still_detected: 1, came_back: 1, auto_started: 2, median_days_to_close: 2,
    })
    assert.equal(s30[1]!.median_days_to_close, 0.5)
    assert.equal(s30[2]!.runs, 0)
    assert.equal(s30[2]!.median_days_to_close, null)
    assert.equal((await playbookStats(t.db, { tenantId: a }, 90))[0]!.runs, 6)

    // the platform superadmin: totals across organisations, no organisation named
    const all = await playbookStats(t.db, { tenantId: null }, 30)
    assert.equal(all[0]!.runs, 6)
    assert.equal(all[0]!.closed, 4)
    assert.equal(JSON.stringify(all).includes('Alpha'), false)
    assert.equal(JSON.stringify(all).includes(a), false)
  } finally { t.close() }
})

test('the chat runner: the caller\'s own organisation; totals for the platform superadmin; no organisation, no answer', async () => {
  const t = testDb()
  try {
    const { loadPlaybookResults } = await import('./stats')
    const a = await seedTenant(t.db)
    const b = await seedTenant(t.db)
    await run(t.db, a, { outcome: 'closed', startedDaysAgo: 2, hoursToFinish: 24 })
    await run(t.db, b, { outcome: 'closed', startedDaysAgo: 2, hoursToFinish: 24 })
    const mine = await loadPlaybookResults(t.db, { role: 'tenant_user', tenantId: a, actions: ['advisory.view'] }, 30) as any
    assert.equal(mine.days, 30)
    assert.equal(mine.playbooks[0].runs, 1)
    const all = await loadPlaybookResults(t.db, { role: 'superadmin', tenantId: null, actions: [] }, 90) as any
    assert.equal(all.playbooks[0].runs, 2)
    assert.match(all.scope, /all organisations/)
    assert.ok((await loadPlaybookResults(t.db, { role: 'tenant_user', tenantId: null, actions: ['advisory.view'] }, 30) as any).error)
    assert.match(String((await loadPlaybookResults(t.db, { role: 'tenant_user', tenantId: a, actions: ['asset.view'] }, 30) as any).error), /View advisories/)
  } finally { t.close() }
})
