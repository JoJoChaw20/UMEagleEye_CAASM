import type { Env } from '../types'
import { getDb } from '../db/client'
import { firstNightlyJob } from './nightly'
import { runDriftAudit } from '../services/drift'
import { CTI_INGEST_LOCK } from '../services/cti'
import { searchOneStaleAwsConnection } from '../services/awsRegions'
import { runKgSyncJob, signalKgSyncSafe } from '../kg/sync'
import { kgQuery } from '../kg/store'
import { recordJob, refreshPerf, timedJob } from '../kg/perf'
import { refreshPlatformProblems } from '../kg/problems'
import { cancelIdleSolveRuns } from '../lib/solveRuns'
import { queueLearningForAllTenants } from '../playbooks/learn'
import { callLearnModel, withLearnLock } from '../knowledge/autoLearn'
import { weeklyKnowledgeRun } from '../knowledge/selfCorrect'
import { checkReleases, knowledgeStepsDue } from '../knowledge/releases'

// Maps cron expression to handler name for logging
function getCronName(cron: string): string {
  const names: Record<string, string> = {
    '0 */6 * * *':  'drift-audit',
    '0 22 * * *':   'cti-ingestion',
    '0 16 * * *':   'posture-snapshot',
    '30 15 * * *':  'aws-regions',
  }
  return names[cron] ?? cron
}

// One nightly step: its own failure no longer stops the steps after it (they all sat in one try,
// so a failed snapshot silently skipped cleanup and alert tidy-up every night). Each step's last
// result is kept in KV (cron:last:<step>, 30 days) for whoever needs to know it ran.
async function step(env: Env, name: string, run: () => Promise<string>): Promise<void> {
  const at = new Date().toISOString()
  const started = Date.now()
  try {
    const summary = await run()
    recordJob(env, name, Date.now() - started, true)
    console.log(`[${name}] ${summary}`)
    await env.KV_CACHE.put(`cron:last:${name}`, JSON.stringify({ ok: true, at, summary }), { expirationTtl: 30 * 86400 }).catch(() => {})
  } catch (err) {
    recordJob(env, name, Date.now() - started, false)
    console.error(`[${name}] failed:`, err)
    await env.KV_CACHE.put(`cron:last:${name}`, JSON.stringify({ ok: false, at, error: String(err).slice(0, 500) }), { expirationTtl: 30 * 86400 }).catch(() => {})
  }
}

// Plan B (knowledge/), after the feed update is queued: 6 AM Malaysia. Mondays: wrong entries remove themselves (rated
// down, or their official page changed), then the knowledge base learns from the most asked gaps (official pages' own
// text, live at once; at most 5 model calls, only to name a page). The 1st: is a newer MITRE ATT&CK or CWE release out?
async function knowledgeSteps(env: Env, db: ReturnType<typeof getDb>, at: number): Promise<void> {
  const due = knowledgeStepsDue(at)
  if (due.draft) await step(env, 'kb-learn', async () => {
    const r = await withLearnLock(env.KV_CACHE, () => weeklyKnowledgeRun(db, { fetch, nvdKey: env.NVD_API_KEY, model: callLearnModel(env) }))
    return r
      ? `${r.downvoted.length} removed by ratings, ${r.recheck.removed.length} removed as the page changed (${r.recheck.checked} checked, ${r.recheck.retry} to retry), ${r.learn.learned} learned, ${r.learn.skipped.length} gap(s) skipped`
      : 'Learning already running: skipped'
  })
  if (due.releases) await step(env, 'kb-releases', async () => {
    const r = await checkReleases(fetch, env.KV_CACHE)
    return `ATT&CK ${r.attack ?? '?'} (bundled ${r.bundled.attack}), CWE ${r.cwe ?? '?'} (bundled ${r.bundled.cwe})`
  })
}

export async function handleCron(controller: ScheduledController, env: Env): Promise<void> {
  const db = getDb(env)
  const name = getCronName(controller.cron)
  console.log(`[cron] Running: ${name} (${controller.cron})`)

  try {
    switch (name) {
      case 'drift-audit': {
        try {
          const count = await timedJob(env, 'drift-audit', () => runDriftAudit(db))
          console.log(`[drift-audit] Generated ${count} drift events`)
          if (count > 0) await signalKgSyncSafe(env)
        } finally {
          // Applies what the knowledge graph still has outstanding; its own failure stops nothing.
          await step(env, 'kg-sync', async () => { await runKgSyncJob(env); return 'Graph sync run' })
          // Solve: MCP fix runs idle for 24 hours are cancelled and their grants deleted (lib/solveRuns.ts).
          // Every 6 hours, so a run is cancelled between 24 and 30 hours after its last change.
          await step(env, 'solve-idle', async () => `${await cancelIdleSolveRuns(db, new Date())} idle fix run(s) cancelled`)
          // Plan A: every active tenant gets a learning pass (playbooks/learn.ts), in case a drain's message was lost.
          await step(env, 'playbook-learn', async () => env.PLAYBOOK_QUEUE
            ? `${await queueLearningForAllTenants(db, env.PLAYBOOK_QUEUE)} learning pass(es) queued` : 'No playbook queue')
          // Pulls the speed history into the graph and refreshes the platform problems; isolated like the rest.
          await step(env, 'perf-refresh', async () => {
            const q = kgQuery(env)
            const r = await refreshPerf(q, env)
            await refreshPlatformProblems(q, env)
            return r.ok ? `${r.windows} performance window(s) stored` : `Performance history not pulled (${r.reason})`
          })
        }
        break
      }

      case 'aws-regions': {
        // 11:30 PM MYT, its own run: the search over every region uses most of a Worker run's subrequests
        await step(env, 'aws-regions', () => searchOneStaleAwsConnection(env, db))
        break
      }

      case 'cti-ingestion': {
        // Queued like "Update feeds now": one feed per queue job (services/cti.ts
        // runIngestStep), since all of them in this run exceed the CPU limit. A run the superadmin
        // started by hand that is still going is not doubled: tonight's run is that one.
        if (await env.KV_CACHE.get(CTI_INGEST_LOCK)) {
          console.log('[cti-ingestion] a feed update is already running: skipped')
          await knowledgeSteps(env, db, controller.scheduledTime ?? Date.now())
          break
        }
        await env.KV_CACHE.put(CTI_INGEST_LOCK, '1', { expirationTtl: 3600 })
        await env.ADVISORY_QUEUE.send({ type: 'cti_ingest', triggeredBy: 'schedule' })
        console.log('[cti-ingestion] CTI feed ingestion queued')
        await knowledgeSteps(env, db, controller.scheduledTime ?? Date.now())
        break
      }

      case 'posture-snapshot': {
        // The nightly steps run as a chain of queue messages, one unit per invocation (cron/nightly.ts):
        // D1 counts every statement of an invocation toward 1,000, which the steps together can pass.
        await env.ADVISORY_QUEUE.send(firstNightlyJob(controller.scheduledTime ?? Date.now()))
        console.log('[posture-snapshot] nightly job queued')
        break
      }

    }
  } catch (err) {
    console.error(`[cron] ${name} failed:`, err)
  }
}
