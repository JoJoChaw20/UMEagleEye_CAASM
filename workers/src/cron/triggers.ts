import { refreshRelationships } from '../services/relationshipRefresh'
import type { Env } from '../types'
import { getDb } from '../db/client'
import { runDriftAudit } from '../services/drift'
import { savePostureSnapshot } from '../services/posture'
import { purgeOldData } from '../services/retention'
import { CTI_INGEST_LOCK } from '../services/cti'
import { runAlertHygiene } from '../services/alertHygiene'
import { rescoreAssets } from '../lib/rescore'
import { refreshTenantBaselines } from '../services/securityBaseline'
import { syncAllIntegrations } from '../services/integrationSync'
import { searchOneStaleAwsConnection } from '../services/awsRegions'
import { syncRetiredAlerts } from '../services/sourceChecks'
import { archiveStaleDiscovered } from '../services/assetArchive'
import { queueWeeklyScans, refreshSensors } from '../services/discoverySensor'
import { refreshCveAlertScores } from '../services/alertScores'
import { runKgSyncJob, signalKgSyncSafe } from '../kg/sync'
import { kgQuery } from '../kg/store'
import { recordJob, refreshPerf, timedJob } from '../kg/perf'
import { refreshPlatformProblems } from '../kg/problems'
import { tenants } from '../db/schema'
import { recordWeeks } from '../services/weekly'
import { isoWeek } from '../lib/weekly'
import { isMonthlyReportDay, monthlyReportName } from '../lib/monthlyReport'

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

export async function handleCron(controller: ScheduledController, env: Env): Promise<void> {
  const db = getDb(env.DATABASE_URL)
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
        // runIngestStep), since all of them in this run exceed the CPU limit.
        await env.KV_CACHE.put(CTI_INGEST_LOCK, '1', { expirationTtl: 3600 })
        await env.ADVISORY_QUEUE.send({ type: 'cti_ingest', triggeredBy: 'schedule' })
        console.log('[cti-ingestion] CTI feed ingestion queued')
        break
      }

      case 'posture-snapshot': {
        const tenantIds = (await db.select({ tenantId: tenants.tenantId }).from(tenants)).map((t) => t.tenantId)
        // The platform-wide snapshot, and one per tenant: tenant reports read their own trend,
        // which only the manual "Save snapshot" wrote before.
        await step(env, 'posture-snapshot', async () => {
          await savePostureSnapshot(db)
          for (const id of tenantIds) await savePostureSnapshot(db, id)
          return `Posture snapshot saved (platform and ${tenantIds.length} tenant(s))`
        })
        await step(env, 'retention', async () => {
          const purged = await purgeOldData(db)
          return `Purged ${purged.cti} stale CTI indicators, ${purged.events} closed events, ${purged.scans} old scan records, ${purged.findings} long-fixed CVE findings, ${purged.publicAddresses} unused public addresses, ${purged.addresses} old address rows, ${purged.identifiers} old identifiers, ${purged.merges} merge journals past undo, ${purged.drift} old drift history rows`
        })
        await step(env, 'alert-hygiene', async () => {
          const closed = await runAlertHygiene(db)
          return `Closed ${closed.cve} CVE alerts without an SBOM, ${closed.newDevices} reviewed or stale new-device alerts; resolved ${closed.advisories} advisories of closed alerts`
        })
        // Criticality is recomputed on every scan, inventory and edit; this applies a
        // scoring-rule change to assets nothing has touched since (manual ones, say).
        // One read per tenant, writes only for scores that moved.
        // Then CVE alerts are rescored with the criticality their asset has now, also
        // catching changes made by scans since the alert's last SBOM upload.
        await step(env, 'rescore', async () => {
          let changed = 0, alerts = 0
          for (const id of tenantIds) {
            changed += (await rescoreAssets(db, id)).scoresChanged
            alerts += await refreshCveAlertScores(db, { tenantId: id })
          }
          return `${changed} criticality score(s) changed, ${alerts} CVE alert risk score(s) updated`
        })
        // Integrations (services/integrationSync.ts): each tool's records read again, differences written.
        await step(env, 'integration-sync', async () => {
          const r = await syncAllIntegrations(env, db)
          return `${r.synced} integration(s) synced, ${r.failed} failed`
        })
        // Discovered devices unseen for 30 days archived, archived ones unseen 90 days more deleted
        // (services/assetArchive.ts); after the syncs, so a register that lists one keeps it
        await step(env, 'asset-archive', async () => {
          const r = await archiveStaleDiscovered(db)
          return `${r.archived} Discovered device(s) archived, ${r.deleted} archived device(s) deleted`
        })
        // Discovery (services/discoverySensor.ts): each network's sensor chosen again (an agent that went
        // offline is replaced), then a full scan of every network not scanned for a week (D8)
        await step(env, 'discovery', async () => {
          let changed = 0
          for (const id of tenantIds) if (await refreshSensors(db, env, id)) changed++
          const queued = await queueWeeklyScans(db, env)
          return `discovery sensors changed in ${changed} tenant(s); ${queued} weekly network scan(s) queued`
        })
        // Retired but active for every tenant, after the syncs: devices a person marked retired, lost or
        // disposed and seen since (services/sourceChecks.ts; a register's own are also done by its sync)
        await step(env, 'retired-active', async () => {
          let opened = 0, resolved = 0
          for (const id of tenantIds) {
            const r = await syncRetiredAlerts(db, id)
            opened += r.opened; resolved += r.resolved
          }
          return `${opened} Retired but active alert(s) opened, ${resolved} resolved`
        })
        // Security baseline (services/securityBaseline.ts): re-judged from each computer's stored
        // inventory ("OS still supported" depends on today's date), then the Below baseline alerts.
        await step(env, 'security-baseline', async () => {
          let changed = 0, opened = 0, resolved = 0
          for (const id of tenantIds) {
            const r = await refreshTenantBaselines(db, id)
            changed += r.changed; opened += r.opened; resolved += r.resolved
          }
          return `${changed} baseline(s) changed, ${opened} alert(s) opened, ${resolved} resolved`
        })
        // Weekly history (services/weekly.ts): the week that just ended (Monday), and any missing before
        // it; each tenant's Weekly Summary report for a week just ended is queued (the report queue).
        // Reports made on schedule are in each tenant's report language (tenants.report_language, lib/language.ts)
        const reportLang = new Map((await db.select({ id: tenants.tenantId, lang: tenants.reportLanguage }).from(tenants)).map((t) => [t.id, t.lang]))
        await step(env, 'weekly-history', async () => {
          const r = await recordWeeks(db)
          for (const w of r.live) {
            const name = `weekly_${isoWeek(w.weekStart)}_${w.tenantId.slice(0, 8)}.pdf`
            await env.ADVISORY_QUEUE.send({ type: 'report', reportType: 'weekly', filename: name, r2Key: name,
              requestedBy: 'schedule', tenantId: w.tenantId, language: reportLang.get(w.tenantId) ?? 'en' })
          }
          return `${r.weeks} week(s) recorded for ${r.tenants} tenant(s); ${r.live.length} weekly report(s) queued`
        })
        // Monthly report on the 1st (lib/monthlyReport.ts; RMiT App 5 C.3, shown on the Frameworks page):
        // each tenant's Monthly report for the month that just ended, through the report queue.
        if (isMonthlyReportDay(new Date())) {
          await step(env, 'monthly-report', async () => {
            const now = new Date()
            for (const id of tenantIds) {
              const filename = monthlyReportName(now, id)
              await env.REPORT_QUEUE.send({ type: 'report', reportType: 'monthly', filename,
                r2Key: `reports/${id}/${filename}`, requestedBy: 'schedule', tenantId: id, language: reportLang.get(id) ?? 'en' })
            }
            return `${tenantIds.length} monthly report(s) queued`
          })
        }
        // Safety net for the relationships (they are also rebuilt when devices come or go).
        await step(env, 'relationships', async () => {
          let made = 0
          for (const id of tenantIds) made += (await refreshRelationships(env, id))?.relationships ?? 0
          return `${made} relationship(s) worked out for ${tenantIds.length} tenant(s)`
        })
        break
      }

    }
  } catch (err) {
    console.error(`[cron] ${name} failed:`, err)
  }
}
