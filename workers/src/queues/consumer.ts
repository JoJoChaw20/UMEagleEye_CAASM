import { buildPdf } from '../../../frontend/src/utils/reportPdf.js'
import { buildReportData } from '../services/reportData'
import { isReportType } from '../lib/reportPeriod'
import type { Env } from '../types'
import { getDb } from '../db/client'
import { isOpenEvent } from '../lib/eventStatus'
import { generateAdvisory } from '../services/advisory'
import { savePostureSnapshot } from '../services/posture'
import { CTI_INGEST_LOCK, CTI_STEPS, runIngestStep, type CtiStep } from '../services/cti'
import { invalidateAgentHub } from '../services/agentHub'
import { mycertSourceOf } from '../services/mycert'
import { runDriftAudit } from '../services/drift'
import { runServiceCves, type ServiceCveJob } from '../services/serviceCves'
import { checkMaliciousPackages } from '../services/maliciousPackages'
import { postureMetrics, assets, events, advisories, users } from '../db/schema.d1'
import { langOf, type Lang } from '../lib/language'
import { and, desc, eq, inArray, sql } from 'drizzle-orm'
import { handleKgSyncMessages, signalKgSyncSafe } from '../kg/sync'
import { recordJob } from '../kg/perf'
import { runNightlyUnit, type NightlyJob } from '../cron/nightly'
import { ACTIVE_ADVISORY_STATUSES, advisoryInTenant } from '../lib/advisoryScope'
import { handlePlaybookBatch, isPlaybookQueue } from './playbooks'
import { putReportMeta } from '../services/reportStore'
import { handleKbLearnData } from '../knowledge/dataGaps'

interface AdvisoryJob {
  type: 'advisory'
  eventId: string
  userId: string
}

interface ReportJob {
  type: 'report'
  reportType: 'weekly' | 'monthly' | 'executive'
  filename?: string
  r2Key?: string
  requestedBy: string
  tenantId?: string
  /** 'en' | 'ms' (lib/language.ts); English when missing (jobs queued before build 4) */
  language?: string
}

interface CtiIngestJob {
  type: 'cti_ingest'
  triggeredBy?: string
  /** One feed per job (services/cti.ts runIngestStep); none = the first */
  step?: CtiStep
}

// A scan upload sends all its assets in one message (assetIds); an inventory upload sends one (assetId).
interface DriftCheckJob {
  type: 'drift_check'
  assetId?: string
  assetIds?: string[]
  scanId?: string
  agentId?: string
}

// Applies the graph's outstanding changes (kg/sync.ts); sent by signalKgSync and by itself while work remains
interface KgSyncJob {
  type: 'kg_sync'
}

// One device's packages against the malicious-package records (services/maliciousPackages.ts);
// osv false = only its package findings (sent after /sbom/ingest-cve, its SBOM was asked already)
interface MaliciousPackagesJob {
  type: 'malicious_packages'
  assetId: string
  osv?: boolean
}

// Learn the public ids seen in alerts from their official pages (knowledge/dataGaps.ts); writes no graph table
interface KbLearnDataJob {
  type: 'kb_learn_data'
}

type Job = AdvisoryJob | ReportJob | CtiIngestJob | NightlyJob | ServiceCveJob | KgSyncJob | MaliciousPackagesJob | KbLearnDataJob

// The same report as the dashboard's download: same data (services/reportData.ts), same
// layout (frontend/src/utils/reportPdf.js). A queued report is always a tenant's (only tenant
// admins can queue one), or every tenant's when no tenant is given.
async function buildReportPdf(db: ReturnType<typeof getDb>, reportType: string, tenantId: string | undefined, kv: KVNamespace, lang: Lang): Promise<ArrayBuffer> {
  if (!isReportType(reportType)) throw new Error(`Unknown report type: ${reportType}`)
  const data = await buildReportData(db, tenantId, reportType, kv, lang)
  return buildPdf(data, reportType, lang).output('arraybuffer')
}

export async function handleQueue(batch: MessageBatch<unknown>, env: Env): Promise<void> {
  // Playbook steps have their own queue and consumer (queues/playbooks.ts); nothing below sees them.
  if (isPlaybookQueue(batch.queue)) return handlePlaybookBatch(batch, env)
  const db = getDb(env)

  // Drift checks queued by scan ingest: run them together right away so a new
  // risky port or MAC change becomes an alert minutes after the scan, not at
  // the next 15-minute cron.
  const driftMsgs = batch.messages.filter(m => (m.body as { type?: string })?.type === 'drift_check')
  if (driftMsgs.length > 0) {
    const ids = [...new Set(driftMsgs.flatMap(m => {
      const job = m.body as DriftCheckJob
      return [...(job.assetIds ?? []), ...(job.assetId ? [job.assetId] : [])]
    }))]
    try {
      const driftStart = Date.now()
      const created = await runDriftAudit(db, null, ids)
      recordJob(env, 'drift_check', Date.now() - driftStart, true)
      console.log(`[drift_check] ${ids.length} asset(s) checked, ${created} new alert(s)`)
      if (created > 0) await signalKgSyncSafe(env)
      for (const m of driftMsgs) m.ack()
    } catch (err) {
      recordJob(env, 'drift_check', 0, false)
      console.error('[drift_check] failed:', err)
      for (const m of driftMsgs) m.retry()
    }
  }

  // Set when a job wrote tables the graph reads; one signal after the batch (never for kg_sync itself).
  let wrote = false

  for (const message of batch.messages) {
    const job = message.body as Job
    const handledApart = (job as { type?: string })?.type
    if (handledApart === 'drift_check' || handledApart === 'kg_sync') continue

    const jobStart = Date.now()
    const jobName = String((job as { type?: string })?.type ?? 'unknown').slice(0, 40)
    try {
      if (job.type === 'advisory') {
        // written in the requesting user's language (users.language, lib/language.ts)
        const [requester] = job.userId && /^[0-9a-f-]{36}$/i.test(job.userId)
          ? await db.select({ language: users.language }).from(users).where(eq(users.userId, job.userId)).limit(1) : []
        const advisory = await generateAdvisory(
          db, job.eventId,
          env.OPENROUTER_API_KEY, env.OPENROUTER_MODEL, env.DEEPSEEK_API_KEY,
          { kv: env.KV_CACHE, nvdKey: env.NVD_API_KEY, lang: langOf(requester?.language) },
        )
        if (advisory) {
          console.log(`[advisory] Generated ${advisory.advisoryId} for ${advisory.assetLabel} (${advisory.severity} ${advisory.eventType})`)
          wrote = true
        }
        message.ack()
      } else if (job.type === 'report') {
        const filename = job.filename ?? `report_${job.reportType}_${Date.now()}.pdf`
        const r2Key    = job.r2Key    ?? filename
        try {
          const pdfBytes = await buildReportPdf(db, job.reportType ?? 'executive', job.tenantId, env.KV_CACHE, langOf(job.language))

          await env.REPORTS_BUCKET.put(r2Key, pdfBytes, {
            httpMetadata: { contentType: 'application/pdf' },
          })

          const meta = {
            filename,
            report_type: job.reportType,
            created_at:  new Date().toISOString(),
            r2_key:      r2Key,
            tenant_id:   job.tenantId ?? null,
            status:      'completed',
            language:    langOf(job.language),
          }
          await putReportMeta(env.KV_CACHE, meta)   // kept 13 months (services/reportStore.ts)
        } catch (pdfErr) {
          console.error('[report] PDF generation failed:', pdfErr)
          // Mark as failed so the UI shows an error instead of spinning forever
          const failedMeta = {
            filename,
            report_type: job.reportType,
            created_at:  new Date().toISOString(),
            r2_key:      r2Key,
            tenant_id:   job.tenantId ?? null,
            status:      'failed',
          }
          await env.KV_CACHE.put(`report:${filename}`, JSON.stringify(failedMeta), { expirationTtl: 24 * 3600 })
        }
        message.ack()
      } else if (job.type === 'service_cves') {
        const r = await runServiceCves(db, env.KV_CACHE, env.NVD_API_KEY, job)
        console.log(`[service_cves] ${r.devices} device(s): ${r.created} new, ${r.refreshed} still vulnerable, ${r.resolved} closed; `
          + `${r.nvdCalls} NVD lookup(s)${r.failed ? ` (${r.failed} failed)` : ''}${r.deferred.length ? `, ${r.deferred.length} device(s) deferred` : ''}`)
        // NVD's budget per job ran out: the rest in a minute (cached lookups are free then). Lookups
        // that failed are tried in 3 more jobs at most; after that the next scan brings them back.
        const attempt = (job.attempt ?? 0) + (r.failed ? 1 : 0)
        if (r.deferred.length && attempt <= 3) {
          await env.ADVISORY_QUEUE.send({ ...job, assetIds: r.deferred, attempt }, { delaySeconds: 60 })
        }
        message.ack()
      } else if (job.type === 'malicious_packages') {
        const r = await checkMaliciousPackages(db, env.KV_CACHE, { assetId: job.assetId, osv: job.osv })
        console.log(`[malpkg] ${r.checked} package(s) asked, ${r.malicious} malicious: ${r.created} new, ${r.reopened} reopened, ${r.resolved} resolved`)
        if (r.created || r.reopened || r.resolved) wrote = true
        message.ack()
      } else if (job.type === 'cti_ingest') {
        const next = await runIngestStep(db, env.KV_CACHE, {
          threatFox: env.THREATFOX_API_KEY,
          // new MyCERT events change every tenant's sightings list, which the AgentHub caches
          eventsChanged: () => invalidateAgentHub(env, { all: true }),
          // MyCERT refuses the queue job (no request from Malaysia): its pages come from the harvest in KV
          fetchMycert: mycertSourceOf(env.KV_CACHE),
        }, job.step ?? CTI_STEPS[0]!)
        if (next) {
          await env.ADVISORY_QUEUE.send({ type: 'cti_ingest', step: next, triggeredBy: job.triggeredBy })
        } else {
          console.log(`[cti_ingest] Feeds ingested (triggered by: ${job.triggeredBy ?? 'system'})`)
          // Release the lock so re-ingestion can be triggered again
          await env.KV_CACHE.delete(CTI_INGEST_LOCK)
        }
        wrote = true
        message.ack()
      } else if (job.type === 'nightly') {
        // One unit of the nightly job, then the next message (cron/nightly.ts). A unit's own failure is caught
        // there: it must not reach message.retry(), whose max_retries would end the chain. Only a failed send
        // of the next message lands in the catch below, and the unit is safe to run again.
        const next = await runNightlyUnit(env, db, job)
        if (next) await env.ADVISORY_QUEUE.send(next)
        message.ack()
      } else if (job.type === 'kb_learn_data') {
        await handleKbLearnData(env, db)
        message.ack()
      } else {
        message.ack()
      }
      recordJob(env, jobName, Date.now() - jobStart, true)
    } catch (err) {
      recordJob(env, jobName, Date.now() - jobStart, false)
      console.error('Queue job failed:', err)
      message.retry()
    }
  }

  // Last, so the sync's request budget cannot take subrequests from the jobs above.
  await handleKgSyncMessages(env, batch.messages.filter(m => (m.body as { type?: string })?.type === 'kg_sync'))

  if (wrote) await signalKgSyncSafe(env)
}
