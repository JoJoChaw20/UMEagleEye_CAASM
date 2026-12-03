// The AI step of device identification, after the scan upload has been answered (step 9a; the rules,
// prompt and checks are in lib/aiIdentify.ts). Only hosts whose evidence changed since their stored AI
// answer are sent (lib/hostEvidence.ts). The answers go onto the devices' os_info (ai_description,
// ai_suggestion, ai_evidence, ai_identification) and their type hint is worked out again, so the asset
// page's Identification card can use them. A failed or late call stores nothing: those hosts are sent
// again with the next upload that brings them.

import { eq, inArray, sql } from 'drizzle-orm'
import type { Env } from '../types'
import { getDb } from '../db/client'
import { assets } from '../db/schema'
import { AI_SYSTEM_PROMPT, aiOsFields, parseAiAnswers, type AiHostPayload } from '../lib/aiIdentify'
import { deviceTypeHint } from '../lib/deviceHints'

/** Hosts per request. */
export const AI_MAX_HOSTS = 60
/** Hosts per call, the calls made side by side: one call about 40 hosts outran the time limit and stored
 *  nothing (2 Dec, jo network); 6 calls of 10 also stay within a Worker's 6 open connections. */
export const AI_CHUNK = 10
/** After a scan upload's response a Worker has 30 s left; a request that waits for the answers (the
 *  Identify with AI button) has no such limit, and the model can take 25 s for 7 hosts. */
export const AI_TIMEOUT_AFTER_RESPONSE_MS = 25_000
export const AI_TIMEOUT_WAITING_MS = 80_000

export interface AiJob { assetId: string; evidenceKey: string; payload: AiHostPayload }

/** Identify these hosts and store the answers; returns how many were stored. */
export async function identifyHosts(env: Env, jobs: AiJob[], fetchFn: typeof fetch = fetch,
  timeoutMs = AI_TIMEOUT_AFTER_RESPONSE_MS): Promise<number> {
  if (!env.OPENROUTER_API_KEY || !jobs.length) return 0
  const all = jobs.slice(0, AI_MAX_HOSTS)
  if (jobs.length > all.length) console.log(`[ai-identify] ${jobs.length - all.length} hosts left for the next upload`)
  const chunks: AiJob[][] = []
  for (let i = 0; i < all.length; i += AI_CHUNK) chunks.push(all.slice(i, i + AI_CHUNK))
  // one late or failed call loses only its own hosts
  const done = await Promise.allSettled(chunks.map((batch) => identifyBatch(env, batch, fetchFn, timeoutMs)))
  return done.reduce((n, r) => {
    if (r.status === 'rejected') console.error('[ai-identify] call failed:', r.reason)
    return n + (r.status === 'fulfilled' ? r.value : 0)
  }, 0)
}

async function identifyBatch(env: Env, batch: AiJob[], fetchFn: typeof fetch, timeoutMs: number): Promise<number> {
  const model = env.OPENROUTER_MODEL ?? 'deepseek/deepseek-chat'
  const started = Date.now()
  const res = await fetchFn('https://openrouter.ai/api/v1/chat/completions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${env.OPENROUTER_API_KEY}` },
    body: JSON.stringify({
      model,
      messages: [{ role: 'system', content: AI_SYSTEM_PROMPT }, { role: 'user', content: JSON.stringify(batch.map((j) => j.payload)) }],
      response_format: { type: 'json_object' },
    }),
    signal: AbortSignal.timeout(timeoutMs),
  })
  if (!res.ok) {
    console.log(`[ai-identify] ${model}: status=${res.status}, hosts=${batch.length}, ${Date.now() - started} ms`)
    return 0
  }
  const data = await res.json() as { choices?: { message?: { content?: string } }[] }
  const answers = parseAiAnswers(data.choices?.[0]?.message?.content ?? '', batch.map((j) => j.payload.ip))
  console.log(`[ai-identify] ${model}: hosts=${batch.length}, answers=${answers.length}, ${Date.now() - started} ms`)
  if (!answers.length) return 0

  const db = getDb(env.DATABASE_URL)
  const byIp = new Map(batch.map((j) => [j.payload.ip, j]))
  const ids = [...new Set(answers.map((a) => byIp.get(a.ip)!.assetId))]
  const rows = await db.select({ assetId: assets.assetId, hostname: assets.hostname, mac: assets.macAddress,
    vendor: assets.hardwareVendor, osInfo: assets.osInfo }).from(assets).where(inArray(assets.assetId, ids))
  const rowById = new Map(rows.map((r) => [r.assetId, r]))
  const now = new Date()
  const stmts = answers.flatMap((a) => {
    const job = byIp.get(a.ip)!
    const row = rowById.get(job.assetId)
    if (!row) return []
    const patch = aiOsFields(a, job.evidenceKey, model, now)
    const merged = { ...((row.osInfo ?? {}) as Record<string, unknown>), ...patch }
    const hint = deviceTypeHint({ hostname: row.hostname, mac: row.mac, vendor: row.vendor, osInfo: merged })
    // merged onto what is stored now (a scan may have written since): only the AI's keys change
    return [db.update(assets).set({
      osInfo: sql`COALESCE(${assets.osInfo}, '{}'::jsonb) || ${JSON.stringify(patch)}::jsonb`,
      deviceTypeHint: hint,
    }).where(eq(assets.assetId, job.assetId))]
  })
  if (stmts.length) await db.batch(stmts as unknown as Parameters<typeof db.batch>[0])
  return stmts.length
}

/** identifyHosts after the response has gone (the scan upload's execution context). */
export function identifyHostsLater(
  c: { env: Env; executionCtx: { waitUntil(p: Promise<unknown>): void } }, jobs: AiJob[],
): void {
  if (!jobs.length || !c.env.OPENROUTER_API_KEY) return
  const job = identifyHosts(c.env, jobs).catch((err) => console.error('[ai-identify] failed:', err))
  try { c.executionCtx.waitUntil(job) } catch { /* no execution context (a test): it still runs */ }
}
