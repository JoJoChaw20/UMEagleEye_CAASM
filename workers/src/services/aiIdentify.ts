// The AI step of device identification (step 9a; the rules, prompt and checks are in lib/aiIdentify.ts).
// It reads each device as stored (after a scan upload has been saved, or when a person asks), and asks
// about those whose evidence changed since their stored AI answer (lib/aiIdentify.ts storedEvidenceKey,
// the same for uploads and the Identify with AI button); a person's request asks again regardless. The
// answers go onto the devices' os_info (ai_description, ai_suggestion, ai_evidence, ai_identification)
// and their type hint is worked out again, so the asset page's Identification card can use them. A failed
// or late call, or a device the model left out, stores no answer but a failure mark (ai_failed_evidence,
// ai_failed_at): uploads skip that device for AI_FAILED_RETRY_MS unless its evidence changes, so a model that
// is down or out of quota (30 Dec: every call refused for a week, ~200 calls a day on staging) is not asked
// again with every upload. A person's request asks regardless.

import { eq } from 'drizzle-orm'
import type { Env } from '../types'
import { getDb } from '../db/client'
import { inJson, jsonMerge } from '../db/d1Sql'
import { assets } from '../db/schema.d1'
import { AI_SYSTEM_PROMPT, aiOsFields, parseAiAnswers, payloadFromAsset, storedEvidenceKey, type AiHostPayload } from '../lib/aiIdentify'
import { deviceTypeHint } from '../lib/deviceHints'

/** Devices per request. */
export const AI_MAX_HOSTS = 60
/** Devices per call, the calls made side by side (a Worker keeps 6 connections open at once). One call
 *  about 40 devices outran the time limit and stored nothing (2 Dec, jo network). A person waiting for the
 *  answers has up to 80 s per call; after a scan upload's response a Worker has only 30 s left, and the
 *  model took 23-78 s for 5 to 10 devices (3 Dec), so those calls are smaller. */
const CHUNK_WAITING = 10
const CHUNK_AFTER_RESPONSE = 4
const MAX_CALLS = 6
export const AI_TIMEOUT_AFTER_RESPONSE_MS = 25_000
export const AI_TIMEOUT_WAITING_MS = 80_000
/** After a failed call, uploads leave the device alone this long (same evidence). */
export const AI_FAILED_RETRY_MS = 24 * 3600_000

export interface AiJob { assetId: string; isGateway?: boolean }
interface Prepared { assetId: string; evidenceKey: string; payload: AiHostPayload }

export interface IdentifyOptions {
  /** A person asked: ask even when the evidence is unchanged, wait up to AI_TIMEOUT_WAITING_MS per call. */
  asked?: boolean
  fetchFn?: typeof fetch
}

/** Identify these devices and store the answers; returns how many were stored. */
export async function identifyHosts(env: Env, jobs: AiJob[], opts: IdentifyOptions = {}): Promise<number> {
  if (!env.OPENROUTER_API_KEY || !jobs.length) return 0
  const asked = !!opts.asked
  const fetchFn = opts.fetchFn ?? fetch
  const db = getDb(env)
  const gateway = new Set(jobs.filter((j) => j.isGateway).map((j) => j.assetId))
  const rows = await db.select({ assetId: assets.assetId, ip: assets.ipAddress, mac: assets.macAddress, hostname: assets.hostname,
    vendor: assets.hardwareVendor, osInfo: assets.osInfo, deviceType: assets.deviceType, owner: assets.owner })
    .from(assets).where(inJson(assets.assetId, [...new Set(jobs.map((j) => j.assetId))]))
  const todo: Prepared[] = []
  const now = Date.now()
  for (const r of rows) {
    if (!r.ip) continue                         // nothing to go on, and answers are matched by address
    const os = (r.osInfo ?? null) as Record<string, unknown> | null
    const payload = payloadFromAsset({ ip: r.ip, mac: r.mac, hostname: r.hostname, vendor: r.vendor, osInfo: os,
      deviceType: r.deviceType, owner: r.owner, isGateway: gateway.has(r.assetId) })
    const evidenceKey = storedEvidenceKey(payload)
    if (!asked && os?.['ai_evidence'] === evidenceKey && os?.['ai_identification']) continue
    if (!asked && os?.['ai_failed_evidence'] === evidenceKey
      && now - Date.parse(String(os?.['ai_failed_at'] ?? '')) < AI_FAILED_RETRY_MS) continue
    todo.push({ assetId: r.assetId, evidenceKey, payload })
  }
  if (!todo.length) return 0

  const size = asked ? CHUNK_WAITING : CHUNK_AFTER_RESPONSE
  const all = todo.slice(0, Math.min(AI_MAX_HOSTS, size * MAX_CALLS))
  if (todo.length > all.length) console.log(`[ai-identify] ${todo.length - all.length} devices left for the next upload`)
  // one call per chunk; a device's address appears once per call, since answers are matched by it
  const chunks: Prepared[][] = []
  for (const p of all) {
    const open = chunks.find((c) => c.length < size && !c.some((q) => q.payload.ip === p.payload.ip))
    if (open) open.push(p)
    else chunks.push([p])
  }
  const timeoutMs = asked ? AI_TIMEOUT_WAITING_MS : AI_TIMEOUT_AFTER_RESPONSE_MS
  // one late or failed call loses only its own devices
  const done = await Promise.allSettled(chunks.map((batch) => identifyBatch(env, batch, fetchFn, timeoutMs)))
  return done.reduce((n, r) => {
    if (r.status === 'rejected') console.error('[ai-identify] call failed:', r.reason)
    return n + (r.status === 'fulfilled' ? r.value : 0)
  }, 0)
}

async function identifyBatch(env: Env, batch: Prepared[], fetchFn: typeof fetch, timeoutMs: number): Promise<number> {
  const model = env.OPENROUTER_MODEL ?? 'deepseek/deepseek-chat'
  const started = Date.now()
  let answers: ReturnType<typeof parseAiAnswers>
  try {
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
      const why = (await res.text().catch(() => '')).replace(/\s+/g, ' ').slice(0, 160)
      console.log(`[ai-identify] ${model}: status=${res.status}, hosts=${batch.length}, ${Date.now() - started} ms ${why}`)
      await markFailed(env, batch)
      return 0
    }
    const data = await res.json() as { choices?: { message?: { content?: string } }[] }
    answers = parseAiAnswers(data.choices?.[0]?.message?.content ?? '', batch.map((j) => j.payload.ip))
  } catch (err) {
    await markFailed(env, batch).catch(() => {})
    throw err
  }
  console.log(`[ai-identify] ${model}: hosts=${batch.length}, answers=${answers.length}, ${Date.now() - started} ms`)
  const answered = new Set(answers.map((a) => a.ip))
  await markFailed(env, batch.filter((j) => !answered.has(j.payload.ip)))
  if (!answers.length) return 0

  const db = getDb(env)
  const byIp = new Map(batch.map((j) => [j.payload.ip, j]))
  const ids = [...new Set(answers.map((a) => byIp.get(a.ip)!.assetId))]
  const rows = await db.select({ assetId: assets.assetId, hostname: assets.hostname, mac: assets.macAddress,
    vendor: assets.hardwareVendor, osInfo: assets.osInfo }).from(assets).where(inJson(assets.assetId, ids))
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
      osInfo: jsonMerge(assets.osInfo, patch) as never,
      deviceTypeHint: hint,
    }).where(eq(assets.assetId, job.assetId))]
  })
  if (stmts.length) await db.batch(stmts as unknown as Parameters<typeof db.batch>[0])
  return stmts.length
}

/** Marks devices the model gave no answer for, so uploads leave them alone for AI_FAILED_RETRY_MS. */
async function markFailed(env: Env, batch: Prepared[]): Promise<void> {
  if (!batch.length) return
  const db = getDb(env)
  const at = new Date().toISOString()
  const stmts = batch.map((j) => db.update(assets)
    .set({ osInfo: jsonMerge(assets.osInfo, { ai_failed_evidence: j.evidenceKey, ai_failed_at: at }) as never })
    .where(eq(assets.assetId, j.assetId)))
  await db.batch(stmts as unknown as Parameters<typeof db.batch>[0])
}

/** identifyHosts after the response has gone (the scan upload's execution context). */
export function identifyHostsLater(
  c: { env: Env; executionCtx: { waitUntil(p: Promise<unknown>): void } }, jobs: AiJob[],
): void {
  if (!jobs.length || !c.env.OPENROUTER_API_KEY) return
  const job = identifyHosts(c.env, jobs).catch((err) => console.error('[ai-identify] failed:', err))
  try { c.executionCtx.waitUntil(job) } catch { /* no execution context (a test): it still runs */ }
}
