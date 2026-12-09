// One chat answer on the free models: the graph agent (kg/agent.ts) unchanged, with its model call
// routed through the free models (kg/llm/router.ts). Adds to the agent's event stream:
//
//   data: {"model": {"id","label"} | null, "notices": ["Switched from ... to ...: ..."]}   before sources
//
// When no free model is left, the answer is the evidence-only one (kg/evidenceOnly.ts): recorded facts
// under a banner, never an error event. A client that goes away stops the model calls.
import type { Env } from '../types'
import { accessFor } from './access'
import { runGraphAgent, type ChatTurn, type Emit, type GraphCtx, type GraphResult } from './agent'
import { evidenceOnlyAnswer } from './evidenceOnly'
import { CLASSIFY_AGAIN, CLASSIFY_PROMPT, isLabel, type ModelCall } from './guard'
import { catalogFor, pickModel, type CatalogModel, type Provider } from './llm/catalog'
import { Meter } from './llm/meter'
import { NoModelAvailable, routedModel, type Call, type Routed } from './llm/router'

export interface ChatRun {
  /** The route's agent context, without the model: the model comes from the router. */
  ctx: Omit<GraphCtx, 'ai'>
  meter: Meter
  /** The model the person picked; unknown or paid-but-not-allowed ids get the default free model. */
  model?: string
  /** Keeps the answer and the usage write alive after the response is returned (executionCtx.waitUntil). */
  waitUntil?: (p: Promise<unknown>) => void
  /** Tests: the provider call. */
  call?: Call
}

const MIN_DEADLINE_MS = 20_000
const MAX_DEADLINE_MS = 180_000
const DEFAULT_NAME = 'Security Advisory'
const CVE_ID = /CVE-\d{4}-\d{4,}/i
const NAME_TIMEOUT_MS = 10_000

/** CHAT_DEADLINE_MS as the whole answer's time limit, or undefined (the agent's own 180 s). */
export function deadlineFrom(env: Env): number | undefined {
  const v = Number.parseInt(String(env.CHAT_DEADLINE_MS ?? ''), 10)
  return Number.isFinite(v) && v >= MIN_DEADLINE_MS && v <= MAX_DEADLINE_MS ? v : undefined
}

/** A session name from the advisory summary alone: its CVE id, or its first four words. */
export function titleFor(summary: string): { name: string; category: string; emoji: string } {
  const cve = summary.match(CVE_ID)?.[0]
  if (cve) return { name: cve.toUpperCase(), category: 'CVE Vulnerability', emoji: '🔴' }
  const words = summary.trim().split(/\s+/).filter(Boolean).slice(0, 4).join(' ')
  return { name: words || DEFAULT_NAME, category: 'Other', emoji: '🔴' }
}

/** The model the chat is on, for the picker and the stream, or null when nothing answered. */
const shown = (m: CatalogModel | null) => (m ? { id: m.id, label: m.label } : null)

/**
 * The question-sorting call (guard.ts classify) asked once more when the reply is not a clear label.
 * Free models sometimes wrap the label in a sentence, and an unclear label sends the question to the
 * strict company-data path, where a general question such as "What is a CVE?" gets "I don't know".
 */
export function withLabelRetry(ai: ModelCall): ModelCall {
  return async (messages, tools, opts) => {
    const reply = await ai(messages, tools, opts)
    if (messages[0]?.content !== CLASSIFY_PROMPT || isLabel(reply.text)) return reply
    console.warn('[chatbot] classify: no clear label, asking once more')
    return ai([...messages, { role: 'assistant', content: reply.text.slice(0, 200) }, { role: 'user', content: CLASSIFY_AGAIN }], tools, opts)
  }
}

/** The agent's model call through the router, noting when no free model was left. */
function routedChat(run: ChatRun, signal: AbortSignal) {
  const env = run.ctx.env
  const chosen = pickModel(env, run.model)
  if (!chosen) return null
  const routed = routedModel(env, run.meter, chosen, signal, run.call)
  const state = { noModel: false }
  const ai: ModelCall = withLabelRetry(async (messages, tools, opts) => {
    try {
      const r = await routed.ai(messages, tools, opts)
      state.noModel = false // a later model answered: the answer is a real one
      return r
    } catch (err) {
      if (err instanceof NoModelAvailable) state.noModel = true
      throw err
    }
  })
  const ctx: GraphCtx = { ...run.ctx, ai, deadlineMs: run.ctx.deadlineMs ?? deadlineFrom(env) }
  return { routed, ctx, state }
}

function evidenceFor(run: ChatRun, question: string) {
  const { query, env, user, pickedTenant, advisoryContext, now } = run.ctx
  const access = accessFor(user, pickedTenant)
  // The agent gives the Platform Superadmin counts only, so this list of records never shows it a company's
  // breach register. Everything else it is shown is unchanged.
  return evidenceOnlyAnswer(query, env, user.role === 'superadmin' ? { ...access, breach: false } : access, question, advisoryContext ?? null, now)
}

/** The answer as Server-Sent Events. Null when no model is configured on this instance. */
export function chatStream(run: ChatRun, question: string, history: ChatTurn[]): Response | null {
  const ctl = new AbortController()
  const r = routedChat(run, ctl.signal)
  if (!r) return null
  const { routed, ctx, state } = r
  const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>()
  const writer = writable.getWriter()
  const enc = new TextEncoder()
  // A write that fails means the client went away: stop asking models.
  const send = async (e: Record<string, unknown>) => {
    try { await writer.write(enc.encode(`data: ${JSON.stringify(e)}\n\n`)) } catch (err) { ctl.abort(); throw err }
  }
  let replaced = false
  const emit: Emit = async (e) => {
    if (replaced) return // the evidence-only answer already went out; the agent's own end is dropped
    if (state.noModel && ('token' in e || 'error' in e)) {
      replaced = true
      const ev = await evidenceFor(run, question)
      await send({ token: ev.content })
      await send({ model: null, notices: routed.switches() })
      await send({ sources: ev.sources, kind: 'system', catching_up: false, evidence_only: true })
      return
    }
    if ('sources' in e) await send({ model: shown(routed.answeredBy()), notices: routed.switches() })
    await send(e)
  }
  const done = (async () => {
    try {
      await runGraphAgent(ctx, question, history, emit)
    } finally {
      try {
        await writer.write(enc.encode('data: [DONE]\n\n'))
        await writer.close()
      } catch { /* the client went away */ }
      await routed.flush()
    }
  })().catch(err => console.error('[chatbot] stream failed:', err instanceof Error ? err.message : err))
  run.waitUntil?.(done)
  return new Response(readable, { headers: { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' } })
}

/** The answer as one JSON reply (the graphReply shape, plus model and notices). Null when no model is configured. */
export async function chatJson(run: ChatRun, question: string, history: ChatTurn[]): Promise<{ body: Record<string, unknown>; status: 200 | 500 } | null> {
  const r = routedChat(run, new AbortController().signal)
  if (!r) return null
  const { routed, ctx, state } = r
  let result: GraphResult
  try {
    result = await runGraphAgent(ctx, question, history, async () => {})
  } finally {
    run.waitUntil ? run.waitUntil(routed.flush()) : await routed.flush()
  }
  const notices = routed.switches()
  if (state.noModel) {
    const ev = await evidenceFor(run, question)
    return { status: 200, body: { type: 'ai', content: ev.content, kind: 'system', tools: [], sources: ev.sources, proposals: [], catching_up: false, model: null, notices, evidence_only: true } }
  }
  if (result.failed) return { body: { type: 'text', content: 'Something went wrong. Please try again.' }, status: 500 }
  return {
    status: 200,
    body: { type: 'ai', content: result.content, kind: result.kind, tools: result.tools, sources: result.sources, proposals: result.proposal ? [result.proposal] : [], catching_up: result.catchingUp, model: shown(routed.answeredBy()), notices },
  }
}

export interface ModelEntry {
  id: string
  label: string
  provider: Provider
  available: boolean
  reason?: 'daily_limit' | 'cooling_down'
  default: boolean
  /** About how many answers this model has left today; null when it is not metered. */
  left_estimate: number | null
}

/** The picker's list: every model this instance may use, with today's availability. */
export function modelList(env: Env, meter: Meter): ModelEntry[] {
  const def = pickModel(env, undefined)?.id
  return catalogFor(env).map((m) => {
    const reason = meter.blocked(m)
    return { id: m.id, label: m.label, provider: m.provider, available: reason === null, ...(reason ? { reason } : {}), default: m.id === def, left_estimate: meter.leftEstimate(m) }
  })
}

/** Names an advisory chat with a free model, or from the summary when none answers in time. */
export async function nameSession(env: Env, summary: string, recommendedAction: string, call?: Call): Promise<{ name: string; category: string; emoji: string }> {
  const fallback = titleFor(summary)
  const chosen = pickModel(env, undefined)
  if (!chosen) return fallback
  const routed = routedModel(env, await Meter.load(env.KV_CACHE, env), chosen, undefined, call)
  const prompt =
    `You are categorising a security advisory for a CAASM dashboard.\n` +
    `Summary: ${summary}\n` +
    `Action: ${recommendedAction.slice(0, 300)}\n\n` +
    `Reply with ONLY valid JSON (no markdown) in this exact shape:\n` +
    `{"name":"<4 words max>","category":"<CVE Vulnerability|Network Issue|Config Drift|Access Control|Malware|Other>","emoji":"<one emoji>"}`
  try {
    const reply = await routed.ai([{ role: 'user', content: prompt }], undefined, { maxTokens: 300, temperature: 0, timeoutMs: NAME_TIMEOUT_MS })
    const json = reply.text.match(/\{[\s\S]*\}/)?.[0]
    if (!json) return fallback
    const parsed = JSON.parse(json) as { name?: unknown; category?: unknown; emoji?: unknown }
    const str = (v: unknown, max: number) => (typeof v === 'string' && v.trim() && v.length <= max ? v.trim() : null)
    return {
      name: str(parsed.name, 60) ?? fallback.name,
      category: str(parsed.category, 40) ?? fallback.category,
      emoji: str(parsed.emoji, 8) ?? fallback.emoji,
    }
  } catch {
    return fallback
  } finally {
    await routed.flush()
  }
}
