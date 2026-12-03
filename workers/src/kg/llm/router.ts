// The chatbot's ModelCall: the chosen free model, then the other free models, each checked against
// today's cap before it is called. A quota or rate error cools the provider down and moves on; once a
// chat has switched it stays on the new model. When no model is left, NoModelAvailable: the route then
// gives the evidence-only answer. Notices say what happened in plain words, never a status code.
import type { Env } from '../../types'
import type { ChatMessage, ModelCall, ModelOptions, ModelReply } from '../guard'
import { fallbackOrder, type CatalogModel } from './catalog'
import { Meter, estimateTokens } from './meter'
import { CALL_TIMEOUT_MS, callModel, type Outcome } from './providers'

export class NoModelAvailable extends Error {
  constructor() { super('no free model available') }
}

export interface Routed {
  ai: ModelCall
  answeredBy(): CatalogModel | null
  switches(): string[]
  flush(): Promise<void>
}

export type Call = (m: CatalogModel, env: Env, messages: ChatMessage[], tools: unknown[] | undefined, opts: ModelOptions & { signal?: AbortSignal }) => Promise<Outcome>

const OUT_ESTIMATE = 1200
// A fallback with less time than this is not started: it could not answer anyway.
const MIN_ATTEMPT_MS = 5_000
// When the time allows, a try leaves this much for one fallback, so a hung model cannot use it all.
const FALLBACK_RESERVE_MS = 30_000
// A model that did not answer in time is skipped for a short while, so the next chat does not wait on it again.
const TIMEOUT_COOL_S = 120
const REASON = {
  limit: 'the free daily limit was reached',
  busy: 'it is busy right now',
  slow: 'it did not answer in time',
  failed: 'it did not answer',
} as const

const aborted = () => new DOMException('The chat was stopped', 'AbortError')

export function routedModel(env: Env, meter: Meter, chosen: CatalogModel, signal?: AbortSignal, call: Call = callModel): Routed {
  let current = chosen
  let answered: CatalogModel | null = null
  const notes: string[] = []

  const ai: ModelCall = async (messages, tools, opts = {}): Promise<ModelReply> => {
    if (signal?.aborted) throw aborted()
    const est = {
      inTokens: estimateTokens(messages) + (tools?.length ? Math.ceil(JSON.stringify(tools).length / 4) : 0),
      outTokens: opts.maxTokens ?? OUT_ESTIMATE,
    }
    // The caller's time limit covers the whole chain of tries, not each one.
    const end = Date.now() + (opts.timeoutMs ?? CALL_TIMEOUT_MS)
    let why: string | null = null
    for (const m of fallbackOrder(env, current)) {
      if (!meter.allows(m, est)) { why ??= REASON.limit; continue }
      const left = end - Date.now()
      if (left < MIN_ATTEMPT_MS) { why ??= REASON.slow; break }
      const tryMs = left >= 2 * FALLBACK_RESERVE_MS ? left - FALLBACK_RESERVE_MS : left
      const out = await call(m, env, messages, tools, { ...opts, timeoutMs: tryMs, signal })
      if (signal?.aborted) throw aborted()
      if (out.kind === 'ok') {
        meter.record(m, out.usage)
        if (m.id !== current.id) {
          notes.push(`Switched from ${current.label} to ${m.label}: ${why ?? REASON.failed}.`)
          current = m
        }
        answered = m
        return out.reply
      }
      console.error(`[chatbot] ${m.id} ${out.kind}: ${out.detail}`)
      if (out.kind === 'quota') { await meter.coolDown(m.provider, meter.untilUtcMidnightS()); why ??= REASON.limit }
      else if (out.kind === 'rate') { await meter.coolDown(m.provider, out.retryAfterS ?? 60); why ??= REASON.busy }
      else if (out.kind === 'timeout') { await meter.coolDown(m.provider, TIMEOUT_COOL_S); why ??= REASON.slow }
      else why ??= REASON.failed
    }
    throw new NoModelAvailable()
  }

  return {
    ai,
    answeredBy: () => answered,
    switches: () => [...notes],
    flush: () => meter.flush(),
  }
}
