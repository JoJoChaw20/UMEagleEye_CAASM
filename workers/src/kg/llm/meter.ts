// The chatbot's own daily caps, set below each free allowance and checked before every call, so a
// person is switched to another free model (or the evidence-only answer) instead of meeting a provider's
// limit error. One KV key per provider and UTC day holds the usage and any cool-down: a chat reads each
// once and writes each provider it used once (the Free plan allows 1,000 KV writes a day).
// Soft caps: two chats at the same moment can both pass; the margin under each free allowance absorbs it.
import type { Env } from '../../types'
import type { ChatMessage } from '../guard'
import type { CatalogModel, Provider } from './catalog'
import type { TokenUsage } from './providers'

export interface Usage { requests: number; neurons: number; coolUntil?: number }

type Metered = Exclude<Provider, 'paid'>
const METERED: Metered[] = ['workers-ai', 'groq', 'openrouter']
const DEFAULT_CAPS: Record<Metered, number> = { 'workers-ai': 7000, groq: 400, openrouter: 40 }
const CAP_VARS: Record<Metered, keyof Env> = { 'workers-ai': 'WA_DAILY_NEURONS_CAP', groq: 'GROQ_DAILY_REQUESTS_CAP', openrouter: 'OR_DAILY_REQUESTS_CAP' }
// About what one answer costs, for "about N answers left today"
const NEURONS_PER_ANSWER = 200
const REQUESTS_PER_ANSWER = 4
const MIN_COOL_S = 60
const KEY_TTL_S = 172_800

const isMetered = (p: Provider): p is Metered => p !== 'paid'
const dayOf = (ms: number) => new Date(ms).toISOString().slice(0, 10)

/** Rough token count of a prompt: characters / 4, rounded up. */
export function estimateTokens(messages: ChatMessage[]): number {
  let chars = 0
  for (const m of messages) {
    if (typeof m.content === 'string') chars += m.content.length
    if ('tool_calls' in m && m.tool_calls) chars += JSON.stringify(m.tool_calls).length
  }
  return Math.ceil(chars / 4)
}

export const neuronsFor = (m: CatalogModel, u: TokenUsage) =>
  (u.inTokens * (m.neuronsPerMIn ?? 0) + u.outTokens * (m.neuronsPerMOut ?? 0)) / 1e6

export class Meter {
  private dirty = new Set<Metered>()
  private constructor(
    private kv: KVNamespace, private caps: Record<Metered, number>, private usage: Record<Metered, Usage>,
    private now: () => number, private day: string,
  ) {}

  static async load(kv: KVNamespace, env: Env, now: () => number = Date.now): Promise<Meter> {
    const day = dayOf(now()) // d1-lint-ok: JS now() clock, not SQL
    const caps = { ...DEFAULT_CAPS }
    for (const p of METERED) {
      const v = Number.parseInt(String(env[CAP_VARS[p]] ?? ''), 10)
      if (Number.isFinite(v) && v >= 0) caps[p] = v
    }
    const usage = {} as Record<Metered, Usage>
    await Promise.all(METERED.map(async (p) => {
      let u: Usage = { requests: 0, neurons: 0 }
      try {
        const raw = await kv.get(`llm:use:${p}:${day}`)
        if (raw) { const j = JSON.parse(raw) as Usage; u = { requests: Number(j.requests) || 0, neurons: Number(j.neurons) || 0, ...(j.coolUntil ? { coolUntil: Number(j.coolUntil) } : {}) } }
      } catch { /* a cache problem never blocks the chat: counted from zero */ }
      usage[p] = u
    }))
    return new Meter(kv, caps, usage, now, day)
  }

  private cooling(p: Metered): boolean { return (this.usage[p].coolUntil ?? 0) > this.now() }

  /** True when a call of about this size stays under today's cap and the provider is not cooling down. */
  allows(m: CatalogModel, est: TokenUsage): boolean {
    if (!isMetered(m.provider)) return true
    const p = m.provider
    if (this.cooling(p)) return false
    if (p === 'workers-ai') return this.usage[p].neurons + neuronsFor(m, est) <= this.caps[p]
    return this.usage[p].requests + 1 <= this.caps[p]
  }

  record(m: CatalogModel, u: TokenUsage): void {
    if (!isMetered(m.provider)) return
    const x = this.usage[m.provider]
    x.requests += 1
    if (m.provider === 'workers-ai') x.neurons += neuronsFor(m, u)
    this.dirty.add(m.provider)
  }

  /** Stops using a provider for a while (at least 60 s); written at once so other chats see it. */
  async coolDown(p: Provider, seconds: number): Promise<void> {
    if (!isMetered(p)) return
    this.usage[p].coolUntil = this.now() + Math.max(MIN_COOL_S, Math.ceil(seconds)) * 1000
    this.dirty.delete(p)
    await this.write(p)
  }

  /** Seconds until the daily allowances reset (00:00 UTC), never less than 60. */
  untilUtcMidnightS(): number {
    const now = this.now()
    const d = new Date(now)
    const midnight = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1)
    return Math.max(MIN_COOL_S, Math.ceil((midnight - now) / 1000))
  }

  /** About how many answers this model has left today (null: not metered). */
  leftEstimate(m: CatalogModel): number | null {
    if (!isMetered(m.provider)) return null
    const p = m.provider
    if (this.cooling(p)) return 0
    const left = p === 'workers-ai'
      ? (this.caps[p] - this.usage[p].neurons) / NEURONS_PER_ANSWER
      : (this.caps[p] - this.usage[p].requests) / REQUESTS_PER_ANSWER
    return Math.max(0, Math.floor(left))
  }

  /** Why a model is unavailable now, if it is. */
  blocked(m: CatalogModel): 'daily_limit' | 'cooling_down' | null {
    if (!isMetered(m.provider)) return null
    if (this.cooling(m.provider)) return 'cooling_down'
    return this.leftEstimate(m) === 0 && !this.allows(m, { inTokens: 1000, outTokens: 300 }) ? 'daily_limit' : null
  }

  private async write(p: Metered): Promise<void> {
    try {
      await this.kv.put(`llm:use:${p}:${this.day}`, JSON.stringify(this.usage[p]), { expirationTtl: KEY_TTL_S })
    } catch { /* counted again next chat */ }
  }

  /** Saves today's usage: one write per provider used in this chat. */
  async flush(): Promise<void> {
    const ps = [...this.dirty]
    this.dirty.clear()
    await Promise.all(ps.map((p) => this.write(p)))
  }
}
