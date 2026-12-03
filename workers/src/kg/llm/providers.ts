// One model call per provider, as a typed outcome. Never throws: the router decides what a person sees,
// and a provider's status code or body text is only ever logged (detail), never shown.
// Workers AI errors: developers.cloudflare.com/workers-ai/platform/errors/ (3036 = daily free neurons used,
// 3040 = capacity). Groq and OpenRouter answer 429 for limits and say "per day" for the daily ones.
import type { Env } from '../../types'
import type { ChatMessage, ModelOptions, ModelReply, ToolCall } from '../guard'
import type { CatalogModel } from './catalog'

export interface TokenUsage { inTokens: number; outTokens: number }
export type Outcome =
  | { kind: 'ok'; reply: ModelReply; usage: TokenUsage }
  | { kind: 'quota' | 'rate'; retryAfterS?: number; detail: string }
  | { kind: 'timeout' | 'error'; detail: string }
export type CallOpts = ModelOptions & { signal?: AbortSignal }

export const CALL_TIMEOUT_MS = 25_000
// The agent's own answer size (kg/agent.ts MAX_OUTPUT_TOKENS) when a caller gives none
const DEFAULT_MAX_TOKENS = 4096
const DETAIL_CHARS = 200
const ENDPOINTS = {
  groq: 'https://api.groq.com/openai/v1/chat/completions',
  openrouter: 'https://openrouter.ai/api/v1/chat/completions',
  paid: 'https://api.deepseek.com/chat/completions',
} as const

const short = (s: string) => s.replace(/\s+/g, ' ').trim().slice(0, DETAIL_CHARS)
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0)

/** A whole (non-streamed) chat completion as a ModelReply. Anything but a normal end is treated as cut off. */
export function readModelReply(body: unknown): ModelReply {
  const choice = (body as { choices?: Array<{ message?: { content?: string | null; tool_calls?: Array<{ id?: string; function?: { name?: string; arguments?: string } }> }; finish_reason?: string | null }> })?.choices?.[0]
  const toolCalls = (choice?.message?.tool_calls ?? []).filter(tc => tc?.function?.name).map((tc, i): ToolCall => ({
    id: tc.id || `call_${i}`, type: 'function', function: { name: String(tc.function!.name), arguments: tc.function!.arguments || '{}' },
  }))
  const finish = choice?.finish_reason ?? ''
  return { text: typeof choice?.message?.content === 'string' ? choice.message.content : '', toolCalls, truncated: finish !== 'stop' && finish !== 'tool_calls' }
}

const usageOf = (u: unknown): TokenUsage => {
  const x = (u ?? {}) as Record<string, unknown>
  return { inTokens: num(x.prompt_tokens ?? x.input_tokens), outTokens: num(x.completion_tokens ?? x.output_tokens) }
}
const argText = (a: unknown) => (typeof a === 'string' ? a || '{}' : JSON.stringify(a ?? {}))

/** A Workers AI reply in any of its three documented shapes; null when it is none of them. */
export function readWorkersAiReply(raw: unknown): { reply: ModelReply; usage: TokenUsage } | null {
  if (!raw || typeof raw !== 'object') return null
  const r = raw as Record<string, any>
  if (Array.isArray(r.choices)) return { reply: readModelReply(r), usage: usageOf(r.usage) }
  if (Array.isArray(r.output)) {
    const text = r.output.filter((o: any) => o?.type === 'message')
      .flatMap((o: any) => (Array.isArray(o.content) ? o.content : []))
      .filter((c: any) => c?.type === 'output_text' && typeof c.text === 'string').map((c: any) => c.text).join('')
    const toolCalls = r.output.filter((o: any) => o?.type === 'function_call' && o.name)
      .map((o: any, i: number): ToolCall => ({ id: String(o.call_id || o.id || `call_${i}`), type: 'function', function: { name: String(o.name), arguments: argText(o.arguments) } }))
    return { reply: { text, toolCalls, truncated: r.status === 'incomplete' }, usage: usageOf(r.usage) }
  }
  if (typeof r.response === 'string' || Array.isArray(r.tool_calls)) {
    const toolCalls = (Array.isArray(r.tool_calls) ? r.tool_calls : []).filter((t: any) => t?.name)
      .map((t: any, i: number): ToolCall => ({ id: String(t.id || `call_${i}`), type: 'function', function: { name: String(t.name), arguments: argText(t.arguments) } }))
    return { reply: { text: typeof r.response === 'string' ? r.response : '', toolCalls, truncated: false }, usage: usageOf(r.usage) }
  }
  return null
}

// Nothing usable. A reply cut off at the token limit is not empty: the agent asks the model to continue it.
const empty = (reply: ModelReply) => !reply.truncated && !reply.text.trim() && reply.toolCalls.length === 0

class CallTimeout extends Error {}

/** Runs a promise against a time limit (the Workers AI binding takes no abort signal). */
function withTimeout<T>(p: Promise<T>, ms: number, signal?: AbortSignal): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new CallTimeout('timed out')), ms)
    const onAbort = () => { clearTimeout(timer); reject(new CallTimeout('aborted')) }
    signal?.addEventListener('abort', onAbort, { once: true })
    p.then((v) => { clearTimeout(timer); signal?.removeEventListener('abort', onAbort); resolve(v) },
      (e) => { clearTimeout(timer); signal?.removeEventListener('abort', onAbort); reject(e) })
  })
}

type Schema = Record<string, unknown>

/** A tool parameter as Workers AI accepts it: one type string and a description (both required by its schema). */
function waParam(name: string, p: unknown): unknown {
  if (!p || typeof p !== 'object') return p
  const s = p as Schema
  const types = Array.isArray(s.type) ? (s.type as unknown[]).filter(t => t !== 'null') : null
  return {
    ...s,
    ...(types ? { type: String(types[0] ?? 'string') } : {}),
    ...(typeof s.description === 'string' && s.description.trim() ? {} : { description: name }),
  }
}

/** A tool definition in the shape Workers AI's input schema (models/<name>/sync-input.json) accepts. */
function waTool(t: unknown): unknown {
  const fn = (t as { function?: Schema })?.function
  const params = fn?.parameters as Schema | undefined
  const props = params?.properties as Schema | undefined
  if (!fn || !props || typeof props !== 'object') return t
  return { ...(t as Schema), function: { ...fn, parameters: { ...params, properties: Object.fromEntries(Object.entries(props).map(([k, v]) => [k, waParam(k, v)])) } } }
}

/**
 * The agent's messages and tools as Workers AI accepts them: its schema rejects a null content (an assistant
 * turn that only calls tools) and a tool parameter without a description or with a list of types (error 5006).
 * Copies; the caller's arrays are not changed, and the other providers get them as they are.
 */
function forWorkersAi(messages: ChatMessage[], tools: unknown[] | undefined) {
  return {
    messages: messages.map(msg => (msg.content == null ? { ...msg, content: '' } : msg)),
    tools: tools?.map(waTool),
  }
}

async function callWorkersAi(m: CatalogModel, env: Env, messages: ChatMessage[], tools: unknown[] | undefined, opts: CallOpts): Promise<Outcome> {
  if (!env.AI) return { kind: 'error', detail: 'no AI binding' }
  const wa = forWorkersAi(messages, tools)
  const input = {
    messages: wa.messages, max_tokens: opts.maxTokens ?? DEFAULT_MAX_TOKENS, temperature: opts.temperature ?? 0,
    ...(wa.tools && wa.tools.length ? { tools: wa.tools } : {}),
  }
  try {
    const run = (env.AI as unknown as { run: (model: string, i: unknown) => Promise<unknown> }).run.bind(env.AI)
    const raw = await withTimeout(run(m.model, input), opts.timeoutMs ?? CALL_TIMEOUT_MS, opts.signal)
    const read = readWorkersAiReply(raw)
    if (!read) return { kind: 'error', detail: 'unreadable Workers AI reply' }
    if (empty(read.reply)) return { kind: 'error', detail: 'empty reply' }
    return { kind: 'ok', ...read }
  } catch (err) {
    if (err instanceof CallTimeout) return { kind: 'timeout', detail: err.message }
    const msg = short(err instanceof Error ? err.message : String(err))
    if (/\b3036\b|daily free allocation/i.test(msg)) return { kind: 'quota', detail: msg }
    if (/\b3040\b|capacity temporarily exceeded/i.test(msg)) return { kind: 'rate', retryAfterS: 60, detail: msg }
    return { kind: 'error', detail: msg }
  }
}

function keyFor(m: CatalogModel, env: Env): string | undefined {
  if (m.provider === 'groq') return env.GROQ_API_KEY
  if (m.provider === 'openrouter') return env.OPENROUTER_FREE_API_KEY
  if (m.provider === 'paid') return m.via === 'openrouter' ? env.OPENROUTER_API_KEY : env.DEEPSEEK_API_KEY || env.OPENROUTER_API_KEY
  return undefined
}

async function callOpenAiCompatible(m: CatalogModel, env: Env, messages: ChatMessage[], tools: unknown[] | undefined, opts: CallOpts, fetcher: typeof fetch): Promise<Outcome> {
  const key = keyFor(m, env)
  if (!key || m.provider === 'workers-ai') return { kind: 'error', detail: 'no key' }
  // Paid DeepSeek goes the way the original chatbot did (agent.ts endpointFor): DeepSeek's own API when its key
  // is set, otherwise DeepSeek through paid OpenRouter with OPENROUTER_MODEL.
  // A paid model with its own OpenRouter id (CHAT_PAID_MODELS) always goes through paid OpenRouter.
  const viaOpenRouter = m.provider === 'openrouter' || (m.provider === 'paid' && (m.via === 'openrouter' || !env.DEEPSEEK_API_KEY))
  const url = m.provider === 'paid' && viaOpenRouter ? ENDPOINTS.openrouter : ENDPOINTS[m.provider]
  const model = m.provider === 'paid' && viaOpenRouter && m.via !== 'openrouter' ? env.OPENROUTER_MODEL ?? 'deepseek/deepseek-chat' : m.model
  const timeout = AbortSignal.timeout(opts.timeoutMs ?? CALL_TIMEOUT_MS)
  const signal = opts.signal ? AbortSignal.any([timeout, opts.signal]) : timeout
  let res: Response
  try {
    res = await fetcher(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${key}`, 'Content-Type': 'application/json',
        ...(viaOpenRouter ? { 'HTTP-Referer': 'https://umeagleeye.pages.dev', 'X-Title': 'UMEagleEye CAASM' } : {}),
      },
      body: JSON.stringify({
        model, messages, stream: false, max_tokens: opts.maxTokens ?? DEFAULT_MAX_TOKENS, temperature: opts.temperature ?? 0,
        ...(tools && tools.length ? { tools, tool_choice: 'auto' } : {}),
      }),
      signal,
    })
  } catch (err) {
    const name = (err as { name?: string })?.name
    if (name === 'TimeoutError' || name === 'AbortError') return { kind: 'timeout', detail: name }
    return { kind: 'error', detail: short(err instanceof Error ? err.message : String(err)) }
  }
  let text = ''
  try { text = await res.text() } catch { /* body unreadable */ }
  if (res.status === 429) {
    const detail = short(text)
    if (/per[ -]day|daily|\bTPD\b|\bRPD\b|free-models-per-day/i.test(text)) return { kind: 'quota', detail }
    // Only this model's host is busy (an OpenRouter :free model): the next model is tried, and the provider is not cooled down
    if (m.provider === 'openrouter' && /rate-limited upstream/i.test(text)) return { kind: 'error', detail }
    const after = Number(res.headers.get('retry-after'))
    return { kind: 'rate', retryAfterS: Number.isFinite(after) && after > 0 ? Math.ceil(after) : undefined, detail }
  }
  if (res.status === 402) return { kind: 'quota', detail: short(text) || 'HTTP 402' }
  if (!res.ok) return { kind: 'error', detail: `HTTP ${res.status} ${short(text)}`.slice(0, DETAIL_CHARS) }
  let body: unknown
  try { body = JSON.parse(text) } catch { return { kind: 'error', detail: 'unreadable reply' } }
  if (!Array.isArray((body as { choices?: unknown })?.choices)) return { kind: 'error', detail: 'reply without choices' }
  const reply = readModelReply(body)
  if (empty(reply)) return { kind: 'error', detail: 'empty reply' }
  return { kind: 'ok', reply, usage: usageOf((body as { usage?: unknown }).usage) }
}

/** One call to one model. Never throws. */
export async function callModel(
  m: CatalogModel, env: Env, messages: ChatMessage[], tools: unknown[] | undefined, opts: CallOpts, fetcher: typeof fetch = fetch,
): Promise<Outcome> {
  return m.provider === 'workers-ai'
    ? callWorkersAi(m, env, messages, tools, opts)
    : callOpenAiCompatible(m, env, messages, tools, opts, fetcher)
}
