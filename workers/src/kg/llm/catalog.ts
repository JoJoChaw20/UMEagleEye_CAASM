// The chatbot's models: free, open-weight models on recurring free allowances only.
// Checked 4 Dec 2026 on the official model pages: the Workers AI models below are not deprecated and
// support function calling (developers.cloudflare.com/workers-ai/models/<name>/); neuron rates are per
// million tokens (developers.cloudflare.com/workers-ai/platform/pricing/). Groq ids from
// console.groq.com/docs/models. OpenRouter free ids change often, so they come from OPENROUTER_FREE_MODELS
// and only ids ending in ":free" are accepted.
// Paid models (DeepSeek) are listed only when CHAT_ALLOW_PAID is "1", and are never a fallback, unless
// CHAT_DEFAULT_MODEL makes a paid model the base: then it answers first, the free models are its alternatives
// and fallbacks, and a chat on a free model ends on it when the free ones have run out.
import type { Env } from '../../types'

export type Provider = 'workers-ai' | 'groq' | 'openrouter' | 'paid'

export interface CatalogModel {
  id: string
  provider: Provider
  model: string
  label: string
  free: boolean
  tools: boolean
  neuronsPerMIn?: number
  neuronsPerMOut?: number
}

export const DEFAULT_MODEL_ID = 'wa:gpt-oss-20b'

const WORKERS_AI: CatalogModel[] = [
  { id: 'wa:gpt-oss-20b', provider: 'workers-ai', model: '@cf/openai/gpt-oss-20b', label: 'GPT-OSS 20B (Cloudflare)', free: true, tools: true, neuronsPerMIn: 18182, neuronsPerMOut: 27273 },
  { id: 'wa:gpt-oss-120b', provider: 'workers-ai', model: '@cf/openai/gpt-oss-120b', label: 'GPT-OSS 120B (Cloudflare)', free: true, tools: true, neuronsPerMIn: 31818, neuronsPerMOut: 68182 },
  { id: 'wa:llama-3.3-70b', provider: 'workers-ai', model: '@cf/meta/llama-3.3-70b-instruct-fp8-fast', label: 'Llama 3.3 70B (Cloudflare)', free: true, tools: true, neuronsPerMIn: 26668, neuronsPerMOut: 204805 },
]

const GROQ: CatalogModel[] = [
  { id: 'groq:gpt-oss-20b', provider: 'groq', model: 'openai/gpt-oss-20b', label: 'GPT-OSS 20B (Groq)', free: true, tools: true },
  { id: 'groq:gpt-oss-120b', provider: 'groq', model: 'openai/gpt-oss-120b', label: 'GPT-OSS 120B (Groq)', free: true, tools: true },
  { id: 'groq:llama-3.3-70b', provider: 'groq', model: 'llama-3.3-70b-versatile', label: 'Llama 3.3 70B (Groq)', free: true, tools: true },
]

const PAID: CatalogModel[] = [
  { id: 'paid:deepseek-chat', provider: 'paid', model: 'deepseek-chat', label: 'DeepSeek (paid)', free: false, tools: true },
]

function openRouterFree(env: Env): CatalogModel[] {
  return (env.OPENROUTER_FREE_MODELS ?? '').split(',').map((s) => s.trim()).filter((s) => /^[\w.-]+\/[\w.:-]+:free$/.test(s))
    .map((model) => ({ id: `or:${model}`, provider: 'openrouter' as const, model, label: `${model.replace(/:free$/, '')} (OpenRouter free)`, free: true, tools: true }))
}

/** The models this instance can use, in fallback order: Workers AI, Groq, OpenRouter free (then paid, if allowed). */
export function catalogFor(env: Env): CatalogModel[] {
  return [
    ...(env.AI ? WORKERS_AI : []),
    ...(env.GROQ_API_KEY ? GROQ : []),
    ...(env.OPENROUTER_FREE_API_KEY ? openRouterFree(env) : []),
    // DeepSeek's own key, or the paid OpenRouter key the original chatbot falls back to (agent.ts endpointFor)
    ...(env.CHAT_ALLOW_PAID === '1' && (env.DEEPSEEK_API_KEY || env.OPENROUTER_API_KEY) ? PAID : []),
  ]
}

/** The requested model, or the default when the id is unknown or not allowed; null when no model is configured. */
export function pickModel(env: Env, id: string | undefined): CatalogModel | null {
  const all = catalogFor(env)
  return all.find((m) => m.id === id) ?? baseModel(env) ?? all.find((m) => m.id === DEFAULT_MODEL_ID) ?? all.find((m) => m.free) ?? null
}

/** The model CHAT_DEFAULT_MODEL names, when this instance can use it. */
function baseModel(env: Env): CatalogModel | undefined {
  const id = env.CHAT_DEFAULT_MODEL?.trim()
  return id ? catalogFor(env).find((m) => m.id === id) : undefined
}

/** The chosen model first, then the other free models. A paid model never falls back, and is never a fallback. */
export function fallbackOrder(env: Env, first: CatalogModel): CatalogModel[] {
  const base = baseModel(env)
  const free = catalogFor(env).filter((m) => m.free && m.id !== first.id)
  // A paid base model: it and the free models back each other up
  if (base && !base.free) return first.id === base.id ? [first, ...free] : first.free ? [first, ...free, base] : [first]
  if (!first.free) return [first]
  return [first, ...free]
}
