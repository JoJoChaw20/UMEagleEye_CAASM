// The answer when no free model is left today: the tenant's own recorded facts and the advisory's saved
// guidance, with a banner saying it is not a full AI answer. No model call; the search runs under the
// caller's access (kg/access.ts) and falls back to keyword search when embeddings are unavailable.
import type { Env } from '../types'
import type { Access } from './access'
import type { AdvisoryContext } from './advisoryContext'
import type { Source } from './agent'
import { searchGraph } from './retrieve'
import type { Q } from './store'

export const EVIDENCE_ONLY_BANNER = 'AI answers are unavailable right now (the free daily limit is used up or no model is reachable). Showing recorded facts only; this is not a full AI answer.'
const NOTHING = 'I could not find recorded facts for that question.'
const MAX_FACTS = 6
const FACT_CHARS = 200
const ADVISORY_CHARS = 600

const flat = (s: string, n: number) => {
  const t = s.replace(/\s+/g, ' ').trim()
  return t.length > n ? `${t.slice(0, n - 1)}…` : t
}
const stamp = (ms: number) => new Date(ms).toISOString().slice(0, 16).replace('T', ' ')

export async function evidenceOnlyAnswer(
  q: Q, env: Env, access: Access, question: string, advisory: AdvisoryContext | null, now: () => number = Date.now,
): Promise<{ content: string; sources: Source[] }> {
  const sources: Source[] = []
  const lines: string[] = []
  const cite = (key: string, title: string, type: string) => {
    const ref = `S${sources.length + 1}`
    sources.push({ ref, key, title, type })
    return ref
  }

  for (const s of advisory?.sources ?? []) {
    lines.push(`- **${flat(s.title, 120)}** (${s.type}): ${flat(s.text, ADVISORY_CHARS)} [${cite(s.key, s.title, s.type)}]`)
  }

  let nodes: Awaited<ReturnType<typeof searchGraph>> = []
  if (!access.none) {
    try { nodes = await searchGraph(q, env, access, question, { limit: MAX_FACTS }) } catch (err) {
      console.error('[chatbot] evidence-only search failed:', err instanceof Error ? err.message : err)
    }
  }
  for (const n of nodes.slice(0, MAX_FACTS)) {
    if (sources.some((s) => s.key === n.key)) continue
    lines.push(`- **${flat(n.title, 120)}** (${n.type}): ${flat(n.body, FACT_CHARS)} [${cite(n.key, n.title, n.type)}]`)
  }

  const body = lines.length ? lines.join('\n') : NOTHING
  return {
    content: [`> ${EVIDENCE_ONLY_BANNER}`, body, `Evidence as of ${stamp(now())} UTC.`].join('\n\n'), // d1-lint-ok: JS now() clock, not SQL
    sources,
  }
}
