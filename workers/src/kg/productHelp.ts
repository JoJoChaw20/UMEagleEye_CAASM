/**
 * productHelp.ts - PURE. How UMEagleEye itself works (src/data/productHelp.json), for the chat's search_knowledge.
 * Kept apart from the security knowledge base (knowledge.ts): those entries paraphrase outside standards and link to
 * them; these describe this product's own behaviour, cite no outside source and say where in the product to look,
 * so the chat never presents product behaviour as a standard or a standard as product behaviour. The numbers in the
 * text are pinned to the code by productHelp.test.ts.
 */
import HELP from '../data/productHelp.json'
import { GUIDANCE_MAX, words } from './knowledge'

export interface HelpEntry {
  id: string
  title: string
  tags: string[]
  guidance: string
  /** Where in the product the behaviour shows ("Alerts › SLA policy"). */
  where: string
}

export const PRODUCT_HELP: readonly HelpEntry[] = HELP as HelpEntry[]
/** The source label every product-help hit carries. */
export const PRODUCT_SOURCE = 'UMEagleEye (how this product works)'
/** A weaker match is noise: one shared word such as "alert" is not a topic. */
const HELP_MIN_SCORE = 4

const INDEX = PRODUCT_HELP.map(e => ({
  entry: e,
  tags: new Set(e.tags),
  title: new Set(words(e.title)),
  body: new Set(words(e.guidance)),
}))

/** The best product-help entries for a query with their scores, scored as the knowledge base is (tag 3, title word 2, body word 1). */
export function scoredProductHelp(query: string, limit = 2): { entry: HelpEntry; score: number }[] {
  const q = words(query.slice(0, 300))
  return INDEX
    .map((x, i) => {
      let score = 0
      for (const w of q) score += (x.tags.has(w) ? 3 : 0) + (x.title.has(w) ? 2 : 0) + (x.body.has(w) ? 1 : 0)
      return { x, i, score }
    })
    .filter(r => r.score >= HELP_MIN_SCORE)
    .sort((a, b) => b.score - a.score || a.i - b.i)
    .slice(0, Math.max(1, Math.min(4, Math.floor(limit))))
    .map(r => ({ entry: r.x.entry, score: r.score }))
}

/** The best product-help entries for a query. */
export function searchProductHelp(query: string, limit = 2): HelpEntry[] {
  return scoredProductHelp(query, limit).map(r => r.entry)
}

/** Why an entry breaks the product-help rules, or null. */
export function helpProblems(e: HelpEntry): string | null {
  if (!/^ph-\d{3}$/.test(e.id)) return `${e.id}: bad id`
  if (!e.title || e.title.length > 120) return `${e.id}: bad title`
  if (!Array.isArray(e.tags) || e.tags.length === 0 || e.tags.some(t => !/^[a-z0-9.+-]+$/.test(t))) return `${e.id}: bad tags`
  if (!e.guidance || e.guidance.length > GUIDANCE_MAX) return `${e.id}: guidance empty or over ${GUIDANCE_MAX} characters`
  if (/https?:\/\//i.test(e.guidance)) return `${e.id}: a link in the guidance (product help cites no outside source)`
  if (!e.where?.trim()) return `${e.id}: no where`
  return null
}
