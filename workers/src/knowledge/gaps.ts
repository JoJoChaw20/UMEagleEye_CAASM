/**
 * knowledge/gaps.ts: Plan B (docs/superpowers/specs/2027-01-01-learning-knowledge-design.md). What the chatbot's
 * knowledge search could not answer, as general words only, counted and kept 90 days; and thumbs up or down on an
 * answer (the rating, tools used and refs cited, never the question or the answer). The platform superadmin sees them
 * on the Knowledge review page (routes/knowledge.ts); the drafter (knowledge/drafts.ts) works from the gaps.
 */
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, inJson, isoShift, rows } from '../db/d1Sql'
import { kbFeedback } from '../db/schema.d1'

export const GAP_DAYS = 90
export const PHRASE_WORDS = 12

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}(\/\d+)?$/
const IPV6 = /^[0-9a-f]*:[0-9a-f:]*:[0-9a-f:]*$/i
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const EDGE = /^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu

const tokens = (query: string) => query.toLowerCase().split(/\s+/).map((w) => w.replace(EDGE, '')).filter(Boolean)

/** PURE. The general words of a search, or null when fewer than two are left (see the header). */
export function cleanPhrase(query: string, hostnames: string[]): string | null {
  const hosts = new Set(hostnames.map((h) => h.toLowerCase()))
  const words = tokens(query).filter((w) =>
    w.length <= 40 && !w.includes('@') && !IPV4.test(w) && !IPV6.test(w) && !UUID.test(w) && !hosts.has(w))
  return words.length >= 2 ? words.slice(0, PHRASE_WORDS).join(' ') : null
}

const FIRST_LABEL = sql`CASE WHEN instr(hostname, '.') > 0 THEN lower(substr(hostname, 1, instr(hostname, '.') - 1)) ELSE lower(hostname) END`

/**
 * The words, of those given, that name a device: its whole host name or its first label ("web01" for web01.corp.local).
 * The tenant's devices, or every tenant's when none is given (the platform superadmin without an organisation picked).
 */
export async function tenantHostWords(db: DB, tenantId: string | null, words: string[]): Promise<string[]> {
  const list = [...new Set(words.map((w) => w.toLowerCase()))]
  if (!list.length) return []
  const found = await rows<{ h: string; l: string }>(db, sql`SELECT lower(hostname) AS h, ${FIRST_LABEL} AS l FROM assets
    WHERE ${tenantId ? sql`tenant_id = ${tenantId}` : sql`1 = 1`} AND hostname IS NOT NULL AND (${inJson(sql`lower(hostname)`, list)} OR ${inJson(FIRST_LABEL, list)})`)
  const names = new Set(found.flatMap((r) => [r.h, r.l]))
  return list.filter((w) => names.has(w))
}

/**
 * Records a search that found nothing (the tenant's own host names removed), and forgets phrases older than 90 days.
 * `increment` 0 keeps the count (the same question again in one chat) but still adds a link found later.
 */
export async function noteGap(db: DB, tenantId: string | null, query: string, source?: { url: string; name: string }, increment = 1): Promise<void> {
  const phrase = cleanPhrase(query, await tenantHostWords(db, tenantId, tokens(query)))
  await db.run(sql`DELETE FROM kb_gaps WHERE last_seen < ${isoShift(`-${GAP_DAYS} days`)}`)
  if (!phrase) return
  await db.run(sql`
    INSERT INTO kb_gaps (phrase, count, first_seen, last_seen, source_url, source_name)
    VALUES (${phrase}, 1, ${NOW_ISO}, ${NOW_ISO}, ${source?.url ?? null}, ${source?.name ?? null})
    ON CONFLICT (phrase) DO UPDATE SET count = kb_gaps.count + ${increment ? 1 : 0}, last_seen = excluded.last_seen,
      source_url = COALESCE(excluded.source_url, kb_gaps.source_url), source_name = COALESCE(excluded.source_name, kb_gaps.source_name)`)
}

export interface FeedbackIn {
  answer_key: string
  rating: 'up' | 'down'
  tools: string[]
  sources: { type: string; key: string }[]
}

// Refs whose key carries no words of the question: knowledge ids, and CVE or CWE lookups. An official lookup is kept
// by its type alone (its key holds the words searched); every other ref (assets, addresses, ATT&CK searches) is dropped.
const SAFE_KEY: Record<string, RegExp> = {
  knowledge: /^(kb-\d{3}|kl-\d{1,9}|ph-\d{3})$/,
  live: /^live:lookup_(cve:cve-\d{4}-\d{4,7}|cwe:(cwe-)?\d{1,5})$/,
}

/** PURE. The cited refs that may be stored with a rating (see above), and tool names only. */
export function safeFeedback(f: FeedbackIn): { tools: string[]; sources: { type: string; key: string }[] } {
  const sources = f.sources.flatMap((s) => s.type === 'official' ? [{ type: 'official', key: 'official' }]
    : SAFE_KEY[s.type]?.test(s.key) ? [{ type: s.type, key: s.key }] : [])
  const seen = new Set<string>()
  return {
    tools: [...new Set(f.tools.filter((t) => /^[a-z_]{1,40}$/.test(t)))],
    sources: sources.filter((s) => !seen.has(`${s.type}:${s.key}`) && !!seen.add(`${s.type}:${s.key}`)),
  }
}

/** One rating per person and answer: a second press changes it. */
export async function recordFeedback(db: DB, user: { userId: string; tenantId?: string | null }, f: FeedbackIn): Promise<void> {
  const { tools, sources } = safeFeedback(f)
  await db.insert(kbFeedback)
    .values({ userId: user.userId, tenantId: user.tenantId ?? null, answerKey: f.answer_key, rating: f.rating, tools, sources })
    .onConflictDoUpdate({ target: [kbFeedback.userId, kbFeedback.answerKey], set: { rating: f.rating, tools, sources, createdAt: new Date() } })
}

export interface GapNoter { note(query: string, source?: { url: string; name: string }): void }

/**
 * One chat's gap noter (search_knowledge finding nothing, research_official): recorded after the answer (waitUntil),
 * one at a time, a question counted once per chat, a failure only logged.
 */
export function chatGapNoter(db: DB, tenantId: string | null, waitUntil: (p: Promise<unknown>) => void): GapNoter {
  const seen = new Set<string>()
  let chain: Promise<unknown> = Promise.resolve()
  return {
    note(query, source) {
      const key = tokens(query).join(' ')
      const increment = seen.has(key) ? 0 : 1
      seen.add(key)
      chain = chain.then(() => noteGap(db, tenantId, query, source, increment))
        .catch((err) => console.error('[kb-gap] not recorded:', err instanceof Error ? err.message : err))
      try { waitUntil(chain) } catch { /* no execution context */ }
    },
  }
}
