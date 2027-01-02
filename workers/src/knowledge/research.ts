/**
 * knowledge/research.ts: Plan B (docs/superpowers/specs/2027-01-01-learning-knowledge-design.md). The chatbot's
 * research_official tool: when the knowledge base has nothing, look the words up in official sources only.
 *  - NVD's keyword search (the only call that leaves UMEagleEye; general words only, cached a day in KV).
 *  - MITRE ATT&CK technique names and MITRE CWE names, from the bundled copies (nothing is sent out).
 *  - CISA KEV, from our own copy of the catalogue (cti_indicators).
 * The answer is labelled "not yet reviewed": it is public fact, not guidance the team has checked.
 */
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import type { Env } from '../types'
import { inJson, rows } from '../db/d1Sql'
import { ATTACK } from '../lib/attack'
import cweData from '../data/cwe.json'
import { KEV_SOURCE } from '../services/threatIntel'
import { cleanPhrase, tenantHostWords, type GapNoter } from './gaps'

export const RESEARCH_LABEL = 'From official data, not yet reviewed' as const
export const RESEARCH_CACHE_SECONDS = 86400
export const NVD_TIMEOUT_MS = 8000
const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
const TOP = 3
const CWE_NAMES = (cweData as unknown as { names: Record<string, string> }).names

export interface ResearchKv {
  get(key: string): Promise<string | null>
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>
}
export interface ResearchDeps {
  fetch: typeof fetch
  kv: ResearchKv
  /** The ids, of those given, that are in the CISA KEV catalogue. */
  isKev: (ids: string[]) => Promise<Set<string>>
  /** NVD's API key, when set: a higher rate limit. */
  nvdKey?: string
  /** Words that name the tenant's own devices (gaps.ts tenantHostWords): never sent. */
  hostWords?: string[]
}
export interface ResearchCve { id: string; summary: string; cvss: number | null; kev: boolean; url: string }
export interface ResearchResult {
  cves: ResearchCve[]
  techniques: { id: string; name: string; url: string }[]
  weaknesses: { id: string; name: string; url: string }[]
  nvd: 'ok' | 'unavailable'
  label: typeof RESEARCH_LABEL
}

const STOP = new Set(['the', 'and', 'for', 'how', 'what', 'with', 'from', 'into', 'our', 'are', 'does', 'this', 'that', 'about', 'attack', 'vulnerability', 'vulnerabilities',
  'is', 'do', 'we', 'my', 'can', 'should', 'a', 'an', 'of', 'to', 'in', 'on', 'it', 'be', 'why', 'when', 'which', 'who', 'detect', 'fix'])
// A dotted word with letters on both sides of a dot reads as a host or domain name: it stays home. Version numbers go.
const DOTTED_NAME = /[a-z][^\s]*\.[^\s]*[a-z]/i
const ADDRESS = /^\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?(\/\d+)?$|^\[?[0-9a-f]*:[0-9a-f:]*:[0-9a-f:]*\]?(:\d{1,5})?$/i
// NVD's keyword search wants every word: a few strong ones find more
export const NVD_WORDS = 4

/** PURE. The words that may be sent to NVD (see the header), or null when fewer than two are left. */
export function researchWords(query: string, hostWords: string[] = []): string | null {
  const hosts = new Set(hostWords.map((h) => h.toLowerCase()))
  const kept = query.split(/\s+/)
    .map((w) => w.replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, '').toLowerCase())
    .filter((w) => w.length >= 2 && !DOTTED_NAME.test(w) && !ADDRESS.test(w) && !hosts.has(w) && !STOP.has(w))
  const phrase = cleanPhrase(kept.join(' '), [...hosts])
  return phrase ? phrase.split(' ').slice(0, NVD_WORDS).join(' ') : null
}

const wordsOf = (s: string) => s.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length >= 3 && !STOP.has(w))

/** PURE. The best few names sharing words with the question: most shared words first, then the lowest id (the older, more general entry). */
function bestNames(words: string[], names: [string, string][]): [string, string][] {
  if (!words.length) return []
  const need = Math.min(2, words.length)
  return names
    .map(([id, name]) => {
      const own = new Set(wordsOf(name))
      return { id, name, hit: [...own].filter((w) => words.includes(w)).length, whole: own.size }
    })
    // two shared words, or every word of a short name ("Kerberoasting")
    .filter((x) => x.hit >= need || (x.hit > 0 && x.hit === x.whole))
    .sort((a, b) => b.hit - a.hit || a.id.localeCompare(b.id, 'en', { numeric: true }))
    .slice(0, TOP)
    .map((x) => [x.id, x.name])
}

export const techniqueUrl = (id: string) => `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`

function localMatches(query: string): Pick<ResearchResult, 'techniques' | 'weaknesses'> {
  const words = wordsOf(query)
  const techniques = bestNames(words, Object.entries(ATTACK.techniques).map(([id, [name]]) => [id, name]))
    .map(([id, name]) => ({ id, name, url: techniqueUrl(id) }))
  // OWASP Top Ten categories are lists of weaknesses, not weaknesses.
  const weaknesses = bestNames(words, Object.entries(CWE_NAMES).filter(([, name]) => !/^OWASP |\bCategory\b|^DEPRECATED/i.test(name)))
    .map(([id, name]) => ({ id: `CWE-${id}`, name, url: `https://cwe.mitre.org/data/definitions/${id}.html` }))
  return { techniques, weaknesses }
}

interface NvdCve { id?: string; descriptions?: { lang?: string; value?: string }[]; metrics?: Record<string, { cvssData?: { baseScore?: number } }[] | undefined> }

function parseNvd(body: unknown): Omit<ResearchCve, 'kev'>[] {
  const list = (body as { vulnerabilities?: { cve?: NvdCve }[] })?.vulnerabilities
  if (!Array.isArray(list)) return []
  return list.flatMap(({ cve }) => {
    if (!cve?.id || !/^CVE-\d{4}-\d{4,}$/.test(cve.id)) return []
    const summary = (cve.descriptions?.find((d) => d.lang === 'en')?.value ?? '').slice(0, 400)
    const m = cve.metrics ?? {}
    const cvss = [m.cvssMetricV40, m.cvssMetricV31, m.cvssMetricV30, m.cvssMetricV2].map((x) => x?.[0]?.cvssData?.baseScore).find((n) => typeof n === 'number') ?? null
    return [{ id: cve.id, summary, cvss, url: `https://nvd.nist.gov/vuln/detail/${cve.id}` }]
  })
}

async function nvdSearch(words: string, deps: ResearchDeps): Promise<Omit<ResearchCve, 'kev'>[] | null> {
  const key = `kb_research:${words}`
  const cached = await deps.kv.get(key).catch(() => null)
  if (cached) { try { return JSON.parse(cached) } catch { /* refetch */ } }
  const url = `${NVD_URL}?${new URLSearchParams({ keywordSearch: words, resultsPerPage: '5' })}&noRejected`
  try {
    const headers: Record<string, string> = { accept: 'application/json', ...(deps.nvdKey ? { apiKey: deps.nvdKey } : {}) }
    // called on its own, never as deps.fetch(): the Workers runtime refuses fetch with another `this`
    const doFetch = deps.fetch
    const res = await doFetch(url, { signal: AbortSignal.timeout(NVD_TIMEOUT_MS), headers })
    if (!res.ok) return null
    const found = parseNvd(await res.json())
    await deps.kv.put(key, JSON.stringify(found), { expirationTtl: RESEARCH_CACHE_SECONDS }).catch(() => {})
    return found
  } catch {
    return null
  }
}

/** Official facts for the words of a question (see the header). NVD being down leaves only the bundled matches. */
export async function researchOfficial(query: string, deps: ResearchDeps): Promise<ResearchResult> {
  const words = researchWords(query, deps.hostWords)
  const local = localMatches(words ?? '')
  const found = words ? await nvdSearch(words, deps) : null
  const kev = found?.length ? await deps.isKev(found.map((c) => c.id)).catch(() => new Set<string>()) : new Set<string>()
  return {
    cves: (found ?? []).map((c) => ({ ...c, kev: kev.has(c.id) })),
    ...local,
    nvd: found ? 'ok' : 'unavailable',
    label: RESEARCH_LABEL,
  }
}

/** The KEV check over our own copy of the catalogue. */
export const kevChecker = (db: DB) => async (ids: string[]): Promise<Set<string>> =>
  new Set((await rows<{ v: string }>(db, sql`SELECT DISTINCT value AS v FROM cti_indicators
    WHERE indicator_type = 'cve' AND source = ${KEV_SOURCE} AND ti_event_id IS NULL AND ${inJson(sql`value`, ids)}`)).map((r) => r.v))

/**
 * The chat route's research runner. The tenant's own device names are removed first. A search worth researching is a
 * gap in the knowledge base, so it is noted too (after the answer), with the first official link found for the drafter.
 */
export function researchRunner(env: Env, db: DB, tenantId: string | null, gaps: GapNoter, fetchFn: typeof fetch = fetch): (query: string) => Promise<ResearchResult> {
  return async (query) => {
    const hostWords = await tenantHostWords(db, tenantId, query.split(/\s+/).map((w) => w.replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, '')).filter(Boolean))
    const r = await researchOfficial(query, { fetch: fetchFn, kv: env.KV_CACHE, isKev: kevChecker(db), nvdKey: env.NVD_API_KEY, hostWords })
    const first = r.cves[0] ? { url: r.cves[0].url, name: 'NVD' } : r.techniques[0] ? { url: r.techniques[0].url, name: 'MITRE ATT&CK' } : r.weaknesses[0] ? { url: r.weaknesses[0].url, name: 'MITRE CWE' } : undefined
    gaps.note(query, first)
    return r
  }
}
