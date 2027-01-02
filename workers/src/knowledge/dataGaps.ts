/**
 * knowledge/dataGaps.ts - the knowledge base grows with the data (docs/superpowers/specs/2027-01-02-knowledge-grows-with-data-design.md).
 * Each graph sync notes the public ids its alerts name (CVE, CWE and ATT&CK technique ids) as kb_gaps rows with
 * source 'data', each with its official page, in the drain's existing finish batch (no extra request). One debounced queue
 * message (kb_learn_data) then learns up to LEARN_LIMIT of them, the most urgent tier first.
 * Only public ids and official URLs are stored or fetched: never a host name, an address or a tenant.
 */
import type { Env } from '../types'
import type { KgNode } from '../kg/extract'
import type { Stmt } from '../kg/store'
import type { Tier } from '../lib/alertRank'
import type { DB } from '../db/client'
import { GUIDANCE_MAX, KNOWLEDGE, entryProblems, type KbEntry } from '../kg/knowledge'
import { unsafeMatches } from '../kg/safety'
import { techniqueName } from '../lib/attack'
import { cweList } from '../lib/cwe'
import { techniqueUrl } from './research'
import { LEARN_LIMIT, PAGE_TIMEOUT_MS, learnFromGaps, readPage, saveLearned, withLearnLock, type LearnDeps, type LearnRun } from './autoLearn'

export type DataIdKind = 'cve' | 'cwe' | 'technique'
export interface DataIdRef { id: string; kind: DataIdKind; tier: Tier; url: string; name: 'NVD' | 'MITRE CWE' | 'MITRE ATT&CK' }

/** At most this many ids a drain: one statement, one JSON parameter. */
export const MAX_DATA_IDS = 200
export const KB_LEARN_DATA_KEY = 'kb_learn_data_signal'
/** Seconds: the debounce window, and the delay of the learning message. */
export const KB_LEARN_DATA_DELAY = 600

const CVE_ID = /^CVE-\d{4}-\d{4,}$/
const CWE_ID = /^CWE-(\d{1,5})$/
const TECH_ID = /^T\d{4}(\.\d{3})?$/

/** PURE. The official page of a public id, or null for anything that is not exactly one. */
export function officialUrl(id: string): { kind: DataIdKind; url: string; name: DataIdRef['name'] } | null {
  if (CVE_ID.test(id)) return { kind: 'cve', url: `https://nvd.nist.gov/vuln/detail/${id}`, name: 'NVD' }
  const cwe = CWE_ID.exec(id)
  if (cwe) return { kind: 'cwe', url: `https://cwe.mitre.org/data/definitions/${Number(cwe[1])}.html`, name: 'MITRE CWE' }
  if (TECH_ID.test(id)) return { kind: 'technique', url: techniqueUrl(id), name: 'MITRE ATT&CK' }
  return null
}

/** PURE. True when the curated knowledge already covers the id: by a tag, or by its official page as the source. */
export function curatedCovers(id: string, entries: readonly KbEntry[] = KNOWLEDGE): boolean {
  const tag = id.toLowerCase()
  const url = officialUrl(id)?.url
  return entries.some((e) => e.tags.includes(tag) || (url != null && e.source.url === url))
}

const TIER_OF: Record<string, Tier> = { P1: 1, P2: 2, P3: 3, P4: 4 }

/** PURE. The public ids of the alert (event) nodes given, each at the most urgent tier it was seen in, P1 first. */
export function dataIdsOf(nodes: KgNode[]): DataIdRef[] {
  const best = new Map<string, Tier>()
  for (const n of nodes) {
    if (n.type !== 'event') continue
    const p = n.props as Record<string, unknown>
    const tier = TIER_OF[String(p.priority)] ?? 4
    for (const field of ['cves', 'cwes', 'techniques']) {
      for (const id of Array.isArray(p[field]) ? p[field] as unknown[] : []) {
        if (typeof id !== 'string' || !officialUrl(id)) continue
        const was = best.get(id)
        if (was === undefined || tier < was) best.set(id, tier)
      }
    }
  }
  const out: DataIdRef[] = []
  for (const [id, tier] of best) {
    if (curatedCovers(id)) continue
    const o = officialUrl(id)!
    out.push({ id, kind: o.kind, tier, url: o.url, name: o.name })
  }
  return out.sort((a, b) => a.tier - b.tier || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)).slice(0, MAX_DATA_IDS)
}

/**
 * The one statement that notes the ids, or null. A new id is a data gap; an id already noted keeps its source and count
 * (a question gap stays one) and takes the more urgent tier. An id with an open or approved draft, or a learned entry
 * from its official page, is not noted.
 */
export function dataGapStatement(refs: DataIdRef[]): Stmt | null {
  if (!refs.length) return null
  const NOW = `strftime('%Y-%m-%dT%H:%M:%fZ','now')`
  const f = (k: string) => `json_extract(j.value, '$.${k}')`
  return {
    text: `INSERT INTO kb_gaps (phrase, count, first_seen, last_seen, source_url, source_name, source, tier)
      SELECT ${f('id')}, 1, ${NOW}, ${NOW}, ${f('url')}, ${f('name')}, 'data', ${f('tier')} FROM json_each(?1) j
      WHERE NOT EXISTS (SELECT 1 FROM kb_drafts d WHERE d.phrase = ${f('id')} AND d.status IN ('open', 'approved'))
        AND NOT EXISTS (SELECT 1 FROM kb_learned l WHERE l.source_url = ${f('url')})
      ON CONFLICT (phrase) DO UPDATE SET last_seen = excluded.last_seen, tier = min(COALESCE(kb_gaps.tier, 4), excluded.tier)`,
    params: [JSON.stringify(refs.map((r) => ({ id: r.id, url: r.url, name: r.name, tier: r.tier })))],
  }
}

/** Asks for a data-gap learning run in KB_LEARN_DATA_DELAY seconds; many syncs in that window send one message. */
export async function signalKbLearnData(env: Env): Promise<void> {
  if (await env.KV_CACHE.get(KB_LEARN_DATA_KEY)) return
  await env.KV_CACHE.put(KB_LEARN_DATA_KEY, '1', { expirationTtl: KB_LEARN_DATA_DELAY })
  await env.ADVISORY_QUEUE.send({ type: 'kb_learn_data' }, { delaySeconds: KB_LEARN_DATA_DELAY })
}

/** signalKbLearnData, with a failure logged, never thrown: the weekly run picks the gaps up anyway. */
export async function signalKbLearnDataSafe(env: Env): Promise<void> {
  try { await signalKbLearnData(env) } catch (err) { console.error('[kb-learn-data] not signalled:', err instanceof Error ? err.message : err) }
}

// ── Learning a data gap from its official page (no model call) ──

const decode = (t: string) => t
  .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n))).replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)))
  .replace(/&nbsp;/g, ' ').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')
// as autoLearn.ts reads a page: inline tags join their words, footnote marks go, the words are kept as written
const flat = (html: string) => decode(html
  .replace(/<sup\b[^>]*>[\s\S]*?<\/sup>/gi, '')
  .replace(/<\/?(?:a|span|em|strong|b|i|code|abbr|cite|small|u)\b[^>]*>/gi, '')
  .replace(/<[^>]+>/g, ' ')).replace(/[ \t\r\n]+/g, ' ').trim()
const MIN_TEXT = 60

/** The text as saved: cut at a sentence end to fit GUIDANCE_MAX (marked " …"), or null when too short to teach anything. */
function finish(text: string): string | null {
  const t = text.trim()
  if (t.length < MIN_TEXT) return null
  if (t.length <= GUIDANCE_MAX) return t
  const head = t.slice(0, GUIDANCE_MAX - 2)
  const end = head.lastIndexOf('. ')
  const cut = end >= MIN_TEXT ? head.slice(0, end + 1) : head.replace(/\s+\S*$/, '')
  return `${cut} …`
}

/** PURE. The official description on a CWE page or an ATT&CK technique page, word for word, or null. */
export function officialExcerpt(kind: 'cwe' | 'technique', html: string): string | null {
  if (kind === 'cwe') {
    const start = html.indexOf('<div id="Description">')
    if (start < 0) return null
    const next = html.indexOf('<div id="', start + 1)
    const text = flat(html.slice(start, next < 0 ? undefined : next)).replace(/^[-\s]*Description\s*/, '')
    return finish(text)
  }
  const start = html.indexOf('<div class="description-body">')
  if (start < 0) return null
  const close = html.indexOf('</div>', start)
  const block = html.slice(start, close < 0 ? undefined : close)
  const paras = [...block.matchAll(/<p\b[^>]*>([\s\S]*?)<\/p>/gi)].map((m) => flat(m[1]!)).filter(Boolean)
  return finish(paras.join('\n\n'))
}

/** PURE. The English description NVD's API gives for that CVE, or null. */
export function nvdDescription(body: unknown, id: string): string | null {
  const vulns = (body as { vulnerabilities?: unknown } | null)?.vulnerabilities
  if (!Array.isArray(vulns)) return null
  const cve = vulns.map((v) => (v as { cve?: { id?: unknown; descriptions?: unknown } } | null)?.cve).find((c) => c?.id === id)
  const en = Array.isArray(cve?.descriptions) ? (cve!.descriptions as Array<{ lang?: unknown; value?: unknown }>).find((d) => d?.lang === 'en') : undefined
  return typeof en?.value === 'string' ? finish(en.value.replace(/\s+/g, ' ')) : null
}

const NVD_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId='

export type NvdRead = { ok: true; text: string | null } | { ok: false; outcome: 'gone' | 'retry' | 'other'; why: string }

/**
 * NVD's API answer for one CVE id: its English description (null when it has none). 404 is gone; 5xx, 429 and network
 * errors are retry; any other non-200 answer (a redirect included: redirects are not followed) is other.
 */
export async function readNvd(deps: Pick<LearnDeps, 'fetch' | 'nvdKey'>, id: string): Promise<NvdRead> {
  const doFetch = deps.fetch
  let res: Response
  try {
    res = await doFetch(`${NVD_API}${id}`, { redirect: 'manual', headers: deps.nvdKey ? { apiKey: deps.nvdKey } : {}, signal: AbortSignal.timeout(PAGE_TIMEOUT_MS) })
  } catch (err) {
    return { ok: false, outcome: 'retry', why: `NVD could not be read (${err instanceof Error ? err.message.slice(0, 60) : 'error'})` }
  }
  if (res.status !== 200) {
    void res.body?.cancel().catch(() => {})
    const outcome = res.status === 404 ? 'gone' : res.status === 429 || res.status >= 500 ? 'retry' : 'other'
    return { ok: false, outcome, why: `NVD answered ${res.status}` }
  }
  let body: unknown = null
  try { body = await res.json() } catch { return { ok: false, outcome: 'retry', why: 'NVD gave no JSON' } }
  return { ok: true, text: nvdDescription(body, id) }
}

/**
 * Learns one data gap, or says why not. The page is the id's own official one (officialUrl), never a stored link: a CVE's
 * text comes from NVD's API (its detail page is a script app) and the entry cites the detail page; a CWE or technique's
 * from its page's description. The same checks as every learned entry (unsafeMatches, entryProblems) apply.
 */
export async function learnDataGap(db: DB, deps: LearnDeps, gap: { phrase: string; source_url: string | null }): Promise<string | null> {
  const id = gap.phrase
  const o = officialUrl(id)
  if (!o) return 'not a CVE, CWE or ATT&CK id'
  let text: string | null
  if (o.kind === 'cve') {
    const nvd = await readNvd(deps, id)
    if (!nvd.ok) return nvd.why
    text = nvd.text
  } else {
    const page = await readPage(new URL(o.url), deps.fetch)
    if (!page.ok) return page.why
    text = officialExcerpt(o.kind, page.html)
  }
  if (!text) return 'the official page has no description'
  const unsafe = unsafeMatches(text)
  if (unsafe.length) return `the page text gave unsafe advice (${unsafe[0]!.what})`
  const label = o.kind === 'cwe' ? cweList([id])[0]?.name : o.kind === 'technique' ? techniqueName(id) : null
  const entry: KbEntry = {
    id: 'kl-1',
    title: (label ? `${id}: ${label}` : id).slice(0, 120).trim(),
    tags: [id.toLowerCase(), o.kind === 'technique' ? 'attack' : o.kind],
    guidance: text,
    source: { name: o.name, url: o.url },
    reviewed: new Date().toISOString().slice(0, 10),
  }
  const problem = entryProblems(entry)
  if (problem) return `the entry broke a rule (${problem.replace(/^kl-1: /, '')})`
  await saveLearned(db, id, entry)
  return null
}

const NO_MODEL: LearnDeps['model'] = async () => { throw new Error('data gaps need no model') }

/**
 * The kb_learn_data queue job: learns up to LEARN_LIMIT data gaps under the learn lock. A held lock tries again in
 * KB_LEARN_DATA_DELAY seconds; a full batch learned sends one follow-up in 60 seconds; otherwise nothing more.
 */
export async function handleKbLearnData(env: Env, db: DB, fetchFn: typeof fetch = fetch): Promise<LearnRun | null> {
  const r = await withLearnLock(env.KV_CACHE, () => learnFromGaps(db, { fetch: fetchFn, nvdKey: env.NVD_API_KEY, model: NO_MODEL }, LEARN_LIMIT, { source: 'data' }))
  if (r === null) {
    await env.ADVISORY_QUEUE.send({ type: 'kb_learn_data' }, { delaySeconds: KB_LEARN_DATA_DELAY })
    return null
  }
  if (r.learned > 0 && r.learned + r.skipped.length === LEARN_LIMIT) await env.ADVISORY_QUEUE.send({ type: 'kb_learn_data' }, { delaySeconds: 60 })
  return r
}
