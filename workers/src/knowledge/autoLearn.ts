/**
 * knowledge/autoLearn.ts: Plan B (docs/superpowers/specs/2027-01-01-learning-knowledge-design.md, changed 2 Jan 2027).
 * For the most asked gaps, the knowledge base learns by itself: it reads one page on an allowed official site and
 * saves that page's own paragraphs about the question, word for word, with the link. Nothing is rewritten by AI and
 * no person reviews entries: an entry is searched at once, and a wrong one removes itself (knowledge/selfCorrect.ts,
 * docs/superpowers/specs/2027-01-02-knowledge-no-review-design.md). A model call is made only to name a page for a
 * gap that has no link (at most one a gap).
 * At most LEARN_LIMIT gaps a run; a gap that fails rests REST_DAYS; a removed entry's phrase is not learned for 90 days.
 * A gap that is not about security (the model names no page: "NONE") is skipped for good, so the knowledge base
 * stays on security and UMEagleEye (docs/superpowers/specs/2027-01-02-chatbot-rbac-scope-design.md section 6).
 */
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, isoShift, newId, rawStatement, rows } from '../db/d1Sql'
import type { Env } from '../types'
import { ALLOWED_SOURCE_HOSTS, GUIDANCE_MAX, entryProblems, type KbEntry } from '../kg/knowledge'
import { unsafeMatches } from '../kg/safety'
import { GAP_DAYS } from './gaps'
import { clearLearnedCache } from './learned'
import { learnDataGap } from './dataGaps'

export const LEARN_LIMIT = 5
export const REMOVED_DAYS = 90
/** The skip reason for a gap that is not about security. */
export const OFF_TOPIC = 'the topic is not about security'
/** tried_at for an off-topic gap: later than any rest window, so the gap is never picked again. */
export const NEVER_AGAIN_AT = '9999-12-31T00:00:00.000Z'
export const REST_DAYS = 28
export const PAGE_TIMEOUT_MS = 10_000
export const MODEL_TIMEOUT_MS = 45_000
export const MAX_HOPS = 3
export const LEARN_LOCK = 'kb_learn_lock'
const PAGE_BYTES = 400_000
const MIN_PASSAGE = 60

export interface LearnMessage { role: 'system' | 'user'; content: string }
export interface LearnDeps {
  fetch: typeof fetch
  /** One model call: the reply's text. Used only to name a page for a gap without a link. */
  model: (messages: LearnMessage[]) => Promise<string>
  /** NVD's API key, for the CVE descriptions of data gaps (knowledge/dataGaps.ts); without it NVD's lower rate applies */
  nvdKey?: string
}
export interface LearnRun { learned: number; skipped: { phrase: string; why: string }[] }

const decode = (s: string) => s
  .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n))).replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)))
  .replace(/&nbsp;/g, ' ').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')
// Inline tags (links, emphasis) join their words; footnote marks like [1] go; the words themselves are kept as written.
const flat = (html: string) => decode(html
  .replace(/<sup\b[^>]*>[\s\S]*?<\/sup>/gi, '')
  .replace(/<\/?(?:a|span|em|strong|b|i|code|abbr|cite|small|u)\b[^>]*>/gi, '')
  .replace(/<[^>]+>/g, ' '))
  .replace(/\s*\[\d{1,3}\]/g, '')
  .replace(/\s+/g, ' ')
  .trim()

/** PURE. A page's title (its main heading, else <title> without the site name) and the paragraphs of its main part. */
export function pageParts(html: string): { title: string; passages: string[] } {
  const main = (/<main\b[^>]*>([\s\S]*?)<\/main>/i.exec(html)?.[1] ?? /<body\b[^>]*>([\s\S]*)<\/body>/i.exec(html)?.[1] ?? html)
    .replace(/<(script|style|noscript|svg|nav|header|footer|aside|form|button)\b[\s\S]*?<\/\1>/gi, ' ')
  const h1 = /<h1\b[^>]*>([\s\S]*?)<\/h1>/i.exec(main)?.[1]
  const title = flat(h1 ?? (/<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html)?.[1] ?? '').split(/\s[|–-]\s/)[0] ?? '')
  const passages = main
    .split(/<\/?(?:p|li|h[1-6]|div|tr|td|th|dd|dt|br|section|article|blockquote|pre|table|ul|ol)\b[^>]*>/i)
    .map(flat)
    .filter((p) => p.length >= 20)
  return { title, passages }
}

const has = (text: string, w: string) => text.toLowerCase().includes(w)

/**
 * PURE. The page's own paragraphs about the words, word for word and in page order, within GUIDANCE_MAX characters
 * (the strongest first when they do not all fit; one too long is cut at a sentence end, marked "…"). Null when they
 * hold fewer than half of the words.
 */
export function pickExcerpt(passages: string[], words: string[]): string | null {
  const scored = passages
    .map((text, i) => ({ text, i, score: words.filter((w) => has(text, w)).length }))
    .filter((p) => p.score > 0 && p.text.length >= MIN_PASSAGE)
    .sort((a, b) => b.score - a.score || a.i - b.i)
  if (!scored.length) return null
  const chosen: typeof scored = []
  let size = 0
  for (const p of scored) {
    const add = p.text.length + (chosen.length ? 2 : 0)
    if (size + add <= GUIDANCE_MAX) { chosen.push(p); size += add }
  }
  let excerpt: string
  if (!chosen.length) {
    const cut = scored[0]!.text.slice(0, GUIDANCE_MAX - 2)
    const end = cut.lastIndexOf('. ')
    excerpt = `${end > 0 ? cut.slice(0, end + 1) : cut} …`
  } else {
    excerpt = chosen.sort((a, b) => a.i - b.i).map((p) => p.text).join('\n\n')
  }
  const covered = words.filter((w) => has(excerpt, w)).length
  return covered * 2 >= words.length ? excerpt : null
}

const STOP = new Set(['the', 'and', 'for', 'how', 'what', 'with', 'does', 'our', 'are', 'can', 'should', 'this', 'that', 'about', 'from'])
const topicWords = (phrase: string) => [...new Set(phrase.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length >= 3 && !STOP.has(w)))]

/** PURE. The first JSON object in a model's reply, or null. */
function jsonIn(reply: string): Record<string, unknown> | null {
  const start = reply.indexOf('{')
  const end = reply.lastIndexOf('}')
  if (start < 0 || end <= start) return null
  try {
    const v = JSON.parse(reply.slice(start, end + 1))
    return v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null
  } catch { return null }
}

/** PURE. The link as a URL when it is https on an allowed official site, else null. */
export function allowedUrl(raw: unknown): URL | null {
  try {
    const u = new URL(String(raw))
    return u.protocol === 'https:' && ALLOWED_SOURCE_HOSTS.includes(u.hostname) ? u : null
  } catch { return null }
}

const PICK_PROMPT = `You name one page on an official security source that explains a topic. Allowed sites only: ${ALLOWED_SOURCE_HOSTS.join(', ')}. Reply with JSON only: {"url": "https://..."}. If you know no such page, reply {"url": null}. If the topic is not about cybersecurity, threat intelligence, vulnerabilities, attacks, asset management or security compliance, reply {"url": "NONE"}.`

/** The first PAGE_BYTES of a body, without reading the rest. */
async function readCapped(res: Response): Promise<string> {
  if (!res.body) return (await res.text()).slice(0, PAGE_BYTES)
  const reader = res.body.getReader()
  const parts: Uint8Array[] = []
  let size = 0
  while (size < PAGE_BYTES) {
    const { done, value } = await reader.read()
    if (done || !value) break
    parts.push(value)
    size += value.byteLength
  }
  await reader.cancel().catch(() => {})
  const all = new Uint8Array(size)
  let at = 0
  for (const p of parts) { all.set(p, at); at += p.byteLength }
  return new TextDecoder().decode(all.slice(0, PAGE_BYTES))
}

/**
 * What reading a page gave. outcome says what the source recheck (knowledge/selfCorrect.ts) does with a failure:
 * gone (404, 410) and off_list remove the entry; retry (5xx, 429, a network error or timeout) tries next week; other
 * (any other status, a page that is not text, too many redirects) keeps the entry.
 */
export type PageRead = { ok: true; html: string; url: URL } | { ok: false; why: string; outcome: 'gone' | 'off_list' | 'retry' | 'other' }

// Each redirect is checked before it is followed, so no request ever goes to a site off the allowed list.
export async function readPage(start: URL, doFetch: typeof fetch): Promise<PageRead> {
  try {
    let url = start
    for (let hop = 0; ; hop++) {
      // called on its own, never as deps.fetch(): the Workers runtime refuses fetch with another `this`
      const res = await doFetch(url.toString(), { signal: AbortSignal.timeout(PAGE_TIMEOUT_MS), redirect: 'manual', headers: { accept: 'text/html,text/plain' } })
      if (res.status >= 300 && res.status < 400) {
        const next = allowedUrl(new URL(res.headers.get('location') ?? '', url).toString())
        if (!next) return { ok: false, why: 'the page moved off the allowed sources', outcome: 'off_list' }
        if (hop + 1 >= MAX_HOPS) return { ok: false, why: 'the page redirected too many times', outcome: 'other' }
        url = next
        continue
      }
      if (res.status !== 200) {
        const outcome = res.status === 404 || res.status === 410 ? 'gone' : res.status >= 500 || res.status === 429 ? 'retry' : 'other'
        return { ok: false, why: `the page answered ${res.status}`, outcome }
      }
      const type = res.headers.get('content-type') ?? ''
      if (type && !/text\/(html|plain)/i.test(type)) return { ok: false, why: `the page is not text (${type.slice(0, 40)})`, outcome: 'other' }
      return { ok: true, html: await readCapped(res), url: start }
    }
  } catch (err) {
    return { ok: false, why: `the page could not be read (${err instanceof Error ? err.message.slice(0, 60) : 'error'})`, outcome: 'retry' }
  }
}

async function learnOne(db: DB, deps: LearnDeps, gap: { phrase: string; source_url: string | null; source_name: string | null }): Promise<string | null> {
  let link = gap.source_url
  if (!link) {
    const reply = await deps.model([{ role: 'system', content: PICK_PROMPT }, { role: 'user', content: `Topic: ${gap.phrase}` }])
    const named = jsonIn(reply)?.url
    if (reply.trim().toUpperCase() === 'NONE' || (typeof named === 'string' && named.trim().toUpperCase() === 'NONE')) return OFF_TOPIC
    link = String(named ?? '')
  }
  const url = allowedUrl(link)
  if (!url) return `the source ${link ? link.slice(0, 80) : '(none named)'} is not an allowed source`
  const page = await readPage(url, deps.fetch)
  if (!page.ok) return page.why
  const words = topicWords(gap.phrase)
  const { title, passages } = pageParts(page.html)
  const excerpt = words.length ? pickExcerpt(passages, words) : null
  if (!excerpt) return 'the page does not cover the words of the question'
  // the same check the chatbot's answers get: text that suggests switching a safeguard off is never used
  const unsafe = unsafeMatches(excerpt)
  if (unsafe.length) return `the page text gave unsafe advice (${unsafe[0]!.what})`
  const entry = {
    id: 'kl-1',
    title: (title || gap.phrase).slice(0, 120).trim(),
    tags: words.filter((w) => /^[a-z0-9.+-]+$/.test(w)).slice(0, 6),
    guidance: excerpt,
    source: { name: gap.source_name ?? url.hostname, url: url.toString() },
    reviewed: new Date().toISOString().slice(0, 10),
  }
  const problem = entryProblems(entry)
  if (problem) return `the entry broke a rule (${problem.replace(/^kl-1: /, '')})`
  await saveLearned(db, gap.phrase, entry)
  return null
}

/** Saves a checked entry. One batch: the record of what was learned (one live per phrase, so two runs at once learn it
 *  once), then the entry, searched at once. */
export async function saveLearned(db: DB, phrase: string, entry: KbEntry): Promise<void> {
  const draftId = newId()
  const tags = JSON.stringify(entry.tags)
  await db.batch([
    rawStatement(db, sql`INSERT INTO kb_drafts (draft_id, phrase, title, tags, guidance, source_url, source_name, status, decided_at)
      VALUES (${draftId}, ${phrase}, ${entry.title}, ${tags}, ${entry.guidance}, ${entry.source.url}, ${entry.source.name}, 'approved', ${NOW_ISO})
      ON CONFLICT DO NOTHING`),
    rawStatement(db, sql`INSERT INTO kb_learned (draft_id, title, tags, guidance, source_url, source_name, reviewed, reviewed_by)
      SELECT draft_id, title, tags, guidance, source_url, source_name, ${entry.reviewed}, NULL FROM kb_drafts WHERE draft_id = ${draftId}`),
  ])
}

/**
 * Learns from the most asked gaps (see the header). One gap failing never stops the others. source 'question' (the
 * default, the weekly run): what the chat could not answer, most asked first. 'data': the public ids seen in alerts
 * (knowledge/dataGaps.ts), the most urgent tier first, learned from their official pages with no model call.
 */
export async function learnFromGaps(db: DB, deps: LearnDeps, limit = LEARN_LIMIT, opts: { source?: 'question' | 'data' } = {}): Promise<LearnRun> {
  const source = opts.source ?? 'question'
  const order = source === 'data' ? sql`COALESCE(g.tier, 4), g.count DESC, g.last_seen DESC` : sql`g.count DESC, g.last_seen DESC`
  const gaps = await rows<{ phrase: string; source_url: string | null; source_name: string | null }>(db, sql`
    SELECT g.phrase, g.source_url, g.source_name FROM kb_gaps g
    WHERE g.source = ${source} AND g.last_seen >= ${isoShift(`-${GAP_DAYS} days`)}
      AND (g.tried_at IS NULL OR g.tried_at < ${isoShift(`-${REST_DAYS} days`)})
      AND NOT EXISTS (SELECT 1 FROM kb_drafts d WHERE d.phrase = g.phrase
        AND (d.status IN ('open', 'approved') OR (d.status = 'rejected' AND d.decided_at >= ${isoShift(`-${REMOVED_DAYS} days`)})))
    ORDER BY ${order}
    LIMIT ${Math.max(1, Math.min(LEARN_LIMIT, Math.floor(limit)))}`)
  const out: LearnRun = { learned: 0, skipped: [] }
  for (const gap of gaps) {
    let why: string | null
    try { why = source === 'data' ? await learnDataGap(db, deps, gap) : await learnOne(db, deps, gap) } catch (err) { why = `failed: ${err instanceof Error ? err.message.slice(0, 80) : 'error'}` }
    if (why) {
      out.skipped.push({ phrase: gap.phrase, why })
      // it rests REST_DAYS, so one that keeps failing does not spend a model call every week; an off-topic one, for good
      const at = why === OFF_TOPIC ? sql`${NEVER_AGAIN_AT}` : NOW_ISO
      await db.run(sql`UPDATE kb_gaps SET tried_at = ${at}, tries = tries + 1 WHERE phrase = ${gap.phrase}`).catch(() => {})
    } else out.learned++
  }
  if (out.learned) clearLearnedCache()
  if (gaps.length) console.log(`[kb-learn] learned=${out.learned} skipped=${out.skipped.length}`)
  return out
}

/** The model that names a page: OPENROUTER_MODEL through OpenRouter, low temperature. Throws on a failed call. */
export function callLearnModel(env: Env, fetchFn: typeof fetch = fetch): LearnDeps['model'] {
  return async (messages) => {
    const res = await fetchFn('https://openrouter.ai/api/v1/chat/completions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${env.OPENROUTER_API_KEY}` },
      body: JSON.stringify({ model: env.OPENROUTER_MODEL ?? 'deepseek/deepseek-chat', messages, temperature: 0.2, max_tokens: 200, response_format: { type: 'json_object' } }),
      signal: AbortSignal.timeout(MODEL_TIMEOUT_MS),
    })
    if (!res.ok) throw new Error(`model answered ${res.status}`)
    const data = await res.json() as { choices?: { message?: { content?: string } }[] }
    return data.choices?.[0]?.message?.content ?? ''
  }
}

/**
 * Runs the learning unless a run is already going (the Monday run, or another cron run still going): null then.
 * A soft lock in KV, 15 minutes at most, like the feed update's.
 */
export async function withLearnLock<T>(kv: { get(k: string): Promise<string | null>; put(k: string, v: string, o?: { expirationTtl?: number }): Promise<void>; delete(k: string): Promise<void> }, run: () => Promise<T>): Promise<T | null> {
  if (await kv.get(LEARN_LOCK)) return null
  await kv.put(LEARN_LOCK, '1', { expirationTtl: 900 })
  try { return await run() } finally { await kv.delete(LEARN_LOCK).catch(() => {}) }
}
