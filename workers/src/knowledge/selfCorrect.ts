/**
 * knowledge/selfCorrect.ts: the knowledge base corrects itself, with no person reviewing entries
 * (docs/superpowers/specs/2027-01-02-knowledge-no-review-design.md). Two rules remove a learned entry (kb_learned):
 *   1. Ratings: at least 3 different users rated answers citing it down, and they outnumber the users who rated it up.
 *   2. Source recheck: its official page is gone, now redirects off the official sites, or no longer has the saved words.
 * Both run in the weekly job before learning. Each removal goes through removeLearned: out of search at once, its
 * phrase blocked for 90 days, one audit row with no user.
 */
import { sql } from 'drizzle-orm'
import { NOW_ISO, isoShift, rows } from '../db/d1Sql'
import type { DB } from '../db/client'
import { allowedUrl, learnFromGaps, pageParts, readPage, type LearnDeps, type LearnRun } from './autoLearn'
import { readNvd } from './dataGaps'
import { removeLearned } from './learned'

/** Different users who must rate an entry down before it is removed. */
export const FEEDBACK_MIN_USERS = 3

/**
 * Rule 1. Removes every learned entry rated down by FEEDBACK_MIN_USERS or more different users who outnumber the
 * different users who rated it up: a vote counts people, not rows. An answer citing the same entry twice counts once. Only kl- refs of type 'knowledge' count. Returns the
 * removed entry ids in ascending order.
 */
export async function removeDownvoted(db: DB): Promise<number[]> {
  const found = await rows<{ entry_id: number }>(db, sql`
    SELECT l.entry_id FROM kb_learned l JOIN (
      SELECT k.key, COUNT(DISTINCT CASE WHEN k.rating = 'down' THEN k.user_id END) AS down_users,
             COUNT(DISTINCT CASE WHEN k.rating = 'up' THEN k.user_id END) AS up_users
      FROM (SELECT DISTINCT f.feedback_id, f.user_id, f.rating, json_extract(j.value, '$.key') AS key
            FROM kb_feedback f, json_each(f.sources) j
            WHERE json_extract(j.value, '$.type') = 'knowledge') k
      GROUP BY k.key) r ON r.key = 'kl-' || l.entry_id
    WHERE r.down_users >= ${FEEDBACK_MIN_USERS} AND r.down_users > r.up_users
    ORDER BY l.entry_id`)
  const removed: number[] = []
  for (const { entry_id } of found) {
    const id = Number(entry_id)
    if ((await removeLearned(db, id, 'feedback')).ok) removed.push(id)
  }
  return removed
}

/** Entries rechecked a run, and how long an unchanged entry rests before its next recheck. */
export const RECHECK_LIMIT = 5
export const RECHECK_DAYS = 90

const clean = (s: string) => s.replace(/\s+/g, ' ').trim()

/**
 * PURE. True when every saved passage (the excerpt split on blank lines, a trailing " …" cut removed) is still in
 * some passage of the page, after the same whitespace clean-up on both sides.
 */
export function textStillThere(excerpt: string, passages: string[]): boolean {
  const parts = excerpt.split('\n\n').map(p => clean(p.replace(/\s*…\s*$/, ''))).filter(Boolean)
  if (!parts.length) return false
  const page = passages.map(clean)
  return parts.every(part => page.some(p => p.includes(part)))
}

const NVD_DETAIL = /^https:\/\/nvd\.nist\.gov\/vuln\/detail\/(CVE-\d{4}-\d{4,})$/i

export interface Recheck { checked: number; removed: number[]; retry: number }

/**
 * Rule 2. Rechecks up to `limit` learned entries not checked for RECHECK_DAYS, oldest first. An entry is removed
 * when its link is no longer an allowed source (no request sent), its page is gone (404, 410), it redirects off the
 * official sites, or the page no longer has the saved words. 5xx, 429 and network errors keep it unmarked, so it is
 * tried next week; any other answer keeps it and marks it checked. One entry's failure never stops the others.
 */
export async function recheckSources(db: DB, deps: Pick<LearnDeps, 'fetch' | 'nvdKey'>, limit = RECHECK_LIMIT): Promise<Recheck> {
  const n = Math.min(RECHECK_LIMIT, Math.max(1, Math.floor(limit)))
  const due = await rows<{ entry_id: number; guidance: string; source_url: string }>(db, sql`
    SELECT entry_id, guidance, source_url FROM kb_learned
    WHERE COALESCE(checked_at, created_at) < ${isoShift(`-${RECHECK_DAYS} days`)}
    ORDER BY COALESCE(checked_at, created_at), entry_id LIMIT ${n}`)
  const out: Recheck = { checked: 0, removed: [], retry: 0 }
  const markChecked = (id: number) => db.run(sql`UPDATE kb_learned SET checked_at = ${NOW_ISO} WHERE entry_id = ${id}`)
  const remove = async (id: number, detail: string) => {
    if ((await removeLearned(db, id, 'source_changed', detail)).ok) out.removed.push(id)
    out.checked++
  }
  for (const e of due) {
    const id = Number(e.entry_id)
    try {
      const url = allowedUrl(e.source_url)
      if (!url) { await remove(id, 'the source is no longer an allowed source'); continue }
      // NVD's detail page is a script app with no description in its HTML: a CVE entry is checked against NVD's API.
      const cve = NVD_DETAIL.exec(url.href)
      if (cve) {
        const nvd = await readNvd(deps, cve[1]!.toUpperCase())
        if (!nvd.ok) {
          if (nvd.outcome === 'gone') await remove(id, 'NVD no longer has this CVE')
          else if (nvd.outcome === 'retry') out.retry++
          else { await markChecked(id); out.checked++ }
        } else if (nvd.text && textStillThere(e.guidance, [nvd.text])) { await markChecked(id); out.checked++ }
        else await remove(id, 'NVD no longer has the saved words')
        continue
      }
      const page = await readPage(url, deps.fetch)
      if (!page.ok) {
        if (page.outcome === 'gone' || page.outcome === 'off_list') await remove(id, page.why)
        else if (page.outcome === 'retry') out.retry++
        else { await markChecked(id); out.checked++ }
        continue
      }
      if (textStillThere(e.guidance, pageParts(page.html).passages)) { await markChecked(id); out.checked++ }
      else await remove(id, 'the page no longer has the saved words')
    } catch (err) {
      out.retry++
      console.error(`[kb-recheck] kl-${id} failed:`, err instanceof Error ? err.message : err)
    }
  }
  return out
}

export interface WeeklyRun { downvoted: number[]; recheck: Recheck; learn: LearnRun }

/**
 * The Monday job (cron/triggers.ts, under withLearnLock): wrong entries go first, so a removed entry is neither
 * rechecked nor counted, then old entries are rechecked, then the most asked gaps are learned.
 */
export async function weeklyKnowledgeRun(db: DB, deps: LearnDeps): Promise<WeeklyRun> {
  const downvoted = await removeDownvoted(db)
  const recheck = await recheckSources(db, deps)
  const learn = await learnFromGaps(db, deps, undefined, { source: 'question' })
  return { downvoted, recheck, learn }
}
