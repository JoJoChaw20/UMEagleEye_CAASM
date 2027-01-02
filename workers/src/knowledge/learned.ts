/**
 * knowledge/learned.ts: Plan B (docs/superpowers/specs/2027-01-01-learning-knowledge-design.md). The entries learned
 * from official pages (kb_learned, knowledge/autoLearn.ts) as knowledge-base entries with ids kl-<n>, searched by
 * search_knowledge beside the curated JSON. No person reviews them: a wrong entry removes itself
 * (knowledge/selfCorrect.ts, docs/superpowers/specs/2027-01-02-knowledge-no-review-design.md).
 * Read once per 5 minutes per Worker isolate; a removal on this isolate clears it at once.
 */
import { eq, sql } from 'drizzle-orm'
import { NOW_ISO, rawStatement } from '../db/d1Sql'
import type { DB } from '../db/client'
import { kbLearned } from '../db/schema.d1'
import type { KbEntry } from '../kg/knowledge'
import { audit } from '../services/audit'

export const LEARNED_CACHE_MS = 5 * 60_000
let cache: { at: number; entries: KbEntry[] } | null = null

export function clearLearnedCache(): void { cache = null }

/** The approved entries, newest last (so a curated entry wins a tie). */
export async function learnedEntries(db: DB): Promise<KbEntry[]> {
  if (cache && Date.now() - cache.at < LEARNED_CACHE_MS) return cache.entries
  const list = await db.select().from(kbLearned).orderBy(kbLearned.entryId)
  const entries = list.map((r): KbEntry => ({
    id: `kl-${r.entryId}`, title: r.title, tags: (r.tags as string[]) ?? [], guidance: r.guidance,
    source: { name: r.sourceName, url: r.sourceUrl }, reviewed: r.reviewed,
  }))
  cache = { at: Date.now(), entries }
  return entries
}

export type Removal = { ok: true } | { ok: false; status: 404; detail: string }

/** Why an entry removed itself (knowledge/selfCorrect.ts). */
export type RemovalReason = 'feedback' | 'source_changed'
export const REMOVAL_TEXT: Record<RemovalReason, string> = {
  feedback: 'Removed automatically: rated down by 3 or more users',
  source_changed: 'Removed automatically: the official page changed or is gone',
}

/**
 * Removes a learned entry by itself (knowledge/selfCorrect.ts), with no user: out of search at once on this isolate,
 * and its phrase is not learned again for 90 days (its record is marked rejected). One audit row each.
 */
export async function removeLearned(db: DB, entryId: number, why: RemovalReason, detail?: string): Promise<Removal> {
  const [row] = await db.select({ draftId: kbLearned.draftId }).from(kbLearned).where(eq(kbLearned.entryId, entryId)).limit(1)
  if (!row) return { ok: false, status: 404, detail: 'Entry not found' }
  await db.batch([
    rawStatement(db, sql`UPDATE kb_drafts SET status = 'rejected', reason = ${REMOVAL_TEXT[why]}, decided_by = NULL, decided_at = ${NOW_ISO}
      WHERE draft_id = ${row.draftId}`),
    rawStatement(db, sql`DELETE FROM kb_learned WHERE entry_id = ${entryId}`),
  ])
  clearLearnedCache()
  await audit(db, null, {
    userId: null, tenantId: null, actionType: 'kb_learned_auto_removed', targetEntity: `kl-${entryId}`,
    newState: { entry: `kl-${entryId}`, reason: why, ...(detail ? { detail } : {}) },
  })
  return { ok: true }
}
