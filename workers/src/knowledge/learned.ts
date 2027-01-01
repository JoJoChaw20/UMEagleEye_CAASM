/**
 * knowledge/learned.ts: Plan B (docs/superpowers/specs/2027-01-01-learning-knowledge-design.md). Approved drafts
 * (kb_learned) as knowledge-base entries with ids kl-<n>, searched by search_knowledge beside the curated JSON.
 * Read once per 5 minutes per Worker isolate; an approval on this isolate clears it at once.
 */
import { and, eq, sql } from 'drizzle-orm'
import { NOW_ISO, rawStatement } from '../db/d1Sql'
import type { DB } from '../db/client'
import { kbDrafts, kbLearned } from '../db/schema.d1'
import { entryProblems, type KbEntry } from '../kg/knowledge'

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

export interface DraftEdits { title?: string; tags?: string[]; guidance?: string }
export type Decision = { ok: true; entry_id?: number } | { ok: false; status: 400 | 404 | 409; detail: string }

async function openDraft(db: DB, draftId: string): Promise<{ error: Decision & { ok: false } } | { draft: typeof kbDrafts.$inferSelect }> {
  const [d] = await db.select().from(kbDrafts).where(eq(kbDrafts.draftId, draftId)).limit(1)
  if (!d) return { error: { ok: false, status: 404, detail: 'Draft not found' } }
  if (d.status !== 'open') return { error: { ok: false, status: 409, detail: `This draft was already ${d.status}.` } }
  return { draft: d }
}

/** Approves a draft, with the reviewer's edits, after the same rules as the curated entries. */
export async function approveDraft(db: DB, draftId: string, userId: string, edits: DraftEdits): Promise<Decision> {
  const found = await openDraft(db, draftId)
  if ('error' in found) return found.error
  const d = found.draft
  const entry: KbEntry = {
    id: 'kl-1',
    title: (edits.title ?? d.title).trim(),
    tags: (edits.tags ?? (d.tags as string[])).map((t) => t.trim()),
    guidance: (edits.guidance ?? d.guidance).trim(),
    source: { name: d.sourceName, url: d.sourceUrl },
    reviewed: new Date().toISOString().slice(0, 10),
  }
  const problem = entryProblems(entry)
  if (problem) return { ok: false, status: 400, detail: problem.replace(/^kl-1: /, '') }
  // one batch (all or nothing): the entry is added only while the draft is still open, and the draft marked approved
  const tags = JSON.stringify(entry.tags)
  await db.batch([
    rawStatement(db, sql`INSERT INTO kb_learned (draft_id, title, tags, guidance, source_url, source_name, reviewed, reviewed_by)
      SELECT draft_id, ${entry.title}, ${tags}, ${entry.guidance}, source_url, source_name, ${entry.reviewed}, ${userId}
      FROM kb_drafts WHERE draft_id = ${draftId} AND status = 'open'`),
    rawStatement(db, sql`UPDATE kb_drafts SET status = 'approved', title = ${entry.title}, tags = ${tags}, guidance = ${entry.guidance},
      decided_by = ${userId}, decided_at = ${NOW_ISO} WHERE draft_id = ${draftId} AND status = 'open'`),
  ])
  const row = await db.select({ id: kbLearned.entryId, by: kbLearned.reviewedBy }).from(kbLearned).where(eq(kbLearned.draftId, draftId)).limit(1).then((r) => r[0])
  if (!row || row.by !== userId) return { ok: false, status: 409, detail: 'This draft was already decided.' }
  clearLearnedCache()
  return { ok: true, entry_id: row!.id }
}

/** Rejects a draft with the reviewer's reason; the phrase may be drafted again after 90 days. */
export async function rejectDraft(db: DB, draftId: string, userId: string, reason: string): Promise<Decision> {
  const found = await openDraft(db, draftId)
  if ('error' in found) return found.error
  const claimed = await db.update(kbDrafts)
    .set({ status: 'rejected', reason, decidedBy: userId, decidedAt: new Date() })
    .where(and(eq(kbDrafts.draftId, draftId), eq(kbDrafts.status, 'open'))).returning({ id: kbDrafts.draftId })
  return claimed.length ? { ok: true } : { ok: false, status: 409, detail: 'This draft was already decided.' }
}
