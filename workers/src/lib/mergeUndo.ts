// Undo merge (plan Part 2.4): PURE rules. The database side is services/mergeJournal.ts.
// A merge keeps a journal for MERGE_UNDO_DAYS: the copies as they were, the rows it moved and the rows
// it deleted, and the survivor before and after. Undo puts the copies back and moves their rows home;
// on the survivor, a field goes back to its value before the merge only when it still holds what the
// merge wrote (a scan or a person who changed it since is kept). Tested in merge.test.ts.

export const MERGE_UNDO_DAYS = 30

/** Columns an undo never sets from the journal: the row's identity and its own clock. */
const NEVER: ReadonlySet<string> = new Set(['asset_id', 'tenant_id', 'updated_at'])
const COLUMN = /^[a-z][a-z0-9_]*$/

const same = (a: unknown, b: unknown) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null)

/**
 * The survivor's columns to set back (to_jsonb rows: before and after the merge, and now): each column the
 * merge changed and nothing has changed since.
 */
export function survivorRevert(
  before: Record<string, unknown>, after: Record<string, unknown>, current: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const k of Object.keys(before)) {
    if (NEVER.has(k) || !COLUMN.test(k)) continue
    if (same(before[k], after[k])) continue          // the merge did not change it
    if (!same(current[k], after[k])) continue        // changed since: keep the newer value
    out[k] = before[k] ?? null
  }
  return out
}

/** Why this merge cannot be undone, or null. */
export function undoRefusal(m: { mergedAt: Date | string; undoneAt: Date | string | null; hasAfter: boolean }, now = new Date()): string | null {
  if (m.undoneAt) return 'This merge was already undone'
  if (now.getTime() - new Date(m.mergedAt).getTime() > MERGE_UNDO_DAYS * 86400_000) return `A merge can be undone for ${MERGE_UNDO_DAYS} days`
  if (!m.hasAfter) return 'This merge did not finish, so there is nothing to undo'
  return null
}

/** A typed reason for a merge with no shared evidence: at least a few words. */
export const reasonOk = (r: string | null | undefined): boolean => !!r && r.trim().length >= 10
