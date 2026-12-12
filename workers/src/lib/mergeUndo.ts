// Undo merge (plan Part 2.4): PURE rules. The database side is services/mergeJournal.ts.
// A merge keeps a journal for MERGE_UNDO_DAYS: the copies as they were, the rows it moved and the rows
// it deleted, and the survivor before and after. Undo puts the copies back and moves their rows home;
// on the survivor, a field goes back to its value before the merge only when it still holds what the
// merge wrote (a scan or a person who changed it since is kept). Tested in merge.test.ts.

export const MERGE_UNDO_DAYS = 30

/** Columns an undo never sets from the journal: the row's identity and its own clock. */
const NEVER: ReadonlySet<string> = new Set(['asset_id', 'tenant_id', 'updated_at'])
const COLUMN = /^[a-z][a-z0-9_]*$/

/** What a column's value is for comparing: the same value read from a Neon journal and from D1 must give the same result. */
export type Canon = (column: string, value: unknown) => unknown

const sortKeys = (v: unknown): unknown =>
  Array.isArray(v) ? v.map(sortKeys)
    : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([k, x]) => [k, sortKeys(x)]))
      : v

/** A timestamp as an instant, from '2026-12-01 10:00:00.123+00', '...+00:00' or '...Z'. Null when it is not one. */
export function instantOf(v: unknown): number | null {
  if (v == null) return null
  if (v instanceof Date) return v.getTime()
  if (typeof v !== 'string') return null
  let t = v.trim().replace(' ', 'T')
  if (/[+-]\d\d$/.test(t)) t += ':00'
  if (!/(Z|[+-]\d\d:\d\d)$/.test(t)) t += 'Z'
  const ms = Date.parse(t)
  return Number.isNaN(ms) ? null : ms
}

/** Canon by column kind: timestamps by instant, JSON columns parsed with sorted keys, booleans as true/false. */
export function canonByKind(kinds: ReadonlyMap<string, 'time' | 'json' | 'bool'>): Canon {
  return (column, value) => {
    const kind = kinds.get(column)
    if (value === undefined || value === null) return null
    if (kind === 'time') return instantOf(value) ?? value
    if (kind === 'bool') return Boolean(Number(value))
    if (kind === 'json') {
      if (typeof value === 'string') { try { return sortKeys(JSON.parse(value)) } catch { return value } }
      return sortKeys(value)
    }
    return value
  }
}

const same = (a: unknown, b: unknown) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null)

/**
 * The survivor's columns to set back (to_jsonb rows: before and after the merge, and now): each column the
 * merge changed and nothing has changed since.
 */
export function survivorRevert(
  before: Record<string, unknown>, after: Record<string, unknown>, current: Record<string, unknown>, canon: Canon = (_c, v) => v,
): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const k of Object.keys(before)) {
    if (NEVER.has(k) || !COLUMN.test(k)) continue
    if (same(canon(k, before[k]), canon(k, after[k]))) continue          // the merge did not change it
    if (!same(canon(k, current[k]), canon(k, after[k]))) continue        // changed since: keep the newer value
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
