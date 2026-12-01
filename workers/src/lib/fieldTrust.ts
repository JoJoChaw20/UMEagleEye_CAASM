/**
 * Which source may set a field that several sources report (plan Part 1.5): one trust order for every
 * write path, so an asset's fields do not depend on which upload came last. PURE.
 *
 * A person ('manual') always wins and is never overwritten by a sensor or a tool; a person changes it
 * back. Below that, each field trusts whoever knows it best: the machine's own agent for what it can
 * read about itself, the organisation's register for what only the organisation knows.
 * The source of each field is kept in assets.field_origin and shown under the field on the asset page.
 */

export type FieldSource = 'manual' | 'agent' | 'integration' | 'spreadsheet' | 'scan'
export const TRACKED_FIELDS = ['hostname', 'serial_number', 'model', 'owner', 'location', 'department', 'asset_tag', 'lifecycle', 'tags'] as const
export type TrackedField = typeof TRACKED_FIELDS[number]
export interface FieldOriginEntry { from: FieldSource; at: string }
export type FieldOrigin = Partial<Record<TrackedField, FieldOriginEntry>>

// Higher wins. What the machine reads about itself
const MACHINE: Record<FieldSource, number> = { manual: 9, agent: 4, integration: 3, spreadsheet: 2, scan: 1 }
// What only the organisation knows
const ORGANISATION: Record<FieldSource, number> = { manual: 9, integration: 4, spreadsheet: 3, agent: 2, scan: 1 }

export const FIELD_TRUST: Record<TrackedField, Record<FieldSource, number>> = {
  hostname: MACHINE, serial_number: MACHINE, model: MACHINE,
  owner: ORGANISATION, location: ORGANISATION, department: ORGANISATION, asset_tag: ORGANISATION,
  lifecycle: ORGANISATION, tags: ORGANISATION,
}

/** May `from` write `field`, given who set it last? Nobody yet, or the same or a more trusted source. */
export function mayWrite(field: TrackedField, from: FieldSource, origin: unknown): boolean {
  const had = (origin as FieldOrigin | null | undefined)?.[field]?.from
  if (!had) return true
  const order = FIELD_TRUST[field]
  return (order[from] ?? 0) >= (order[had] ?? 0)
}

/** The field_origin entries to merge in (field_origin || this) for the fields just written. */
export function originPatch(fields: readonly TrackedField[], from: FieldSource, at: Date): FieldOrigin {
  const out: FieldOrigin = {}
  for (const f of fields) out[f] = { from, at: at.toISOString() }
  return out
}

/**
 * The fields of `incoming` that `from` may write over the current values, and their origin patch.
 * Empty and unchanged values are left out (an empty cell never clears a field; an unchanged value
 * keeps the origin of whoever set it first unless `from` outranks it).
 */
export function trustedUpdate<T extends Partial<Record<TrackedField, unknown>>>(
  current: Partial<Record<TrackedField, unknown>>, origin: unknown, incoming: T, from: FieldSource, at: Date,
): { set: Partial<T>; origin: FieldOrigin } {
  const set: Partial<T> = {}
  const fields: TrackedField[] = []
  const had = origin as FieldOrigin | null | undefined
  for (const [k, v] of Object.entries(incoming) as [TrackedField, unknown][]) {
    if (v === undefined || v === null || (typeof v === 'string' && v.trim() === '') || (Array.isArray(v) && v.length === 0)) continue
    if (!mayWrite(k, from, origin)) continue
    const same = JSON.stringify(current[k] ?? null) === JSON.stringify(v)
    const outranks = (FIELD_TRUST[k][from] ?? 0) > (FIELD_TRUST[k][had?.[k]?.from ?? 'scan'] ?? 0)
    if (same && had?.[k] && !outranks) continue
    ;(set as Record<string, unknown>)[k] = v
    fields.push(k)
  }
  return { set, origin: originPatch(fields, from, at) }
}
