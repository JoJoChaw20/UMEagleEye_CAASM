// Cross-checks between what UMEagleEye sees and what connected tools list: PURE rules and constants.
// The SQL forms of the same rules (filters, counts) are in services/sourceChecks.ts.
//
//   Not seen             a tool lists it as in use (status active or unknown), and no agent, scan or
//                        network agent has seen it in NOT_SEEN_DAYS (a record matching nothing: never seen)
//   Not in any register  seen by UMEagleEye, a computer or phone, listed by no tool, while a register
//                        (a tool listing everything the company owns: Snipe-IT) is connected and synced
//   Retired but active   a tool lists it as retired / disposed / lost / stolen, and it was seen in the
//                        last SEEN_RECENT_DAYS: the only check that raises an alert (high)
//   No agent             a computer a tool lists as in use, with no UMEagleEye agent reporting from it
// Tested in sourceChecks.test.ts.
import { registerKinds } from './integrations/registry'

export const NOT_SEEN_DAYS = 30
export const SEEN_RECENT_DAYS = 7
/** Tools that list everything a company owns, so absence from them means something. */
export const REGISTER_KINDS: readonly string[] = registerKinds()   // lib/integrations/registry.ts
export const REGISTER_DEVICE_TYPES = ['server', 'workstation', 'mobile'] as const
export const COMPUTER_TYPES = ['server', 'workstation'] as const
export const RETIRED_STATUSES = ['retired', 'lost'] as const

export type SourceCheck = 'confirmed' | 'not_seen' | 'not_in_register' | 'retired_active' | 'no_agent'
export const SOURCE_CHECKS: readonly SourceCheck[] = ['confirmed', 'not_seen', 'not_in_register', 'retired_active', 'no_agent']

/** When UMEagleEye last saw the device: a scan / passive upload, or its agent's inventory. */
export function lastSeenOf(lastScanned: Date | string | null, inventoryAt: Date | string | null): Date | null {
  const t = [lastScanned, inventoryAt].map((v) => (v ? new Date(v).getTime() : NaN)).filter((n) => Number.isFinite(n))
  return t.length ? new Date(Math.max(...t)) : null
}

export const seenWithin = (seen: Date | null, days: number, now: Date) => !!seen && now.getTime() - seen.getTime() <= days * 86400_000

/** A connected tool's record linked to an asset (source_records + its integration). */
export interface LinkedRecord {
  recordId: string
  externalId: string
  integrationId: string
  integrationName: string
  kind: string
  status: string | null
  statusLabel: string | null
  name: string | null
  assetTag: string | null
  owner: string | null
  url: string | null
}

export interface RetiredAlertDetails {
  tool: string
  integration_id: string
  record_id: string
  external_id: string
  record_name: string | null
  asset_tag: string | null
  owner: string | null
  status: string
  status_label: string | null
  record_url: string | null
  last_seen: string
}

export type RetiredAlertPlan =
  | { kind: 'none' }
  | { kind: 'suppressed' }
  | { kind: 'open'; details: RetiredAlertDetails }
  | { kind: 'update'; eventId: string; details: RetiredAlertDetails }
  | { kind: 'resolve'; eventId: string; note: string }

const isRetired = (s: string | null) => (RETIRED_STATUSES as readonly string[]).includes(s ?? '')

/**
 * One Retired but active alert per device: opened while a tool lists it retired / lost and it was seen
 * recently; resolved when no tool says so any more (the record changed or was removed). A device that
 * stops answering keeps its alert: a stolen laptop going quiet is not an answer. Closed as false
 * positive or accepted risk: quiet until another record (or another status) says so.
 */
export function planRetiredAlert(
  records: LinkedRecord[], lastSeen: Date | null, now: Date,
  open: { eventId: string } | null,
  lastClosed: { status: string; details: unknown } | null,
): RetiredAlertPlan {
  const retired = records.filter((r) => isRetired(r.status))
  if (!retired.length) {
    return open ? { kind: 'resolve', eventId: open.eventId, note: 'Auto-resolved: no connected tool lists this device as retired or lost any more' } : { kind: 'none' }
  }
  const r = retired.find((x) => x.status === 'lost') ?? retired[0]!
  const details: RetiredAlertDetails = {
    tool: r.integrationName, integration_id: r.integrationId, record_id: r.recordId, external_id: r.externalId,
    record_name: r.name, asset_tag: r.assetTag, owner: r.owner, status: r.status!, status_label: r.statusLabel,
    record_url: r.url, last_seen: (lastSeen ?? now).toISOString(),
  }
  if (open) return { kind: 'update', eventId: open.eventId, details }
  if (!seenWithin(lastSeen, SEEN_RECENT_DAYS, now)) return { kind: 'none' }
  if (lastClosed && (lastClosed.status === 'false_positive' || lastClosed.status === 'accepted_risk')) {
    const d = (lastClosed.details ?? {}) as Record<string, unknown>
    if (d['record_id'] === r.recordId && d['status'] === r.status) return { kind: 'suppressed' }
  }
  return { kind: 'open', details }
}

/** Share of assets that a connected tool also lists, e.g. 5 of 12 = 41.6 (one decimal, rounded down). */
export const confirmedPercent = (confirmed: number, total: number): number | null =>
  total ? Math.floor((1000 * confirmed) / total) / 10 : null
