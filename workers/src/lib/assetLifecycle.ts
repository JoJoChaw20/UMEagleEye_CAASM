/**
 * Asset lifecycle (assets.lifecycle). Retired, lost and disposed assets are out of service: they leave
 * the scores, counts and measures (dashboard, reports, frameworks, coverage), are hidden from the
 * inventory unless asked for, and if one is still seen on the network the Retired-but-active alert
 * says so. Detection keeps running on them: a "retired" laptop that is online is exactly the risk.
 */
import { sql, type SQL } from 'drizzle-orm'
import { assets } from '../db/schema.d1'

export const LIFECYCLES = ['in_use', 'in_stock', 'in_repair', 'retired', 'lost', 'disposed'] as const
export type Lifecycle = typeof LIFECYCLES[number]
export const OUT_OF_SERVICE: readonly Lifecycle[] = ['retired', 'lost', 'disposed']

export const isLifecycle = (v: unknown): v is Lifecycle => typeof v === 'string' && (LIFECYCLES as readonly string[]).includes(v)
export const inServiceValue = (v: string | null | undefined): boolean => !OUT_OF_SERVICE.includes((v ?? 'in_use') as Lifecycle)

/** The single "Last seen" of an asset: its newest sensor sighting (scan, passive, network agent, or its
 *  own agent's inventory). A register or spreadsheet listing it is not a sighting. */
// Postgres GREATEST skips a NULL; SQLite's scalar max() returns NULL when any argument is NULL, so each side falls back to the other.
export const lastSeenExpr = (): SQL<Date | null> => sql<Date | null>`max(coalesce(${assets.lastScanned}, ${assets.inventoryCollectedAt}), coalesce(${assets.inventoryCollectedAt}, ${assets.lastScanned}))`

/**
 * Archive (plan Part 1.7, D9): a Discovered device no sensor saw for ARCHIVE_DAYS is archived by the nightly
 * job (services/assetArchive.ts) and deleted ARCHIVE_KEEP_DAYS after that. It is hidden while nothing has
 * seen it since it was archived, so a device that comes back shows again with no step of its own. My
 * Assets are never archived: they show as Not seen for 30 days and a person decides.
 */
export const ARCHIVE_DAYS = 30
export const ARCHIVE_KEEP_DAYS = 90

/** SQL condition: archived and not seen since. */
export const archivedSql = (): SQL => sql`(${assets.archivedAt} IS NOT NULL AND (${lastSeenExpr()} IS NULL OR ${lastSeenExpr()} <= ${assets.archivedAt}))`

/** Archived, from a row's values (the lists and the asset page say so). */
export function isArchived(a: { archivedAt?: Date | string | null; lastScanned?: Date | string | null; inventoryCollectedAt?: Date | string | null }): boolean {
  if (!a.archivedAt) return false
  const seen = Math.max(...[a.lastScanned, a.inventoryCollectedAt].map((v) => (v ? new Date(v).getTime() : -Infinity)))
  return seen <= new Date(a.archivedAt).getTime()
}

/** SQL condition: the asset counts (not retired, lost or disposed, and not archived). */
export const inService = (): SQL => sql`(${assets.lifecycle} NOT IN ('retired', 'lost', 'disposed') AND NOT ${archivedSql()})`

/** SQL condition: retired, lost or disposed (the Status filter's "Retired, lost or disposed"). */
export const outOfService = (): SQL => sql`${assets.lifecycle} IN ('retired', 'lost', 'disposed')`

/** An asset not seen for this long is "Not seen for 30 days" (one definition everywhere). */
export const STALE_DAYS = 30
