/**
 * Asset lifecycle (assets.lifecycle). Retired, lost and disposed assets are out of service: they leave
 * the scores, counts and measures (dashboard, reports, frameworks, coverage), are hidden from the
 * inventory unless asked for, and if one is still seen on the network the Retired-but-active alert
 * says so. Detection keeps running on them: a "retired" laptop that is online is exactly the risk.
 */
import { sql, type SQL } from 'drizzle-orm'
import { assets } from '../db/schema'

export const LIFECYCLES = ['in_use', 'in_stock', 'in_repair', 'retired', 'lost', 'disposed'] as const
export type Lifecycle = typeof LIFECYCLES[number]
export const OUT_OF_SERVICE: readonly Lifecycle[] = ['retired', 'lost', 'disposed']

export const isLifecycle = (v: unknown): v is Lifecycle => typeof v === 'string' && (LIFECYCLES as readonly string[]).includes(v)
export const inServiceValue = (v: string | null | undefined): boolean => !OUT_OF_SERVICE.includes((v ?? 'in_use') as Lifecycle)

/** SQL condition: the asset counts (not retired, lost or disposed). */
export const inService = (): SQL => sql`${assets.lifecycle} NOT IN ('retired', 'lost', 'disposed')`

/** The single "Last seen" of an asset: its newest sensor sighting (scan, passive, network agent, or its
 *  own agent's inventory). A register or spreadsheet listing it is not a sighting. */
export const lastSeenExpr = (): SQL<Date | null> => sql<Date | null>`GREATEST(${assets.lastScanned}, ${assets.inventoryCollectedAt})`

/** An asset not seen for this long is "Not seen for 30 days" (one definition everywhere). */
export const STALE_DAYS = 30
