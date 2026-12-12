// Archive (lib/assetLifecycle.ts, plan D9), nightly: Discovered devices nothing saw for ARCHIVE_DAYS are
// archived (hidden from the lists and counts until a sensor sees them again), and devices archived
// ARCHIVE_KEEP_DAYS ago and still unseen are deleted. Never touched: My Assets, retired / lost / disposed
// assets (Retired but active watches those), a device a connected tool or spreadsheet lists, a computer
// an agent runs on, and a device a person changed in the last ARCHIVE_DAYS (Restore sets that).
// One audit row per tenant for each run that archived or deleted something.
//
// D1 has no data-modifying CTE: each step is one db.batch (atomic) of the change and its audit rows. The
// archive stamps its rows with one timestamp and the audit counts the rows carrying it; the delete reads
// the ids first, and both its statements re-check the conditions, the audit running before the delete.
import { and, sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, inJson, isoShift } from '../db/d1Sql'
import { assets, auditLogs } from '../db/schema.d1'
import { ARCHIVE_DAYS, ARCHIVE_KEEP_DAYS } from '../lib/assetLifecycle'

const BATCH = 500
const MAX_BATCHES = 20
// Postgres GREATEST ignores a NULL; scalar max() does not, so each side falls back to the other
const LAST_SEEN = `max(coalesce(assets.last_scanned, assets.inventory_collected_at), coalesce(assets.inventory_collected_at, assets.last_scanned))`
const HIDDEN = `(assets.archived_at IS NOT NULL AND (${LAST_SEEN} IS NULL OR ${LAST_SEEN} <= assets.archived_at))`
// the default of every id column (schema.d1.ts), for the audit rows an INSERT ... SELECT writes
const NEW_ID = sql.raw(`lower(hex(randomblob(4)))||'-'||lower(hex(randomblob(2)))||'-4'||substr(lower(hex(randomblob(2))),2)||'-'||substr('89ab',1+(abs(random())%4),1)||substr(lower(hex(randomblob(2))),2)||'-'||lower(hex(randomblob(6)))`)

/** One audit row per tenant of the rows `where` selects; every column of audit_logs, in table order. */
function auditPerTenant(db: DB, action: string, noun: 'archived' | 'deleted', days: Record<string, number>, where: SQL) {
  const [key, value] = Object.entries(days)[0]!
  return db.insert(auditLogs).select(sql`
    SELECT ${NEW_ID}, NULL, tenant_id, ${action}, count(*) || ' assets', NULL,
           json_object(${noun}, count(*), ${key}, ${value}), ${NOW_ISO}, NULL
    FROM assets WHERE ${where} GROUP BY tenant_id`)
}

export async function archiveStaleDiscovered(db: DB): Promise<{ archived: number; deleted: number }> {
  const stamp = new Date()
  const unseenSince = isoShift(`-${ARCHIVE_DAYS} days`)
  const [archivedRows] = await db.batch([
    db.update(assets).set({ archivedAt: stamp }).where(sql`
          NOT assets.in_my_assets
      AND assets.lifecycle NOT IN ('retired', 'lost', 'disposed')
      AND NOT ${sql.raw(HIDDEN)}
      AND COALESCE(${sql.raw(LAST_SEEN)}, assets.created_at) < ${unseenSince}
      AND assets.updated_at < ${unseenSince}
      AND NOT EXISTS (SELECT 1 FROM source_records r WHERE r.asset_id = assets.asset_id AND r.removed_at IS NULL)
      AND NOT EXISTS (SELECT 1 FROM agents g WHERE g.host_asset_id = assets.asset_id AND g.retired_at IS NULL)`)
      .returning({ assetId: assets.assetId }),
    auditPerTenant(db, 'asset.archive', 'archived', { unseen_days: ARCHIVE_DAYS }, sql`assets.archived_at = ${stamp.toISOString()}`),
  ])
  const archived = archivedRows.length

  let deleted = 0
  for (let i = 0; i < MAX_BATCHES; i++) {
    const keepSince = isoShift(`-${ARCHIVE_KEEP_DAYS} days`)
    const discoveredAndGone = sql`NOT assets.in_my_assets AND ${sql.raw(HIDDEN)} AND assets.archived_at < ${keepSince}`
    const ids = (await db.select({ assetId: assets.assetId }).from(assets).where(discoveredAndGone).limit(BATCH)).map((r) => r.assetId)
    if (ids.length === 0) break
    const guard = and(inJson(assets.assetId, ids), discoveredAndGone)!
    const [, deletedRows] = await db.batch([
      auditPerTenant(db, 'asset.archive_delete', 'deleted', { archived_days: ARCHIVE_KEEP_DAYS }, guard),
      db.delete(assets).where(guard).returning({ assetId: assets.assetId }),
    ])
    deleted += deletedRows.length
    if (ids.length < BATCH) break
  }
  return { archived, deleted }
}
