// Archive (lib/assetLifecycle.ts, plan D9), nightly: Discovered devices nothing saw for ARCHIVE_DAYS are
// archived (hidden from the lists and counts until a sensor sees them again), and devices archived
// ARCHIVE_KEEP_DAYS ago and still unseen are deleted. Never touched: My Assets, retired / lost / disposed
// assets (Retired but active watches those), a device a connected tool or spreadsheet lists, a computer
// an agent runs on, and a device a person changed in the last ARCHIVE_DAYS (Restore sets that).
// One audit row per tenant for each run that archived or deleted something.
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { ARCHIVE_DAYS, ARCHIVE_KEEP_DAYS } from '../lib/assetLifecycle'

const BATCH = 500
const MAX_BATCHES = 20
const LAST_SEEN = `GREATEST(a.last_scanned, a.inventory_collected_at)`
const HIDDEN = `(a.archived_at IS NOT NULL AND COALESCE(${LAST_SEEN}, '-infinity'::timestamptz) <= a.archived_at)`

export async function archiveStaleDiscovered(db: DB): Promise<{ archived: number; deleted: number }> {
  const archivedRes = await db.execute(sql`
    WITH done AS (
      UPDATE assets a SET archived_at = now()
      WHERE NOT a.in_my_assets
        AND a.lifecycle NOT IN ('retired', 'lost', 'disposed')
        AND NOT ${sql.raw(HIDDEN)}
        AND COALESCE(${sql.raw(LAST_SEEN)}, a.created_at) < now() - make_interval(days => ${ARCHIVE_DAYS})
        AND a.updated_at < now() - make_interval(days => ${ARCHIVE_DAYS})
        AND NOT EXISTS (SELECT 1 FROM source_records r WHERE r.asset_id = a.asset_id AND r.removed_at IS NULL)
        AND NOT EXISTS (SELECT 1 FROM agents g WHERE g.host_asset_id = a.asset_id AND g.retired_at IS NULL)
      RETURNING a.tenant_id
    ),
    log AS (
      INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, new_state)
      SELECT NULL, tenant_id, 'asset.archive', count(*)::text || ' assets', jsonb_build_object('archived', count(*), 'unseen_days', ${ARCHIVE_DAYS}::int)
      FROM done GROUP BY tenant_id
      RETURNING 1
    )
    SELECT count(*)::int AS n FROM done`)
  const archived = Number((archivedRes.rows[0] as { n?: number } | undefined)?.n ?? 0)

  let deleted = 0
  for (let i = 0; i < MAX_BATCHES; i++) {
    const res = await db.execute(sql`
      WITH gone AS (
        DELETE FROM assets WHERE asset_id IN (
          SELECT a.asset_id FROM assets a
          WHERE NOT a.in_my_assets AND ${sql.raw(HIDDEN)}
            AND a.archived_at < now() - make_interval(days => ${ARCHIVE_KEEP_DAYS})
          LIMIT ${BATCH})
        RETURNING tenant_id
      ),
      log AS (
        INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, new_state)
        SELECT NULL, tenant_id, 'asset.archive_delete', count(*)::text || ' assets', jsonb_build_object('deleted', count(*), 'archived_days', ${ARCHIVE_KEEP_DAYS}::int)
        FROM gone GROUP BY tenant_id
        RETURNING 1
      )
      SELECT count(*)::int AS n FROM gone`)
    const n = Number((res.rows[0] as { n?: number } | undefined)?.n ?? 0)
    deleted += n
    if (n < BATCH) break
  }
  return { archived, deleted }
}
