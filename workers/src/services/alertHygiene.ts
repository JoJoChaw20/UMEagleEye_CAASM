import { sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NEW_ID, NOW_ISO, isoShift, jsonList, rawStatement, rows } from '../db/d1Sql'
import { auditLogs } from '../db/schema.d1'
import { resolveAdvisoriesOfClosedEvents } from '../lib/advisoryScope'

// Closes alerts whose reason is gone but that no scan or audit would ever close on its
// own. Runs nightly (cron posture-snapshot), with the manual drift audit (tenant-scoped),
// and for new-device alerts right after an asset is reviewed (assets PATCH).

// A device first found by a scan and not seen again for this long was transient
// (a visitor's phone, a one-off scan of another network).
export const NEW_DEVICE_UNSEEN_DAYS = 14
// The note on an alert closed because its device was not seen: closed unreviewed. The
// dashboard labels these "Closed – not reviewed" (events ?closed=unreviewed), and the
// drift audit uses the same note for its alerts on such devices.
export const UNSEEN_NOTE = `Auto-resolved: the device has not been seen for ${NEW_DEVICE_UNSEEN_DAYS} days`

interface Scope { tenantId?: string | null; assetIds?: string[] }

// D1 has no data-modifying CTE. Each step that logs what it did is one db.batch (atomic): the UPDATE ... RETURNING, then an
// INSERT ... SELECT of the audit rows for exactly the alerts that UPDATE closed (found by the stamp it wrote and the note it
// set), so an alert is closed and logged together or not at all. The stamp is one JS time for the whole run, as now() was
// one time for the whole Postgres statement.
const NOTE_PREFIX = 'Auto-resolved: '
const withoutPrefix = sql`CASE WHEN substr(e.resolution_note, 1, ${NOTE_PREFIX.length}) = ${NOTE_PREFIX} THEN substr(e.resolution_note, ${NOTE_PREFIX.length + 1}) ELSE e.resolution_note END`

function scopeSql(s: Scope) {
  const parts = [sql`true`]
  if (s.tenantId) parts.push(sql`a.tenant_id = ${s.tenantId}`)
  if (s.assetIds) parts.push(s.assetIds.length ? sql`a.asset_id IN ${jsonList(s.assetIds)}` : sql`false`)
  return sql.join(parts, sql` AND `)
}

/** What hygiene did on its own goes in the alert's activity (user_id NULL = system). */
function alertAutoLog(db: DB, previous: SQL, next: SQL, where: SQL) {
  return db.insert(auditLogs).select(sql`
    SELECT ${NEW_ID}, NULL, a.tenant_id, 'alert_auto', e.event_id, ${previous}, ${next}, ${NOW_ISO}, NULL
    FROM events e JOIN assets a ON a.asset_id = e.asset_id WHERE ${where}`)
}

/** Runs the UPDATE (a RETURNING statement) and its audit insert in one batch; returns how many alerts the UPDATE changed. */
async function updateAndLog(db: DB, update: SQL, log: ReturnType<typeof alertAutoLog>): Promise<number> {
  const [changed] = await db.batch([rawStatement(db, update), log] as unknown as Parameters<typeof db.batch>[0])
  return ((changed as unknown as { results?: unknown[] }).results ?? []).length
}

/** CVE alerts on an asset that has no SBOM: the SBOM was deleted, or the alerts came from
 *  the retired pipeline (before agent 2.1.0, which never wrote package_type). With no SBOM
 *  no scan can ever confirm or clear them. The asset's next SBOM raises current ones again. */
export async function closeOrphanCveAlerts(db: DB, s: Scope = {}): Promise<number> {
  const stamp = new Date().toISOString()
  const res = await rows(db, sql`
    UPDATE events AS e SET status = 'resolved', resolved_at = ${stamp}, updated_at = ${stamp},
      resolution_note = CASE WHEN json_type(e.details, '$.package_type') IS NOT NULL
        THEN 'Auto-resolved: the asset has no SBOM any more, so this CVE can no longer be checked'
        ELSE 'Auto-resolved: raised by the retired SBOM pipeline (before agent 2.1.0); the asset has no current SBOM' END
    FROM assets a
    WHERE a.asset_id = e.asset_id AND ${scopeSql(s)}
      AND e.event_type = 'cve_detected' AND e.status IN ('open', 'in_progress')
      AND NOT EXISTS (SELECT 1 FROM sboms sb WHERE sb.asset_id = e.asset_id)
    RETURNING 1 AS n
  `)
  return res.length
}

/** Open new-device alerts whose device has been dealt with: added to My Assets, given an
 *  owner, running an EagleEye agent (it reports its own inventory, so it is known), or not
 *  seen for NEW_DEVICE_UNSEEN_DAYS. Alerts someone is working on (in_progress) are left alone. */
export async function closeReviewedNewDevices(db: DB, s: Scope = {}): Promise<number> {
  const stamp = new Date().toISOString()
  const update = sql`
    UPDATE events AS e SET status = 'resolved', resolved_at = ${stamp}, updated_at = ${stamp},
      resolution_note = CASE
        WHEN a.in_my_assets THEN 'Auto-resolved: the device was added to My Assets'
        WHEN NULLIF(trim(a.owner), '') IS NOT NULL THEN 'Auto-resolved: the device was given an owner'
        WHEN EXISTS (SELECT 1 FROM agents g WHERE g.host_asset_id = a.asset_id)
          THEN 'Auto-resolved: this computer runs an EagleEye agent'
        ELSE ${UNSEEN_NOTE} END
    FROM assets a
    WHERE a.asset_id = e.asset_id AND ${scopeSql(s)}
      AND e.event_type = 'new_device' AND e.status = 'open'
      AND (a.in_my_assets OR NULLIF(trim(a.owner), '') IS NOT NULL
           OR EXISTS (SELECT 1 FROM agents g WHERE g.host_asset_id = a.asset_id)
           OR COALESCE(a.last_scanned, a.created_at) < ${isoShift(`-${NEW_DEVICE_UNSEEN_DAYS} days`)})
    RETURNING 1 AS n`
  const closed = sql`e.event_type = 'new_device' AND e.status = 'resolved' AND e.resolved_at = ${stamp} AND e.resolution_note GLOB 'Auto-resolved: *' AND ${scopeSql(s)}`
  return updateAndLog(db, update, alertAutoLog(db, sql`json_object('status', 'open')`,
    sql`json_object('status', 'resolved', 'note', ${withoutPrefix})`, closed))
}

/** Open alerts of assets marked retired, lost or disposed (lib/assetLifecycle.ts): the asset left the
 *  counts, so its alerts close with it, except "Retired but active", which is about exactly that. An
 *  alert a scan raises again later (the device is still online) is a real one. */
export async function closeOutOfServiceAlerts(db: DB, s: Scope = {}): Promise<number> {
  const stamp = new Date().toISOString()
  const update = sql`
    UPDATE events AS e SET status = 'resolved', resolved_at = ${stamp}, updated_at = ${stamp},
      resolution_note = 'Auto-resolved: the asset was marked ' || a.lifecycle
    FROM assets a
    WHERE a.asset_id = e.asset_id AND ${scopeSql(s)}
      AND a.lifecycle IN ('retired', 'lost', 'disposed')
      AND e.status IN ('open', 'in_progress') AND e.event_type <> 'retired_active'
    RETURNING 1 AS n`
  const closed = sql`e.status = 'resolved' AND e.resolved_at = ${stamp} AND e.resolution_note GLOB 'Auto-resolved: the asset was marked *' AND ${scopeSql(s)}`
  const n = await updateAndLog(db, update, alertAutoLog(db, sql`json_object('status', 'open')`,
    sql`json_object('status', 'resolved', 'note', ${withoutPrefix})`, closed))
  if (n > 0) await resolveAdvisoriesOfClosedEvents(db, { tenantId: s.tenantId }).catch(() => {})
  return n
}

/** New-device alerts closed unreviewed because the device was not seen (UNSEEN_NOTE) are
 *  reopened when it is seen again and still nobody has dealt with it (not in My Assets,
 *  no owner, no agent): nobody ever looked at it, so its return needs a look. Called by
 *  scan ingest for the assets it just saw. Logged in the alert's activity as system. */
export async function reopenReturnedNewDevices(db: DB, assetIds: string[]): Promise<number> {
  if (assetIds.length === 0) return 0
  const stamp = new Date().toISOString()
  const REOPENED = 'Reopened: the device was seen again after it was closed unreviewed'
  // reopening is an UPDATE OF status, so the events_reopen trigger stamps reopened_at and counts it (re-read, not RETURNING)
  const update = sql`
    UPDATE events AS e SET status = 'open', resolved_at = NULL, resolved_by = NULL, updated_at = ${stamp},
      last_seen = ${stamp}, occurrences = e.occurrences + 1, resolution_note = ${REOPENED}
    FROM assets a
    WHERE a.asset_id = e.asset_id AND a.asset_id IN ${jsonList(assetIds)}
      AND e.event_type = 'new_device' AND e.status = 'resolved' AND e.resolution_note = ${UNSEEN_NOTE}
      AND a.last_scanned > e.resolved_at
      AND NOT a.in_my_assets AND NULLIF(trim(a.owner), '') IS NULL
      AND NOT EXISTS (SELECT 1 FROM agents g WHERE g.host_asset_id = a.asset_id)
    RETURNING 1 AS n`
  const reopened = sql`e.event_type = 'new_device' AND e.status = 'open' AND e.updated_at = ${stamp} AND e.resolution_note = ${REOPENED} AND a.asset_id IN ${jsonList(assetIds)}`
  return updateAndLog(db, update, alertAutoLog(db, sql`json_object('status', 'resolved')`,
    sql`json_object('status', 'open', 'note', 'the device was seen again after it was closed unreviewed')`, reopened))
}

export async function runAlertHygiene(db: DB, s: Scope = {}): Promise<{ cve: number; newDevices: number; outOfService: number; advisories: number }> {
  const cve = await closeOrphanCveAlerts(db, s)
  const newDevices = await closeReviewedNewDevices(db, s)
  const outOfService = await closeOutOfServiceAlerts(db, s)
  // Also catches every other path that closes alerts in SQL (retention, drift, SBOM).
  const advisories = s.assetIds ? 0 : await resolveAdvisoriesOfClosedEvents(db, { tenantId: s.tenantId })
  return { cve, newDevices, outOfService, advisories }
}
