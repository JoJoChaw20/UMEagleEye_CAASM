import { sql } from 'drizzle-orm'
import type { getDb } from '../db/client'
import { pruneUnusedPublicAddresses } from './publicAddresses'
import { MERGE_UNDO_DAYS } from '../lib/mergeUndo'
import { RETIRED_SOURCES, freshSql } from './threatIntel'

type DB = ReturnType<typeof getDb>
const RETIRED = sql.join(RETIRED_SOURCES.map((s) => sql`${s}`), sql`, `)

// Retention windows. Deletes are batched so one run never holds a long lock or exceeds
// the free-tier request budget; anything left over is picked up by the next daily run.
const CTI_MAX_AGE_DAYS = 90
const EVENT_MAX_AGE_DAYS = 365
const SCAN_MAX_AGE_DAYS = 180     // Discovery records and finished jobs (scan_results)
const HISTORY_MAX_AGE_DAYS = 365  // ended addresses and identifiers not reported again (asset history)
const BATCH_SIZE = 5000
const MAX_BATCHES = 6   // per table, per run

/**
 * Delete the feed indicators that can no longer raise an alert, unless an alert references them:
 *   - expired: an IP, domain or URL no feed has listed within its window (threatIntel.ts FEED_FRESH_DAYS:
 *     30 days for an IP, 90 for a domain or URL), deleted that day; the feed brings it back if it lists it
 *     again (user, 28 Nov 2026: they were kept 90 days only for lookups);
 *   - on a warninglist (a value flagged after it was stored: the feeds no longer store such values);
 *   - not re-seen within CTI_MAX_AGE_DAYS (hashes; KEV's CVEs are re-seen every night);
 *   - of a retired feed (RETIRED_SOURCES).
 * Attributes of a threat-intel event (ti_event_id set) are never purged: people wrote them, or MyCERT
 * published them (its reference-only values are part of the advisory), and they go only with their event.
 */
export async function purgeStaleCti(db: DB): Promise<number> {
  const res = await db.execute(sql`
    DELETE FROM cti_indicators
    WHERE indicator_id IN (
      SELECT c.indicator_id FROM cti_indicators c
      WHERE c.ti_event_id IS NULL
        AND (c.last_seen < now() - make_interval(days => ${CTI_MAX_AGE_DAYS}) OR c.source IN (${RETIRED})
             OR c.warning IS NOT NULL OR NOT ${freshSql('c')})
        AND NOT EXISTS (SELECT 1 FROM event_cti_indicators e WHERE e.indicator_id = c.indicator_id)
      LIMIT ${BATCH_SIZE}
    )
    RETURNING 1
  `)
  return res.rows.length
}

/** Delete closed events (resolved / false positive) older than EVENT_MAX_AGE_DAYS. Open ones are never touched. */
async function purgeClosedEvents(db: DB): Promise<number> {
  const res = await db.execute(sql`
    DELETE FROM events
    WHERE event_id IN (
      SELECT event_id FROM events
      WHERE status IN ('resolved', 'false_positive')
        AND updated_at < now() - make_interval(days => ${EVENT_MAX_AGE_DAYS})
      LIMIT ${BATCH_SIZE}
    )
    RETURNING 1
  `)
  return res.rows.length
}

/** Delete CVE findings fixed more than EVENT_MAX_AGE_DAYS ago (an open package alert keeps its
 *  present ones; a deleted alert takes its findings with it). */
async function purgeFixedFindings(db: DB): Promise<number> {
  const res = await db.execute(sql`
    DELETE FROM cve_findings
    WHERE finding_id IN (
      SELECT finding_id FROM cve_findings
      WHERE fixed_at < now() - make_interval(days => ${EVENT_MAX_AGE_DAYS})
      LIMIT ${BATCH_SIZE}
    )
    RETURNING 1
  `)
  return res.rows.length
}

/** Delete finished scan records (Discovery log, SBOM and inventory jobs) older than
 *  SCAN_MAX_AGE_DAYS. They were kept forever: each passive upload rewrites its hour's record, so
 *  the table grew without bound. Waiting and running jobs are never touched. */
async function purgeOldScans(db: DB): Promise<number> {
  const res = await db.execute(sql`
    DELETE FROM scan_results
    WHERE scan_id IN (
      SELECT scan_id FROM scan_results
      WHERE status NOT IN ('pending', 'running')
        AND started_at < now() - make_interval(days => ${SCAN_MAX_AGE_DAYS})
      LIMIT ${BATCH_SIZE}
    )
    RETURNING 1
  `)
  return res.rows.length
}

/** Delete an asset's address history rows that ended more than HISTORY_MAX_AGE_DAYS ago. Current
 *  addresses are never touched; the history only explains where a device was. */
async function purgeOldAddresses(db: DB): Promise<number> {
  const res = await db.execute(sql`
    DELETE FROM asset_addresses
    WHERE address_id IN (
      SELECT address_id FROM asset_addresses
      WHERE ended_at IS NOT NULL AND ended_at < now() - make_interval(days => ${HISTORY_MAX_AGE_DAYS})
      LIMIT ${BATCH_SIZE}
    )
    RETURNING 1
  `)
  return res.rows.length
}

/** Delete machine identifiers (an old MAC, a previous OS installation) no agent has reported for
 *  HISTORY_MAX_AGE_DAYS. An asset keeps at least its newest identifier of each kind, so an agent that
 *  stopped reporting can still be recognised when it comes back. */
async function purgeOldIdentifiers(db: DB): Promise<number> {
  const res = await db.execute(sql`
    DELETE FROM asset_identifiers
    WHERE identifier_id IN (
      SELECT i.identifier_id FROM asset_identifiers i
      WHERE i.last_seen < now() - make_interval(days => ${HISTORY_MAX_AGE_DAYS})
        AND EXISTS (SELECT 1 FROM asset_identifiers n WHERE n.asset_id = i.asset_id AND n.kind = i.kind AND n.last_seen > i.last_seen)
      LIMIT ${BATCH_SIZE}
    )
    RETURNING 1
  `)
  return res.rows.length
}

/** Delete merge journals past MERGE_UNDO_DAYS (lib/mergeUndo.ts): the merge can no longer be undone; the
 *  audit log keeps who merged what. */
async function purgeOldMerges(db: DB): Promise<number> {
  const res = await db.execute(sql`
    DELETE FROM asset_merges WHERE merge_id IN (
      SELECT merge_id FROM asset_merges WHERE merged_at < now() - make_interval(days => ${MERGE_UNDO_DAYS}) LIMIT ${BATCH_SIZE}
    )
    RETURNING 1
  `)
  return res.rows.length
}

/** Delete drift history (asset_drift) older than HISTORY_MAX_AGE_DAYS, like the address history. */
async function purgeOldDrift(db: DB): Promise<number> {
  const res = await db.execute(sql`
    DELETE FROM asset_drift WHERE drift_id IN (
      SELECT drift_id FROM asset_drift WHERE at < now() - make_interval(days => ${HISTORY_MAX_AGE_DAYS}) LIMIT ${BATCH_SIZE}
    )
    RETURNING 1
  `)
  return res.rows.length
}

/** Run a batched purge until a batch comes back short or MAX_BATCHES is reached. */
export async function drain(purge: (db: DB) => Promise<number>, db: DB): Promise<number> {
  let total = 0
  for (let i = 0; i < MAX_BATCHES; i++) {
    const n = await purge(db)
    total += n
    if (n < BATCH_SIZE) break
  }
  return total
}

export async function purgeOldData(db: DB): Promise<{ cti: number; events: number; scans: number; findings: number; publicAddresses: number; addresses: number; identifiers: number; merges: number; drift: number }> {
  const cti = await drain(purgeStaleCti, db)
  const events = await drain(purgeClosedEvents, db)
  const scans = await drain(purgeOldScans, db)
  const findings = await drain(purgeFixedFindings, db)
  const publicAddresses = await pruneUnusedPublicAddresses(db)
  const addresses = await drain(purgeOldAddresses, db)
  const identifiers = await drain(purgeOldIdentifiers, db)
  const merges = await drain(purgeOldMerges, db)
  const drift = await drain(purgeOldDrift, db)
  return { cti, events, scans, findings, publicAddresses, addresses, identifiers, merges, drift }
}
