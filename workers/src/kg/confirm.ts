/**
 * kg/confirm.ts — the Confirm step: the only way an advisory is closed from the chat.
 *
 * The agent only stores a proposal (a token in KV, tied to user, company and advisory). Here
 * the person's click is checked again on the server: whose token it is, role, company. KV has
 * no atomic "take", so the database is the single-winner guard: one atomic batch closes the
 * advisory only while it is still active and writes the audit record only for the call that closed it
 * (barring a close of the same advisory by another request in the same millisecond, which can add a duplicate audit row).
 * Two requests with one token can therefore never both close it, and a closed advisory never
 * lacks its audit record.
 *
 * The same batch checks the latest scan: while an alert for the same problem on that device
 * is still open, nothing is closed and the person is told the problem is still detected
 * (kg/detection.ts). The audit record keeps when the device was last scanned.
 */
import { ACTIVE_ADVISORY_STATUSES } from '../lib/advisoryScope'
import { decide, refusalMessage } from '../lib/actions'
import { parseProposal, proposalKey } from './agent'
import { lastSbomColumn, sameProblemOpen, stillDetectedMessage } from './detection'
import { runBatch, type Q } from './store'
import type { Row } from './extract'
import type { Decode } from '../db/d1Sql'

export interface ConfirmKv {
  get(key: string): Promise<string | null>
  delete(key: string): Promise<void>
}
export interface ConfirmUser { userId: string; role: string; tenantId?: string | null; actions: readonly string[] }

export type ConfirmResult =
  | { ok: true; advisoryId: string; summary: string }
  | { ok: false; status: 403 | 404 | 409 | 500; error: string }

const GONE = 'This confirmation has expired or was already used. Ask again to get a new one.'

/** The target row and the facts the refusal message needs. The port is text: ->> gives a number for a JSON number. */
const TARGET_SQL = `
  SELECT v.advisory_id, v.summary, v.status AS prev_status, e.event_type AS alert_type, CAST(e.details->>'port' AS TEXT) AS port,
         a.hostname, a.ip_address, a.last_scanned, ${lastSbomColumn('a')}
  FROM advisories v
  JOIN events e ON e.event_id = v.event_id
  JOIN assets a ON a.asset_id = e.asset_id
  WHERE v.advisory_id = ?1 AND a.tenant_id = ?2`

/** Is an alert for the advisory's problem still open (company-scoped; at most one row). */
const LIVE_SQL = `
  SELECT 1 AS live FROM events e
  JOIN advisories v ON v.event_id = e.event_id
  JOIN assets a ON a.asset_id = e.asset_id
  JOIN events o ON ${sameProblemOpen('o', 'e')}
  WHERE v.advisory_id = ?1 AND a.tenant_id = ?2
  LIMIT 1`

const FACTS_DECODE: Decode<Row> = { last_scanned: 'date', last_sbom: 'date' }

/**
 * Closes the advisory only while it is active, in this company, and no alert for its problem is still open, and audits it.
 * Returns one row whenever the advisory is in this company: `advisory_id` is set only when this call closed it, and
 * `still_detected` says why it was not. Every statement is bound to `tenantId`.
 *
 * D1 has no data-modifying CTE, so it is a read, then one atomic batch of the UPDATE (guarded again by status, company and the
 * live check, so a race changes nothing) and the audit INSERT, which writes only when this call's own `stamp` is on the
 * resolved row: an advisory this call did not close gets no audit record.
 */
export async function closeAdvisory(q: Q, input: { advisoryId: string; tenantId: string; userId: string }): Promise<Row | undefined> {
  const { advisoryId, tenantId, userId } = input
  const [targetRows, liveRows] = await runBatch(q, [
    { text: TARGET_SQL, params: [advisoryId, tenantId], decode: FACTS_DECODE },
    { text: LIVE_SQL, params: [advisoryId, tenantId] },
  ])
  const target = targetRows?.[0]
  if (!target) return undefined
  const facts = {
    still_detected: (liveRows?.length ?? 0) > 0, hostname: target.hostname, ip_address: target.ip_address,
    last_scanned: target.last_scanned, last_sbom: target.last_sbom, alert_type: target.alert_type, port: target.port,
  }
  const unchanged = { advisory_id: null, summary: null, previous_status: null, audited: 0, ...facts }
  if (facts.still_detected || !(ACTIVE_ADVISORY_STATUSES as readonly string[]).includes(String(target.prev_status))) return unchanged
  const stamp = new Date().toISOString()
  // The advisory's device, read inside the statement so the audit copies what the row holds when it is closed.
  const device = `(SELECT e.asset_id FROM advisories v JOIN events e ON e.event_id = v.event_id WHERE v.advisory_id = ?1)`
  const [closed, audited] = await runBatch(q, [
    { text: `UPDATE advisories SET status = 'resolved', resolved_at = ?4
      WHERE advisory_id = ?1 AND status = ?3 AND status IN (SELECT value FROM json_each(?5))
        AND EXISTS (SELECT 1 FROM events e JOIN assets a ON a.asset_id = e.asset_id WHERE e.event_id = advisories.event_id AND a.tenant_id = ?2)
        AND NOT EXISTS (SELECT 1 FROM events o JOIN events e ON ${sameProblemOpen('o', 'e')} WHERE e.event_id = advisories.event_id)
      RETURNING advisory_id, summary`, params: [advisoryId, tenantId, target.prev_status, stamp, [...ACTIVE_ADVISORY_STATUSES]] },
    { text: `INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
      SELECT ?3, ?2, 'advisory_status_update', ?1, json_object('status', ?4),
             json_object('status', 'resolved', 'via', 'chatbot', 'alert_open', json('false'),
                         'last_scanned', (SELECT last_scanned FROM assets WHERE asset_id = ${device}),
                         'last_sbom', (SELECT max(generated_at) FROM sboms WHERE asset_id = ${device}))
      WHERE EXISTS (SELECT 1 FROM advisories WHERE advisory_id = ?1 AND status = 'resolved' AND resolved_at = ?5)
      RETURNING 1 AS audited`, params: [advisoryId, tenantId, userId, target.prev_status, stamp] },
  ])
  const won = closed?.[0]
  if (!won) return unchanged
  return { advisory_id: won.advisory_id, summary: won.summary, previous_status: target.prev_status, audited: audited?.length ?? 0, ...facts }
}

export async function confirmAdvisory(input: { kv: ConfirmKv; q: Q; user: ConfirmUser; token: string }): Promise<ConfirmResult> {
  const { kv, q, user, token } = input
  const key = proposalKey(token)
  let record
  try { record = parseProposal(await kv.get(key)) } catch { return { ok: false, status: 500, error: 'The confirmation could not be checked. Try again.' } }
  if (!record) return { ok: false, status: 404, error: GONE }
  // Another user's attempt must not burn the owner's token: refuse without deleting it.
  if (record.userId !== user.userId) return { ok: false, status: 403, error: 'This confirmation belongs to another user.' }
  const closing = decide(user, 'advisory.close_via_chat')
  if (!closing.ok) {
    return { ok: false, status: 403, error: refusalMessage(closing.reason, 'advisory.close_via_chat') }
  }
  if (!user.tenantId || user.tenantId !== record.tenantId) {
    return { ok: false, status: 403, error: 'This advisory is not in your company.' }
  }

  let row
  try {
    row = await closeAdvisory(q, { advisoryId: record.advisoryId, tenantId: record.tenantId, userId: user.userId })
  } catch (err) {
    // Nothing is known to have changed: the token stays so the person can press Confirm again.
    console.error('[chatbot] confirm failed:', err instanceof Error ? err.message : err)
    return { ok: false, status: 500, error: 'The advisory could not be updated. Try again.' }
  }
  try { await kv.delete(key) } catch (err) { console.error('[chatbot] confirm token cleanup failed:', err instanceof Error ? err.message : err) }
  if (row && !row.advisory_id && row.still_detected) return { ok: false, status: 409, error: stillDetectedMessage(row) }
  if (!row?.advisory_id) return { ok: false, status: 409, error: 'This advisory was already resolved or is no longer available. Nothing was changed.' }
  return { ok: true, advisoryId: String(row.advisory_id), summary: String(row.summary ?? '') }
}
