/**
 * The SQL an offline AI triage import writes (scripts/ai-triage.ts), built from the actions lib/aiTriage.ts
 * decided. PURE (strings only), so the statements are tested on the test D1 (aiTriageSql.d1.test.ts).
 *
 * close  audit row (actor "ai-triage (offline, <model>)", no user), then status accepted_risk, the AI note,
 *        details.ai_triage, resolved_at; resolved_by stays empty: no person decided it.
 * mark   details.ai_triage only.
 * Every statement only touches an alert that is still open or in progress.
 */
import { closeNote, type Action } from './aiTriage'

const q = (s: string) => `'${s.replace(/'/g, "''")}'`

export function importStatements(actions: { eventId: string; act: Action }[], tenantId: string, model: string, at: string): string[] {
  const sql: string[] = []
  const actor = q(`ai-triage (offline, ${model})`)
  for (const { eventId, act } of actions) {
    if (act.kind === 'skip') continue
    const triage = q(JSON.stringify(act.triage))
    const where = `event_id = ${q(eventId)} AND status IN ('open', 'in_progress')`
    if (act.kind === 'close') {
      const note = q(closeNote(act.triage))
      sql.push(`INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state, actor_username)
        SELECT NULL, ${q(tenantId)}, 'alert_update', event_id, json_object('status', status, 'assigned_to', assigned_to),
          json_object('status', 'accepted_risk', 'assigned_to', assigned_to, 'note', ${note}), ${actor} FROM events WHERE ${where};`)
      sql.push(`UPDATE events SET status = 'accepted_risk', resolution_note = ${note}, details = json_set(details, '$.ai_triage', json(${triage})),
        resolved_at = ${q(at)}, resolved_by = NULL, updated_at = ${q(at)} WHERE ${where};`)
    } else {
      sql.push(`UPDATE events SET details = json_set(details, '$.ai_triage', json(${triage})), updated_at = ${q(at)} WHERE ${where};`)
    }
  }
  return sql
}
