/**
 * playbooks/stats.ts: how well each verification playbook (fix check) worked, over the last 30 or 90 days, from the
 * runs' recorded outcomes (Plan A). Per tenant; the platform superadmin (tenantId null) gets totals across
 * organisations, with no organisation named (COUNTS_ONLY_RULE). Every built-in playbook is listed, zeros included.
 */
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { getDb } from '../db/client'
import type { Env } from '../types'
import { isoShift, rows } from '../db/d1Sql'
import { BUILTIN_PLAYBOOKS } from './builtins'
import { decide, refusalMessage } from '../lib/actions'

export const STATS_DAYS = [30, 90] as const
export type StatsDays = (typeof STATS_DAYS)[number]

export interface PlaybookStat {
  playbook_id: string; playbook_name: string
  /** fix checks started in the window */
  runs: number
  /** the problem was gone and the advisory closed */
  closed: number
  /** the problem was still there: the fix did not work */
  still_detected: number
  /** closed, then the problem was found again within 90 days */
  came_back: number
  /** started by the learning sweep, not a person */
  auto_started: number
  /** median days from start to close, of the closed ones */
  median_days_to_close: number | null
}

function median(xs: number[]): number | null {
  if (!xs.length) return null
  const s = [...xs].sort((a, b) => a - b)
  const m = s.length >> 1
  return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2
}

export async function playbookStats(db: DB, scope: { tenantId: string | null }, days: StatsDays): Promise<PlaybookStat[]> {
  const r = await rows<{ playbook_id: string; outcome: string | null; auto_started: number; resurfaced: number; hours: number | null }>(db, sql`
    SELECT playbook_id, outcome, auto_started, resurfaced_at IS NOT NULL AS resurfaced,
           CASE WHEN outcome = 'closed' AND completed_at IS NOT NULL THEN (julianday(completed_at) - julianday(started_at)) * 24 END AS hours
    FROM playbook_runs
    WHERE target_type = 'advisory' AND started_at >= ${isoShift(`-${days} days`)}
      ${scope.tenantId ? sql`AND tenant_id = ${scope.tenantId}` : sql``}`)
  return BUILTIN_PLAYBOOKS.map((p) => {
    const mine = r.filter((x) => x.playbook_id === p.id)
    const closedHours = mine.filter((x) => x.outcome === 'closed' && x.hours != null).map((x) => Number(x.hours) / 24)
    const med = median(closedHours)
    return {
      playbook_id: p.id, playbook_name: p.name, runs: mine.length,
      closed: mine.filter((x) => x.outcome === 'closed').length,
      still_detected: mine.filter((x) => x.outcome === 'still_detected').length,
      came_back: mine.filter((x) => Number(x.resurfaced) === 1).length,
      auto_started: mine.filter((x) => Number(x.auto_started) === 1).length,
      median_days_to_close: med == null ? null : Math.round(med * 10) / 10,
    }
  })
}

type ResultsUser = { role: string; tenantId?: string | null; actions: readonly string[] }

/** The chat's get_playbook_results (kg/agent.ts): the caller's own organisation, or totals for the Platform Superadmin.
 *  Anyone else needs advisory.view, as the Advisories page where these results live. */
export async function loadPlaybookResults(db: DB, user: ResultsUser, days: StatsDays): Promise<unknown> {
  const all = user.role === 'superadmin'
  if (!all && !user.tenantId) return { error: 'No organisation.' }
  if (!all) {
    const d = decide(user, 'advisory.view')
    if (!d.ok) return { error: refusalMessage(d.reason, 'advisory.view') }
  }
  const playbooks = await playbookStats(db, { tenantId: all ? null : user.tenantId! }, days)
  return {
    days, scope: all ? 'all organisations (totals only)' : 'this organisation', playbooks,
    where: 'Advisories › How the fix checks are doing',
    meaning: 'closed = fixed first time; still_detected = the fix did not work; came_back = closed, then found again within 90 days; auto_started = started after a scan no longer found the problem (a person still approved closing).',
  }
}

/** The route's runner (routes/chatbot.ts), with an error fallback so the chat answers without it. */
export function playbookResultsRunner(env: Env, user: ResultsUser) {
  return async (days: StatsDays) => {
    try {
      return await loadPlaybookResults(getDb(env), user, days)
    } catch (err) {
      console.error('[kg-fix-checks] failed:', err instanceof Error ? err.message : err)
      return { error: 'The fix check results could not be read; answer without them.' }
    }
  }
}
