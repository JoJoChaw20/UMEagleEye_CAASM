/**
 * lib/reportRules.ts: the judgements the three reports make from their figures (docs/plans/2026-12-31-reports-split-design.md
 * §7, §9, §13). PURE: the words are the PDF's (frontend/src/utils/reportText.js); here only codes and numbers.
 */

export type Level = 'critical' | 'elevated' | 'stable'

/** The situation, as the Dashboard: critical with a possible compromise (P1) open or an exploited flaw (P2) on an
 *  internet-facing device (Most urgent); elevated with any P2 or fixes past SLA; stable otherwise. */
export function verdictLevel(f: { p1: number; p2: number; mostUrgent: number; fixesPastSla: number }): Level {
  if (f.p1 > 0 || f.mostUrgent > 0) return 'critical'
  if (f.p2 > 0 || f.fixesPastSla > 0) return 'elevated'
  return 'stable'
}

export type DecisionCode = 'assign_threats' | 'urgent_change' | 'late_fixes' | 'agent_rollout' | 'review_devices' | 'compliance'
export interface Decision { code: DecisionCode; n: number; weeks?: number | null; growing?: boolean }

/** From this many fixes past SLA the Executive asks management to back the team (design §14: the builder's threshold). */
export const LATE_FIXES_DECISION_FROM = 10

/** What the Executive briefing asks of management, in this order, only those that apply. */
export function decisions(f: {
  /** fixedPerWeek, openedPerWeek: fixes (P1 to P3) closed and first seen per week over the last 30 days */
  unassignedThreats: number; mostUrgentInternet: number; fixesPastSla: number; fixedPerWeek: number; openedPerWeek: number
  notChecked: number; newDevices: number; complianceAttention: number
}): Decision[] {
  const out: Decision[] = []
  if (f.unassignedThreats > 0) out.push({ code: 'assign_threats', n: f.unassignedThreats })
  if (f.mostUrgentInternet > 0) out.push({ code: 'urgent_change', n: f.mostUrgentInternet })
  if (f.fixesPastSla >= LATE_FIXES_DECISION_FROM) out.push({
    code: 'late_fixes', n: f.fixesPastSla, weeks: backlogClearWeeks(f.fixesPastSla, f.fixedPerWeek), growing: f.openedPerWeek > f.fixedPerWeek,
  })
  if (f.notChecked > 0) out.push({ code: 'agent_rollout', n: f.notChecked })
  if (f.newDevices > 0) out.push({ code: 'review_devices', n: f.newDevices })
  if (f.complianceAttention > 0) out.push({ code: 'compliance', n: f.complianceAttention })
  return out
}

export const AGE_BANDS = ['d0_30', 'd31_90', 'd90p'] as const
export type AgeBand = typeof AGE_BANDS[number]

/** How late a fix is, by band: up to 30 days, 31 to 90, over 90. */
export function ageBand(daysLate: number): AgeBand {
  return daysLate <= 30 ? 'd0_30' : daysLate <= 90 ? 'd31_90' : 'd90p'
}

/** The Monthly scorecard's guide targets (decided by the user, 31 Dec 2026): fixed, labelled "guide", stored nowhere. */
export const GUIDE_TARGETS = { posture: 80, critical_threats: 0, fixes_past_sla: 0, sla_attainment_pct: 95 } as const

/** Weeks to clear the late fixes at the current pace, rounded up; null when nothing is being fixed. */
export function backlogClearWeeks(pastSla: number, fixedPerWeek: number): number | null {
  return fixedPerWeek > 0 ? Math.ceil(pastSla / fixedPerWeek) : null
}

/** A rounded percentage; null when there is nothing to divide by. */
export function pct(n: number, d: number): number | null {
  return d > 0 ? Math.round((100 * n) / d) : null
}

/** The change against the period before, and whether it is better, for a figure where up or down is better. */
export function trendOf(now: number | null, then: number | null, better: 'up' | 'down'): { delta: number | null; trend: 'better' | 'worse' | 'same' | null } {
  if (now == null || then == null) return { delta: null, trend: null }
  const delta = Math.round((now - then) * 10) / 10
  return { delta, trend: delta === 0 ? 'same' : (delta > 0) === (better === 'up') ? 'better' : 'worse' }
}
