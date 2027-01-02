/**
 * kg/priorityFacts.ts - an alert's priority as the Alerts page ranks it (docs/superpowers/specs/
 * 2027-01-02-knowledge-grows-with-data-design.md), for the alert and advisory nodes of the knowledge graph.
 * One source of truth: the pure rules of lib/alertRank.ts (lib/priority.ts holds the same rules as SQL; a test in
 * lib/priority.d1.test.ts checks the two agree). PURE: no database, no clock.
 */
import {
  PRIORITY_LABEL, TIER_LABEL, dueOf, priorityReasons, rankScore, slaKeyOf, slaPolicy, tierOf, type RankInput, type Severity,
} from '../lib/alertRank'

type Row = Record<string, any>

export interface PriorityFacts {
  priority: 'P1' | 'P2' | 'P3' | 'P4'
  tier: 'Compromise' | 'Exploited' | 'Fix' | 'Review'
  priorityScore: number
  due: string | null
  why: string[]
}

/**
 * The priority facts of an alert row: event_type, severity, details, composite_risk_score (decimal string or null),
 * internet_facing (assets.is_internet_facing, as lib/priority.ts), criticality_score, clock_start (reopened or first
 * seen) and sla_policy (the tenant's). due is the fix-time deadline while the work is open, else null.
 */
export function priorityFacts(r: Row, open: boolean): PriorityFacts {
  const internetFacing = r.internet_facing === true
  const input: RankInput = {
    type: String(r.event_type ?? ''),
    severity: String(r.severity ?? 'low') as Severity,
    details: (r.details && typeof r.details === 'object' ? r.details : {}) as Record<string, unknown>,
    compositeRiskScore: r.composite_risk_score == null || r.composite_risk_score === '' ? null : Number(r.composite_risk_score),
    internetFacing,
    criticality: r.criticality_score == null ? 5 : Number(r.criticality_score),
  }
  const tier = tierOf(input)
  const start = r.clock_start instanceof Date && !Number.isNaN(r.clock_start.getTime()) ? r.clock_start : null
  const hours = slaPolicy(r.sla_policy)[slaKeyOf(tier, input.severity, internetFacing)]
  return {
    priority: PRIORITY_LABEL[tier] as PriorityFacts['priority'],
    tier: TIER_LABEL[tier] as PriorityFacts['tier'],
    priorityScore: rankScore(input),
    // the clock argument is the start itself: only the deadline is kept, not its on-track status
    due: open && start ? dueOf(start, hours, start).dueAt.toISOString() : null,
    why: priorityReasons(input),
  }
}

/** The facts as one sentence for a node's body. */
export function priorityLine(f: PriorityFacts): string {
  return `Priority ${f.priority} (${f.tier}), score ${f.priorityScore} of 100${f.due ? `, due ${f.due}` : ''}. Why: ${f.why.join('; ')}.`
}
