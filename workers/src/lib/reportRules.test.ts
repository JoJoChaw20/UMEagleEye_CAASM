// lib/reportRules.ts: the situation level, the decisions, late age bands, guide targets and trends of the reports
// (docs/plans/2026-12-31-reports-split-design.md §7, §9, §13).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { GUIDE_TARGETS, ageBand, backlogClearWeeks, decisions, pct, trendOf, verdictLevel } from './reportRules'

test('verdict: critical with any P1 or a most-urgent P2; elevated with a P2 or late fixes; stable otherwise', () => {
  assert.equal(verdictLevel({ p1: 1, p2: 0, mostUrgent: 1, fixesPastSla: 0 }), 'critical')
  assert.equal(verdictLevel({ p1: 0, p2: 2, mostUrgent: 1, fixesPastSla: 0 }), 'critical')
  assert.equal(verdictLevel({ p1: 0, p2: 2, mostUrgent: 0, fixesPastSla: 0 }), 'elevated')
  assert.equal(verdictLevel({ p1: 0, p2: 0, mostUrgent: 0, fixesPastSla: 3 }), 'elevated')
  assert.equal(verdictLevel({ p1: 0, p2: 0, mostUrgent: 0, fixesPastSla: 0 }), 'stable')
})

test('decisions: only those that apply, in order; late fixes from 10 with the weeks to clear', () => {
  const d = decisions({ unassignedThreats: 2, mostUrgentInternet: 1, fixesPastSla: 82, fixedPerWeek: 20, openedPerWeek: 12, notChecked: 14, newDevices: 0, complianceAttention: 3 })
  assert.deepEqual(d.map(x => x.code), ['assign_threats', 'urgent_change', 'late_fixes', 'agent_rollout', 'compliance'])
  assert.deepEqual(d.map(x => x.n), [2, 1, 82, 14, 3])
  assert.equal(d[2]!.weeks, 5)
  assert.equal(d[2]!.growing, false)
  // new fixes arriving faster than they are closed: the weeks alone would promise too much
  const g = decisions({ unassignedThreats: 0, mostUrgentInternet: 0, fixesPastSla: 82, fixedPerWeek: 20, openedPerWeek: 35, notChecked: 0, newDevices: 0, complianceAttention: 0 })
  assert.deepEqual([g[0]!.weeks, g[0]!.growing], [5, true])
  assert.deepEqual(decisions({ unassignedThreats: 0, mostUrgentInternet: 0, fixesPastSla: 9, fixedPerWeek: 0, openedPerWeek: 0, notChecked: 0, newDevices: 0, complianceAttention: 0 }), [])
  assert.deepEqual(decisions({ unassignedThreats: 0, mostUrgentInternet: 0, fixesPastSla: 0, fixedPerWeek: 0, openedPerWeek: 0, notChecked: 0, newDevices: 4, complianceAttention: 0 }).map(x => x.code), ['review_devices'])
})

test('age bands: up to 30, 31 to 90, over 90 days late', () => {
  assert.deepEqual([0, 30, 31, 90, 91].map(ageBand), ['d0_30', 'd0_30', 'd31_90', 'd31_90', 'd90p'])
})

test('trend: which way is better', () => {
  assert.deepEqual(trendOf(49, 46, 'up'), { delta: 3, trend: 'better' })
  assert.deepEqual(trendOf(82, 73, 'down'), { delta: 9, trend: 'worse' })
  assert.deepEqual(trendOf(5, 5, 'down'), { delta: 0, trend: 'same' })
  assert.deepEqual(trendOf(5, null, 'down'), { delta: null, trend: null })
})

test('backlog weeks and percentages', () => {
  assert.equal(backlogClearWeeks(82, 20), 5)
  assert.equal(backlogClearWeeks(82, 0), null)
  assert.deepEqual([pct(71, 100), pct(1, 3), pct(1, 0)], [71, 33, null])
})

test('guide targets are the fixed values the user chose', () => {
  assert.deepEqual(GUIDE_TARGETS, { posture: 80, critical_threats: 0, fixes_past_sla: 0, sla_attainment_pct: 95 })
})
