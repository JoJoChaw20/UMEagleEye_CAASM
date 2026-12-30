// services/postureScore.ts combinePosture: the declared formula (docs/plans/2026-12-30-posture-score-v2.md), by hand.
import test from 'node:test'
import assert from 'node:assert/strict'
import { combinePosture, type PostureInputs } from './postureScore'

const base: PostureInputs = { risk: 0, riskOverdue: 0, actNow: 0, inService: 10, assessed: 10, seen7d: 10, typed: 10, reviewed: 10, agentsDeployed: 2, agentsOnline: 2 }

test('nothing open and full coverage scores 100', () => {
  const p = combinePosture(base)
  assert.deepEqual([p.score, p.exposure, p.on_time, p.coverage, p.version], [100, 100, 100, 100, 2])
})

test('exposure falls with risk per 100 devices: e^(-D/20)', () => {
  // risk 2 over 10 devices: D = 20 -> 100 x e^-1 = 37
  const p = combinePosture({ ...base, risk: 2 })
  assert.deepEqual([p.risk_per_100_devices, p.exposure], [20, 37])
  // 0.5 x 37 + 0.25 x 100 + 0.25 x 100 = 68.5 -> 69
  assert.equal(p.score, 69)
  // the same risk over ten times the devices hurts far less: no cap, normalised per device
  assert.equal(combinePosture({ ...base, risk: 2, inService: 100, assessed: 100, seen7d: 100, typed: 100, reviewed: 100 }).exposure, 90)
})

test('on time is the share of risk inside its target', () => {
  assert.equal(combinePosture({ ...base, risk: 4, riskOverdue: 1 }).on_time, 75)
  assert.equal(combinePosture({ ...base, risk: 4, riskOverdue: 4 }).on_time, 0)
})

test('coverage averages the parts that apply; no agent leaves its part out', () => {
  // agents 1 of 2, typed 5 of 10, seen 10 of 10, reviewed 10 of 10 -> (0.5 + 0.5 + 1 + 1) / 4 = 75
  assert.equal(combinePosture({ ...base, agentsOnline: 1, typed: 5 }).coverage, 75)
  // devices not yet reviewed lower coverage: 4 of 10 reviewed -> (1 + 1 + 1 + 0.4) / 4 = 85
  assert.equal(combinePosture({ ...base, reviewed: 4 }).coverage, 85)
  const noAgents = combinePosture({ ...base, agentsDeployed: 0, agentsOnline: 0, typed: 5 })
  assert.equal(noAgents.coverage, 83)   // (0.5 + 1 + 1) / 3
  assert.equal(noAgents.coverage_parts.agents, null)
})

test('no device in service: 100, coverage left out', () => {
  const p = combinePosture({ ...base, inService: 0, assessed: 0, seen7d: 0, typed: 0, reviewed: 0, agentsDeployed: 0, agentsOnline: 0 })
  assert.deepEqual([p.score, p.coverage], [100, null])
  // agents deployed (even offline) with no device in service still measure nothing
  const agentsOnly = combinePosture({ ...base, inService: 0, assessed: 0, seen7d: 0, typed: 0, reviewed: 0, agentsDeployed: 2, agentsOnline: 0 })
  assert.deepEqual([agentsOnly.score, agentsOnly.coverage], [100, null])
})

test('devices never seen still count against: risk over at least one device', () => {
  const p = combinePosture({ ...base, risk: 1, assessed: 0 })
  assert.deepEqual([p.risk_per_100_devices, p.exposure], [100, 1])
})

test('act now passes through and never changes the score', () => {
  assert.equal(combinePosture({ ...base, actNow: 3 }).act_now, 3)
  assert.equal(combinePosture({ ...base, actNow: 3 }).score, 100)
})
