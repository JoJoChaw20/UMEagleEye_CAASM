import test from 'node:test'
import assert from 'node:assert/strict'
import { gate, leaks, overlapAt, type ProbeReport } from './probeMath'

test('overlapAt counts the shared keys of the two top-k lists', () => {
  assert.equal(overlapAt(['a', 'b', 'c', 'd'], ['a', 'b', 'c', 'd'], 4), 1)
  assert.equal(overlapAt(['a', 'b', 'c', 'd'], ['c', 'd', 'x', 'y'], 4), 0.5)
  assert.equal(overlapAt(['a', 'b', 'c', 'd'], ['x', 'y'], 4), 0)
})

test('overlapAt looks only at the first k of each list, ignores order and duplicates', () => {
  assert.equal(overlapAt(['a', 'b', 'c'], ['b', 'a', 'z'], 2), 1)
  assert.equal(overlapAt(['a', 'b', 'c'], ['c', 'c', 'c'], 2), 0)
  assert.equal(overlapAt(['a', 'a', 'b'], ['a', 'b'], 3), 1)
})

test('overlapAt: two empty lists agree; one empty list does not; a shorter list divides by the longer', () => {
  assert.equal(overlapAt([], [], 12), 1)
  assert.equal(overlapAt(['a'], [], 12), 0)
  assert.equal(overlapAt([], ['a'], 12), 0)
  assert.equal(overlapAt(['a', 'b'], ['a'], 12), 0.5)
})

test('leaks counts the keys the caller may not see', () => {
  const allowed = (k: string) => k.startsWith('ok:')
  assert.equal(leaks(['ok:1', 'ok:2'], allowed), 0)
  assert.equal(leaks(['ok:1', 'no:1', 'no:2'], allowed), 2)
  assert.equal(leaks([], allowed), 0)
  assert.equal(leaks(['no:1', 'no:1'], allowed), 2, 'a repeated hit is shown twice, so it leaks twice')
})

const passing = (): ProbeReport => ({
  leaks: 0,
  parity: { differing: 0, accepted: 0 },
  semantic: { selfHit: { hit: 30, total: 30 }, overlap40: [1, 0.97, 0.95] },
  keyword: { overlap40: [0.9, 0.8, 1] },
  fused: { overlap12: [0.85, 0.8, 0.9], fixture: [{ id: 'q1', overlap12: 0.5 }, { id: 'q2', overlap12: 1 }] },
})

test('gate passes a report that meets every proposed gate (boundaries included)', () => {
  assert.deepEqual([gate(passing()).pass, gate(passing()).failures], [true, []])
})

test('gate: parity not run is not a failure of the probe; a difference the ledger accepts passes', () => {
  assert.equal(gate({ ...passing(), parity: null }).pass, true)
  assert.equal(gate({ ...passing(), parity: { differing: 3, accepted: 3 } }).pass, true)
})

test('gate fails a report that breaks each gate, and names every failure', () => {
  const bad: ProbeReport = {
    leaks: 1,
    parity: { differing: 4, accepted: 1 },
    semantic: { selfHit: { hit: 29, total: 30 }, overlap40: [0.9, 0.9] },
    keyword: { overlap40: [0.7, 0.8] },
    fused: { overlap12: [0.7, 0.8], fixture: [{ id: 'q1', overlap12: 0.4 }, { id: 'q2', overlap12: 0.3, explanation: 'bm25 ranks short titles first' }] },
  }
  const g = gate(bad)
  assert.equal(g.pass, false)
  assert.equal(g.failures.length, 7)
  for (const word of ['leak', 'parity', 'self-hit', 'semantic', 'keyword', 'fused', 'q1']) assert.ok(g.failures.some(f => f.includes(word)), word)
  assert.ok(!g.failures.some(f => f.includes('q2')), 'a written explanation clears the per-question gate')
})

test('gate never passes on no data', () => {
  const g = gate({ leaks: 0, parity: null, semantic: { selfHit: { hit: 0, total: 0 }, overlap40: [] }, keyword: { overlap40: [] }, fused: { overlap12: [], fixture: [] } })
  assert.equal(g.pass, false)
  assert.ok(g.failures.length >= 4)
})

test('gate failures hold counts and names only', () => {
  const g = gate({ ...passing(), fused: { overlap12: [0.9], fixture: [{ id: 'fx-07', overlap12: 0.1 }] } })
  assert.deepEqual(g.failures, ['fixture question fx-07: fused overlap@12 0.10 is below 0.5 and has no written explanation'])
})

test('gate boundaries: a mean exactly at the threshold passes, just under it fails', () => {
  const at: ProbeReport = { ...passing(), semantic: { selfHit: { hit: 1, total: 1 }, overlap40: [0.95] }, keyword: { overlap40: [0.8] }, fused: { overlap12: [0.8], fixture: [{ id: 'q', overlap12: 0.5 }] } }
  assert.deepEqual([gate(at).pass, gate(at).failures], [true, []])
  const under: ProbeReport = { ...at, semantic: { ...at.semantic, overlap40: [0.949] }, keyword: { overlap40: [0.799] }, fused: { overlap12: [0.799], fixture: [{ id: 'q', overlap12: 0.499 }] } }
  assert.equal(gate(under).failures.length, 4)
})

test('gate says when kg-parity was not evaluated', () => {
  const g = gate({ ...passing(), parity: null })
  assert.equal(g.parity, 'not evaluated')
  assert.equal(gate(passing()).parity, 'evaluated')
})
