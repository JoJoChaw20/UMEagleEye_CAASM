import { test } from 'node:test'
import assert from 'node:assert/strict'
import { complianceTiles } from './complianceTiles.js'

const row = (id, status, title = id) => ({ id, status, title })
const RMIT = {
  counts: { attention: 3, partial: 1, ok: 1, info: 1 },
  rows: [row('a', 'attention', 'Technology asset inventory'), row('b', 'attention', 'Every asset has an owner'), row('c', 'attention', 'Shadow IT'),
    row('d', 'partial'), row('e', 'ok'), row('f', 'info')],
  outside: [{ ref: 'x' }, { ref: 'y' }],
}

// Review: the tiles counted statuses only; the fourth ("Measured, not judged") was 0 or 1 everywhere
test('the tiles say what needs attention, and how much of the framework has evidence', () => {
  const [attention, partial, ok, coverage] = complianceTiles(RMIT)
  assert.deepEqual([attention.status, attention.value, attention.tone], ['attention', 3, 'warning'])
  assert.equal(attention.sub, 'Technology asset inventory, Every asset has an owner and 1 more')
  assert.deepEqual([partial.status, partial.value, ok.status, ok.value, ok.tone], ['partial', 1, 'ok', 1, 'good'])
  assert.deepEqual([coverage.status, coverage.label, coverage.value, coverage.sub], [null, 'Requirements with evidence', '6 of 8', 'The other 2 are outside UMEagleEye'])
})

test('ISO 27001 counts its Annex A controls; nothing to fix says so', () => {
  const iso = { counts: { attention: 0, partial: 2, ok: 1 }, rows: [row('d', 'partial'), row('e', 'partial'), row('f', 'ok')], outside: [],
    coverage: { total: 93, evidenced: 23, partial_only: 13 } }
  const [attention, , , coverage] = complianceTiles(iso)
  assert.deepEqual([attention.value, attention.tone, attention.sub], [0, 'muted', 'Nothing to fix in UMEagleEye'])
  assert.deepEqual([coverage.label, coverage.value, coverage.sub], ['Annex A controls with evidence', '23 of 93', '13 of them partial only'])
})

test('one or two to fix are named in full', () => {
  const two = { ...RMIT, counts: { attention: 2 }, rows: RMIT.rows.slice(0, 2) }
  assert.equal(complianceTiles(two)[0].sub, 'Technology asset inventory, Every asset has an owner')
})
