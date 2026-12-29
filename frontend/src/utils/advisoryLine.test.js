import test from 'node:test'
import assert from 'node:assert/strict'
import { advisoryLineText } from './advisoryLine.js'

test('a table row reads as a sentence; a sentence stays word for word', () => {
  // MA-1515 (PostgreSQL), as JOJOCHAW's alert carried it on 29 Dec
  assert.deepEqual(advisoryLineText('18 | Before 18.7 | 18.7 | Supported'), { text: '18: before 18.7, fixed in 18.7 (supported)', row: true })
  // MA-1505 (Chrome)
  assert.deepEqual(advisoryLineText('Google Chrome (Windows) | Below 157.0.8103.51 | 157.0.8103.51'),
    { text: 'Google Chrome (Windows): below 157.0.8103.51, fixed in 157.0.8103.51', row: true })
  // MA-1443 (Firefox): already a sentence
  assert.deepEqual(advisoryLineText('Firefox versions prior to 150.0.3'), { text: 'Firefox versions prior to 150.0.3', row: false })
})

test('rows without an affected or a fixed cell, and empty input, still read cleanly', () => {
  assert.deepEqual(advisoryLineText('14 | End-of-life: final release'), { text: '14: (end-of-life: final release)', row: true })
  assert.deepEqual(advisoryLineText('Zoom Workplace | 7.0.0'), { text: 'Zoom Workplace: fixed in 7.0.0', row: true })
  assert.deepEqual(advisoryLineText('| Before 2.0 |'), { text: 'Before 2.0', row: false })
  assert.deepEqual(advisoryLineText(null), { text: '', row: false })
})
