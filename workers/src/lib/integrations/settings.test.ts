import { test } from 'node:test'
import assert from 'node:assert/strict'
import { cleanSettings } from './settings'

const ROLE = 'arn:aws:iam::123456789012:role/eagle'
const prev = { role_arn: ROLE, found_regions: ['us-east-1'], regions_checked_at: '2026-12-01T00:00:00.000Z' }

test('aws: same role keeps found_regions and checked_at', () => {
  const r = cleanSettings('aws', { role_arn: ROLE }, prev)
  assert.deepEqual(r, { ok: true, settings: prev })
})
test('aws: found_regions [] is kept', () => {
  const r = cleanSettings('aws', { role_arn: ROLE }, { ...prev, found_regions: [] })
  assert.ok(r.ok && Array.isArray(r.settings['found_regions']) && r.settings['found_regions'].length === 0)
})
test('aws: changed role drops them', () => {
  const r = cleanSettings('aws', { role_arn: 'arn:aws:iam::210987654321:role/eagle' }, prev)
  assert.deepEqual(r, { ok: true, settings: { role_arn: 'arn:aws:iam::210987654321:role/eagle' } })
})
test('aws: regions cleaned', () => {
  const r = cleanSettings('aws', { role_arn: ROLE, regions: [' US-East-1 ', 'bad', 'us-east-1'] })
  assert.deepEqual(r, { ok: true, settings: { role_arn: ROLE, regions: ['us-east-1'] } })
})
test('aws: bad role refused; unknown kind refused', () => {
  assert.equal(cleanSettings('aws', { role_arn: 'x' }).ok, false)
  assert.equal(cleanSettings('nope', { url: 'https://a.b' }).ok, false)
})
test('aws: never takes Snipe-IT path', () => {
  assert.equal(cleanSettings('aws', { url: 'https://a.example.com' }).ok, false)
})
