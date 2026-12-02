import { test } from 'node:test'
import assert from 'node:assert/strict'
import { needsRegionSearch, pickStale, savedRegions } from './awsRegions'
import { regionsToRead } from '../lib/integrations/aws'
import { goneRecordIds } from './integrationSync'

const now = new Date('2026-12-10T00:00:00Z')
const days = (n: number) => new Date(now.getTime() - n * 86400_000).toISOString()
const role_arn = 'arn:aws:iam::123456789012:role/x'

test('needsRegionSearch', () => {
  assert.equal(needsRegionSearch({ role_arn, regions: ['us-east-1'] }, now), false)
  assert.equal(needsRegionSearch({ role_arn }, now), true)
  assert.equal(needsRegionSearch({ role_arn, found_regions: [], regions_checked_at: days(8) }, now), true)
  assert.equal(needsRegionSearch({ role_arn, found_regions: [], regions_checked_at: days(2) }, now), false)
  assert.equal(needsRegionSearch({ role_arn, found_regions: ['us-east-1'] }, now), true)
})

test('goneRecordIds', () => {
  const s = (id: string, region: string | null, removedAt: Date | null = null) => ({ recordId: 'r-' + id, externalId: id, removedAt, region })
  const stored = [s('a', 'us-east-1'), s('b', 'eu-west-1'), s('c', 'us-east-1'), s('d', 'us-east-1', new Date()), s('e', null)]
  assert.deepEqual(goneRecordIds(stored, new Set(['a']), ['eu-west-1']), ['r-c', 'r-e'])
})

test('needsRegionSearch: nothing found yet retries after 1 day', () => {
  assert.equal(needsRegionSearch({ role_arn, regions_checked_at: days(0.1) }, now), false)
  assert.equal(needsRegionSearch({ role_arn, regions_checked_at: days(2) }, now), true)
})

test('savedRegions keeps blocked regions that held instances before', () => {
  assert.deepEqual(savedRegions(['a', 'b'], ['a'], ['b']), ['a', 'b'])
  assert.deepEqual(savedRegions(['a'], ['a'], ['c']), ['a'])
  assert.deepEqual(savedRegions(undefined, [], ['c']), [])
})

test('pickStale', () => {
  const row = (name: string, s: object) => ({ name, settings: { role_arn, ...s } })
  assert.equal(pickStale([row('p', { regions: ['us-east-1'] })], now), null)
  const rows = [
    row('person', { regions: ['us-east-1'] }),
    row('old', { found_regions: [], regions_checked_at: days(30) }),
    row('older', { found_regions: [], regions_checked_at: days(40) }),
    row('failedYesterday', { regions_checked_at: days(2) }),
    row('never', {}),
  ]
  assert.equal(pickStale(rows, now)?.name, 'never')
  assert.equal(pickStale(rows.filter((r) => r.name !== 'never'), now)?.name, 'older')
  assert.equal(pickStale(rows.filter((r) => r.name === 'failedYesterday' || r.name === 'old'), now)?.name, 'old')
  assert.equal(pickStale([row('fresh', { found_regions: [], regions_checked_at: days(1) })], now), null)
})

test('regionsToRead', () => {
  assert.deepEqual(regionsToRead({ role_arn, regions: ['a-b-1'], found_regions: ['c-d-2'] }), ['a-b-1'])
  assert.equal(regionsToRead({ role_arn }), null)
  assert.deepEqual(regionsToRead({ role_arn, found_regions: [] }), [])
})
