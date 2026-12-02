import { test } from 'node:test'
import assert from 'node:assert/strict'
import { needsRegionSearch } from './awsRegions'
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
