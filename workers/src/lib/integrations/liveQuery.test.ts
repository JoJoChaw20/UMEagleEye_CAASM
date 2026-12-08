import { test } from 'node:test'
import assert from 'node:assert/strict'
import { liveQueryOf, regionOrder } from './liveQuery'

test('liveQueryOf refuses injection characters', () => {
  for (const bad of ["a'b", 'a|b', 'a"b', 'a\nb', 'a&b', 'a b', 'a'.repeat(65), '', '   ', 'a\\b', 'a/b', 'a;b', 'a=b']) {
    assert.equal(liveQueryOf(bad), null, JSON.stringify(bad))
  }
  assert.deepEqual(liveQueryOf('a'.repeat(64)), { kind: 'name', value: 'a'.repeat(64) })
})

test('liveQueryOf sorts ip, id and name', () => {
  assert.deepEqual(liveQueryOf(' 10.0.1.5 '), { kind: 'ip', value: '10.0.1.5' })
  assert.deepEqual(liveQueryOf('i-0aaaaaaaaaaaaaaa1'), { kind: 'id', value: 'i-0aaaaaaaaaaaaaaa1' })
  assert.deepEqual(liveQueryOf('i-0123abcd'), { kind: 'id', value: 'i-0123abcd' })
  assert.deepEqual(liveQueryOf('3F2504E0-4F89-11D3-9A0C-0305E82C3301'), { kind: 'id', value: '3F2504E0-4F89-11D3-9A0C-0305E82C3301' })
  assert.deepEqual(liveQueryOf('web-01'), { kind: 'name', value: 'web-01' })
  assert.deepEqual(liveQueryOf('LAB-WIN11.corp.example'), { kind: 'name', value: 'LAB-WIN11.corp.example' })
  // not an IPv4 address: an octet over 255, or too few parts
  assert.equal(liveQueryOf('10.0.1.256')!.kind, 'name')
  assert.equal(liveQueryOf('10.0.1')!.kind, 'name')
  // too short for an instance id
  assert.equal(liveQueryOf('i-0123')!.kind, 'name')
})

test('regionOrder puts the hint first and caps at 4', () => {
  const regions = ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1', 'ap-southeast-5', 'eu-central-1']
  const r = regionOrder(regions, 'ap-southeast-5')
  assert.equal(r.read[0], 'ap-southeast-5')
  assert.equal(r.read.length, 4)
  assert.equal(r.unchecked.length, 2)
  assert.deepEqual(r.read, ['ap-southeast-5', 'us-east-1', 'us-west-2', 'eu-west-1'])
  assert.deepEqual(r.unchecked, ['ap-southeast-1', 'eu-central-1'])
})

test('regionOrder ignores a hint it does not hold and drops duplicates', () => {
  assert.deepEqual(regionOrder(['us-east-1', 'us-east-1', 'eu-west-1'], 'mars-north-1'), { read: ['us-east-1', 'eu-west-1'], unchecked: [] })
  assert.deepEqual(regionOrder(['us-east-1', 'eu-west-1'], null, 1), { read: ['us-east-1'], unchecked: ['eu-west-1'] })
  assert.deepEqual(regionOrder([], 'us-east-1'), { read: [], unchecked: [] })
})
