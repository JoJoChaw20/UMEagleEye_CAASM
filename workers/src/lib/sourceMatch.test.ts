import { test } from 'node:test'
import assert from 'node:assert/strict'
import { addToIndex, emptyIndex, matchRecord, normalizeSerial, recordMacs } from './sourceMatch'
import { emptyRecord, type SourceRecord } from './integrations/types'

const rec = (extra: Partial<SourceRecord>): SourceRecord => ({ ...emptyRecord('x'), ...extra })

test('serial placeholders and too-short values never identify a device', () => {
  assert.equal(normalizeSerial(' pf3abc12 '), 'PF3ABC12')
  for (const junk of ['To be filled by O.E.M.', 'Default string', 'System Serial Number', '0', '000000', 'N/A', '  ', 'XXXXXXXX', '0123456789']) {
    assert.equal(normalizeSerial(junk), null, junk)
  }
  assert.equal(normalizeSerial(42 as unknown), null)
})

test('only global physical MACs count', () => {
  assert.deepEqual(recordMacs(['00-0D-3A-12-34-56', '02:00:00:aa:bb:cc', 'ff:ff:ff:ff:ff:ff', 'nonsense', '00:0d:3a:12:34:56']), ['00:0d:3a:12:34:56'])
})

test('hardware UUID first (either byte order), then serial, then MAC', () => {
  const index = emptyIndex()
  addToIndex(index, 'hardware_uuid', '98d64d56-359a-9c09-1111-222233334444', 'asset-hw')
  addToIndex(index, 'serial', 'PF3ABC12', 'asset-serial')
  addToIndex(index, 'mac', '00:0d:3a:12:34:56', 'asset-mac')
  // The Azure VM id as Azure writes it, the agent's SMBIOS UUID in the other byte order
  assert.deepEqual(matchRecord(rec({ hardware_uuid: '564DD698-9A35-099C-1111-222233334444', serial: 'pf3abc12' }), index),
    { assetId: 'asset-hw', matchedBy: 'hardware_uuid' })
  assert.deepEqual(matchRecord(rec({ serial: 'pf3abc12', macs: ['00:0d:3a:12:34:56'] }), index), { assetId: 'asset-serial', matchedBy: 'serial' })
  assert.deepEqual(matchRecord(rec({ macs: ['00-0D-3A-12-34-56'] }), index), { assetId: 'asset-mac', matchedBy: 'mac' })
})

test('a hostname alone, a placeholder serial or an ambiguous key matches nothing', () => {
  const index = emptyIndex()
  addToIndex(index, 'serial', 'SHARED01', 'asset-a')
  addToIndex(index, 'serial', 'SHARED01', 'asset-b')          // two machines with one serial
  addToIndex(index, 'serial', 'To be filled by O.E.M.', 'asset-c')
  addToIndex(index, 'mac', '00:0d:3a:aa:aa:aa', 'asset-a')
  assert.equal(matchRecord(rec({ name: 'LAB-WIN11' }), index), null)
  assert.equal(matchRecord(rec({ serial: 'To be filled by O.E.M.' }), index), null)
  assert.equal(matchRecord(rec({ serial: 'shared01' }), index), null)
  // the ambiguous serial falls through to the MAC, which is unique
  assert.deepEqual(matchRecord(rec({ serial: 'shared01', macs: ['00:0d:3a:aa:aa:aa'] }), index), { assetId: 'asset-a', matchedBy: 'mac' })
  // one record listing two MACs of two different assets is ambiguous too
  addToIndex(index, 'mac', '00:0d:3a:bb:bb:bb', 'asset-b')
  assert.equal(matchRecord(rec({ macs: ['00:0d:3a:aa:aa:aa', '00:0d:3a:bb:bb:bb'] }), index), null)
})

test('cloud_mac matches only cloud records, and never when two assets share it', () => {
  const index = emptyIndex()
  addToIndex(index, 'cloud_mac', '0a:1b:2c:3d:4e:5f', 'agent-asset')
  addToIndex(index, 'cloud_mac', '00:0d:3a:12:34:56', 'ignored')   // global MACs are not cloud_mac
  const aws = rec({ macs: ['0A-1B-2C-3D-4E-5F'] })
  assert.deepEqual(matchRecord(aws, index, { cloud: true }), { assetId: 'agent-asset', matchedBy: 'cloud_mac' })
  assert.equal(matchRecord(aws, index, { cloud: false }), null)
  assert.equal(matchRecord(aws, index), null)
  assert.equal(index.cloud_mac.has('00:0d:3a:12:34:56'), false)
  addToIndex(index, 'cloud_mac', '0a:1b:2c:3d:4e:5f', 'other-asset')
  assert.equal(matchRecord(aws, index, { cloud: true }), null)
})
