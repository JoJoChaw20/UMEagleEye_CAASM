import { test } from 'node:test'
import assert from 'node:assert/strict'
import { matchedRowFields, type CsvMatchedRow } from './csvImport'

const row = (over: Partial<CsvMatchedRow> = {}): CsvMatchedRow => ({
  deviceType: 'unknown', deviceTypeGiven: false, osInfo: {}, isInternetFacing: false, internetFacingGiven: false, ...over,
})

test('a matched CSV row with empty cells changes nothing on the asset', () => {
  assert.deepEqual(matchedRowFields(row()), {})
})

test('an empty device_type keeps the asset type (an agent-confirmed server stays a server)', () => {
  const f = matchedRowFields(row({ owner: 'Aina' }))
  assert.equal('deviceType' in f, false)
  assert.equal('deviceTypeSource' in f, false)
  assert.equal(f.owner, 'Aina')
})

test('a filled device_type sets it as chosen by a person', () => {
  assert.deepEqual(matchedRowFields(row({ deviceType: 'server', deviceTypeGiven: true })),
    { deviceType: 'server', deviceTypeSource: 'manual' })
})

test('a blank is_internet_facing keeps the exposure; a filled one sets it, including false', () => {
  assert.equal('isInternetFacing' in matchedRowFields(row({ isInternetFacing: false })), false)
  assert.deepEqual(matchedRowFields(row({ isInternetFacing: false, internetFacingGiven: true })), { isInternetFacing: false })
  assert.deepEqual(matchedRowFields(row({ isInternetFacing: true, internetFacingGiven: true })), { isInternetFacing: true })
})

test('criticality is never written from the row alone', () => {
  const f = matchedRowFields(row({ deviceType: 'server', deviceTypeGiven: true, isInternetFacing: true, internetFacingGiven: true }))
  assert.equal('criticalityScore' in f, false)
  assert.equal('criticalityModel' in f, false)
})
