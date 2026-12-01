import { test } from 'node:test'
import assert from 'node:assert/strict'
import { cleanCommunities, communityCount, openCommunities, sealCommunities, withScanSecrets } from './scanSecrets'

const KEY = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)))

test('communities are trimmed, kept once and at most four', () => {
  assert.deepEqual(cleanCommunities([' lab-ro ', 'lab-ro', '', 'a', 'b', 'c', 'd']), ['lab-ro', 'a', 'b', 'c'])
})

test('stored sealed: none is null, a list opens again, a wrong key opens nothing', async () => {
  assert.equal(await sealCommunities([], KEY), null)
  const sealed = await sealCommunities(['lab-ro', 'public2'], KEY)
  assert.ok(sealed && !sealed.includes('lab-ro'))
  assert.deepEqual(await openCommunities(sealed, KEY), ['lab-ro', 'public2'])
  assert.equal(await communityCount(sealed, KEY), 2)
  const other = btoa(String.fromCharCode(...new Uint8Array(32).fill(9)))
  assert.deepEqual(await openCommunities(sealed, other), [])
})

test('only active scan jobs carry them, and only when the tenant set some', async () => {
  const sealed = await sealCommunities(['lab-ro'], KEY)
  const db = { select: () => ({ from: () => ({ where: () => ({ limit: async () => [{ sealed }] }) }) }) }
  const jobs = [{ scanId: 'a', scanType: 'active' }, { scanId: 'b', scanType: 'sbom' }]
  const out = await withScanSecrets(db as never, KEY, 't1', jobs)
  assert.deepEqual(out, [{ scanId: 'a', scanType: 'active', snmp_communities: ['lab-ro'] }, { scanId: 'b', scanType: 'sbom' }])
  assert.equal(await withScanSecrets(db as never, KEY, 't1', [jobs[1]!]).then((j) => j[0]), jobs[1])
  const none = { select: () => ({ from: () => ({ where: () => ({ limit: async () => [{ sealed: null }] }) }) }) }
  assert.deepEqual(await withScanSecrets(none as never, KEY, 't1', jobs), jobs)
})
