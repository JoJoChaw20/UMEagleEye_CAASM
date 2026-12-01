import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ASSET_FINDINGS, FINDING_SCOPE, FINDINGS, confirmedShare, isAssetFinding, networkGap } from './coverageFindings'

const NOW = new Date('2026-12-01T00:00:00Z')
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86400_000).toISOString()

test('a network counts only with assets of yours; no agent there comes before an old full scan', () => {
  assert.equal(networkGap({ state: 'no_agent', ownAssets: 0, lastFullScanAt: null }, NOW), null)   // a café a laptop visited
  assert.equal(networkGap({ state: 'no_agent', ownAssets: 3, lastFullScanAt: daysAgo(1) }, NOW), 'no_sensor')
  assert.equal(networkGap({ state: 'left', ownAssets: 1, lastFullScanAt: null }, NOW), 'no_sensor')
  assert.equal(networkGap({ state: 'offline', ownAssets: 1, lastFullScanAt: null }, NOW), 'no_sensor')
  assert.equal(networkGap({ state: 'covered', ownAssets: 4, lastFullScanAt: null }, NOW), 'no_full_scan')
  assert.equal(networkGap({ state: 'listen_only', ownAssets: 4, lastFullScanAt: daysAgo(91) }, NOW), 'no_full_scan')
  assert.equal(networkGap({ state: 'scan_only', ownAssets: 4, lastFullScanAt: daysAgo(90) }, NOW), null)
})

test('every asset finding opens in one tab; the list and its keys stay in step', () => {
  assert.deepEqual(Object.keys(FINDING_SCOPE).sort(), [...ASSET_FINDINGS].sort())
  assert.equal(FINDING_SCOPE.waiting, 'discovered')
  assert.equal(FINDING_SCOPE.retired_active, 'any')
  assert.deepEqual(FINDINGS.at(-1), 'network')
  assert.equal(isAssetFinding('no_owner'), true)
  assert.equal(isAssetFinding('network'), false)       // not an asset list: it opens Discovery
  assert.equal(confirmedShare(5, 12), 41.6)
  assert.equal(confirmedShare(0, 0), null)
})

test('each finding has its SQL, and Retired but active is not limited to assets in service', () => {
  const src = readFileSync(join(process.cwd(), 'src/services/coverageFindings.ts'), 'utf8')
  for (const f of ASSET_FINDINGS) assert.match(src, new RegExp(`case '${f}':`), f)
  const retired = src.split("case 'retired_active':")[1]!.split('case ')[0]!
  assert.doesNotMatch(retired, /inService/)
  // the others in My Assets say so in their own SQL (the page opens them in that tab)
  for (const f of ['not_seen', 'no_agent', 'no_owner']) assert.match(src.split(`case '${f}':`)[1]!.split('case ')[0]!, /\$\{MINE\}/, f)
  assert.match(src.split("case 'waiting':")[1]!.split('case ')[0]!, /NOT \$\{MINE\}/)
})
