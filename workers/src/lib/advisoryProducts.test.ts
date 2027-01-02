import test from 'node:test'
import assert from 'node:assert/strict'
import KNOWLEDGE from '../data/advisoryProducts.json'
import {
  advisoryHits, installedProductOf, isAffected, isUnmatchable, packageCovering, parseAffected, parseAffectedAll, planR12, productOf, r12Severity,
  sameVersionKey, type R12Have, type R12Want,
} from './advisoryProducts'

test('an SBOM package alert of the same program and version covers an R12 hit; a partial or another version does not', () => {
  assert.deepEqual(['150.0', '150', '17.0.8.0', '1.8.0_503-b01', '22.15.1', ''].map(sameVersionKey), ['150', '150', '17.0.8', '1.8', '22.15.1', ''])
  const fx = { product: 'firefox', installed: [{ name: 'Mozilla Firefox (x64 en-US)', version: '150.0' }] }
  const pkgs = [
    { eventId: 'fx', assetId: 'a', name: 'firefox', version: '150.0' },
    { eventId: 'jdk17', assetId: 'a', name: 'jdk', version: '17.0.8' },
    { eventId: 'fx-b', assetId: 'b', name: 'firefox', version: '150.0' },
    { eventId: 'jdk8', assetId: 'c', name: 'jdk', version: '1.8.0_503-b01' },
  ]
  assert.deepEqual(packageCovering(fx, 'a', pkgs), ['fx'])
  assert.deepEqual(packageCovering({ ...fx, installed: [{ version: '150.0.2' }] }, 'a', pkgs), [])        // another version
  const jdk = { product: 'jdk', installed: [{ version: '17.0.8.0' }, { version: '21.0.1.0' }] }
  assert.deepEqual(packageCovering(jdk, 'a', pkgs), [])                                                     // 21.0.1 not covered
  assert.deepEqual(packageCovering({ ...jdk, installed: [{ version: '17.0.8.0' }] }, 'a', pkgs), ['jdk17'])
  assert.deepEqual(packageCovering({ product: 'jdk', installed: [{ version: '17.0.8.0' }] }, 'c', pkgs), []) // jdk 1.8 is not 17.0.8
  assert.deepEqual(packageCovering({ product: 'google-chrome', installed: [{ version: '150.0' }] }, 'a', pkgs), []) // no SBOM names known
})

// Lines as the stored MyCERT advisories write them (staging, 22 Dec 2026)
test('affected lines: the product and the fixed or last affected version, in MyCERT\'s wordings', () => {
  const cases: [string, string, string | null, string | null][] = [
    ['Google Chrome versions prior to 149.0.7827.102 - Linux', 'Google Chrome', '149.0.7827.102', null],
    ['Firefox ESR versions prior to 140.10.2', 'Firefox ESR', '140.10.2', null],
    ['Zoom Workplace for Windows before version 7.0.0', 'Zoom Workplace for Windows', '7.0.0', null],
    ['Ivanti Sentry versions 10.5.1 and prior', 'Ivanti Sentry', null, '10.5.1'],
    ['MariaDB 10.6: versions 10.6.1 through 10.6.26', 'MariaDB 10.6', null, '10.6.26'],
    ['SolarWinds Serv-U versions 15.5.4 and earlier.', 'SolarWinds Serv-U', null, '15.5.4'],
    ['Apache HTTP Server versions prior to 2.4.67 CVE-2026-23918 - http2: double free', 'Apache HTTP Server', '2.4.67', null],
    ['Oracle JDK / OpenJDK 17 | 17.0.0 - 17.0.17 | 17.0.18', 'Oracle JDK / OpenJDK 17', null, '17.0.17'],
  ]
  for (const [line, product, fixed, upTo] of cases) {
    const e = parseAffected(line)
    assert.deepEqual([e?.product, e?.fixed, e?.upTo], [product, fixed, upTo], line)
  }
  for (const line of ['WordPress Core', 'Multiple Fortinet Products', 'iOS 26.4.1 and iPadOS 26.4.1', 'Major branch', ''])
    assert.equal(parseAffected(line), null, line)
})

test('products: the longest advisory name wins; installed programs by display name, the most specific pattern wins', () => {
  assert.equal(productOf('Firefox ESR'), 'firefox-esr')
  assert.equal(productOf('Firefox'), 'firefox')
  assert.equal(productOf('Google Chrome'), 'google-chrome')
  assert.equal(productOf('Oracle JDK / OpenJDK 17'), 'jdk')
  assert.equal(productOf('Google Chromium V8'), null, 'Chromium is not Chrome')
  assert.equal(productOf('Ivanti Sentry'), null, 'not in the knowledge file: nothing is matched')
  assert.equal(installedProductOf('Mozilla Firefox ESR (x64 en-US)'), 'firefox-esr')
  assert.equal(installedProductOf('Mozilla Firefox (x64 en-US)'), 'firefox')
  assert.equal(installedProductOf('Java(TM) SE Development Kit 17.0.8 (64-bit)'), 'jdk')
  assert.equal(installedProductOf('Chrome'), null, 'the Android app is not the desktop browser')
  assert.equal(installedProductOf('Java 8 Update 503 (64-bit)'), null)
})

test('affected: below the lowest fix of the installed release line; a line the advisory does not name is not judged', () => {
  const chrome = ['Google Chrome versions prior to 149.0.7827.102 - Linux', 'Google Chrome versions prior to 149.0.7827.103 - Mac'].map((l) => parseAffected(l)!)
  assert.equal(isAffected('149.0.7827.101', chrome)?.affected, true)
  assert.equal(isAffected('149.0.7827.102', chrome)?.affected, false, 'the lowest fix: below it is surely affected')
  assert.equal(isAffected('140.0.1.1', chrome)?.affected, true, 'an older major of a one-line product')
  assert.equal(isAffected('159.0.8154.110', chrome)?.affected, false, 'newer major')
  const jdk = ['Oracle JDK / OpenJDK 17 | 17.0.0 - 17.0.17 | 17.0.18', 'Oracle JDK / OpenJDK 21 | 21.0.0 - 21.0.9 | 21.0.10'].map((l) => parseAffected(l)!)
  assert.equal(isAffected('17.0.8.0', jdk)?.affected, true)
  assert.equal(isAffected('21.0.10.0', jdk)?.affected, false)
  assert.equal(isAffected('22.0.2.0', jdk), null, 'JDK 22 is a line the advisory does not name')
  assert.equal(isAffected('1:10.2p1-2ubuntu3.8', chrome), null, 'a distribution package version is never compared')
})

test('hits: programs below the fix, per device; nothing for a product outside the knowledge file or a fixed version', () => {
  const lines = ['Google Chrome versions prior to 149.0.7827.102 - Linux', 'Ivanti Sentry versions 10.5.1 and prior', 'Firefox versions prior to 150.0.3']
  const hits = advisoryHits(lines, [
    { assetId: 'pc1', name: 'Google Chrome', version: '148.0.7778.96' },
    { assetId: 'pc2', name: 'Google Chrome', version: '159.0.8154.110' },
    { assetId: 'pc2', name: 'Mozilla Firefox (x64 en-US)', version: '146.0.1' },
    { assetId: 'pc3', name: 'Ivanti Sentry', version: '10.0.0' },
    { assetId: 'pc3', name: 'Mozilla Firefox (x64 en-US)', version: null },
  ])
  assert.deepEqual(hits.map((h) => [h.assetId, h.productId, h.installedVersion, h.bound]),
    [['pc1', 'google-chrome', '148.0.7778.96', '149.0.7827.102'], ['pc2', 'firefox', '146.0.1', '150.0.3']])
})

test('one line with a fix per release line (Zoom VDI): each line judged by its own fix, by major and minor', () => {
  const vdi = 'Zoom Workplace VDI Client for Windows before version 7.0.0 and 6.6.15 and 6.5.18 in their respective lines'
  assert.deepEqual(parseAffectedAll(vdi).map((e) => e.fixed), ['7.0.0', '6.6.15', '6.5.18'])
  const sw = (version: string) => ({ assetId: 'vdi', name: 'Zoom Workplace VDI Client', version })
  const hit = (version: string) => advisoryHits([vdi], [sw(version)]).map((h) => h.bound)
  assert.deepEqual([hit('6.6.20'), hit('6.6.10'), hit('6.5.17'), hit('7.0.1')], [[], ['6.6.15'], ['6.5.18'], []])
  assert.equal(installedProductOf('Zoom Workplace VDI Client'), 'zoom-workplace-vdi', 'not the desktop client')
  assert.deepEqual(parseAffectedAll('Oracle JDK / OpenJDK 17 | 17.0.0 - 17.0.17 | 17.0.18').map((e) => e.upTo), ['17.0.17'], 'a table cell is not a follow-on version')
})

test('several "< X" in one cell are one entry each; a range\'s first affected version is respected (MA-1500, MA-1521)', () => {
  const node = 'Node.js (CVE-2026-111497) | 22.x < 22.23.4, 24.x < 24.22.1, 26.x < 26.12.1 | 22.23.4 / 24.22.1 / 26.12.1'
  assert.deepEqual(parseAffectedAll(node).map((e) => e.fixed), ['22.23.4', '24.22.1', '26.12.1'])
  const nodeHit = (version: string) => advisoryHits([node], [{ assetId: 'pc', name: 'Node.js', version }]).map((h) => h.bound)
  assert.deepEqual([nodeHit('22.15.1'), nodeHit('24.21.0'), nodeHit('24.22.1'), nodeHit('20.10.0')], [['22.23.4'], ['24.22.1'], [], []],
    'Node.js 20 is a line the advisory does not name')
  const jdk17 = 'Oracle JDK / OpenJDK 17 | 17.0.6 through 17.0.21 | 17.0.21.1 | Oracle November 2026 CSPU'
  assert.deepEqual([parseAffected(jdk17)?.product, parseAffected(jdk17)?.from, parseAffected(jdk17)?.upTo], ['Oracle JDK / OpenJDK 17', '17.0.6', '17.0.21'])
  const jdkHit = (version: string) => advisoryHits([jdk17, 'Oracle JDK / OpenJDK 21 | All versions through 21.0.13 | 21.0.13.1'],
    [{ assetId: 'pc', name: 'Java(TM) SE Development Kit 17', version }]).length
  assert.deepEqual([jdkHit('17.0.8.0'), jdkHit('17.0.3.0'), jdkHit('17.0.21.1')], [1, 0, 0], '17.0.0 to 17.0.5 are not affected')
})

test('a table keyed by release line ("18 | Before 18.7 | 18.7") is the product the headline names', () => {
  const rows = ['Major branch | Affected | Fixed in | Status after 12 Nov 2026', '18 | Before 18.7 | 18.7 | Supported', '17 | Before 17.12 | 17.12 | Supported']
  const pg = [{ assetId: 'pc', name: 'PostgreSQL 18', version: '18.3-2' }]
  assert.deepEqual(advisoryHits(rows, pg, undefined, 'MyCERT MA-1515: PostgreSQL Security Release Fixes 52 Vulnerabilities').map((h) => [h.productId, h.bound]), [['postgresql', '18.7']])
  assert.deepEqual(advisoryHits(rows, pg), [], 'without the headline a bare "18" names nothing')
  assert.deepEqual(advisoryHits(rows, pg, undefined, 'MyCERT MA-1: Ivanti Security Advisory'), [], 'a headline naming an unknown product')
})

test('an advisory can flag no device when it has no CVE and no line naming a known product with a version', () => {
  assert.equal(isUnmatchable(0, ['Multiple Fortinet Products']), true)
  assert.equal(isUnmatchable(0, ['Google Chrome versions prior to 148.0.7778.96 - Linux']), false)
  assert.equal(isUnmatchable(2, []), false, 'its CVEs flag devices')
})

test('the knowledge file: every product has advisory and installed names, a note and a source', () => {
  for (const [id, e] of Object.entries((KNOWLEDGE as { products: Record<string, any> }).products)) {
    assert.ok(e.advisory.length && e.advisory.every((n: string) => n === n.toLowerCase()), `${id}: advisory names, lower case`)
    assert.ok(e.installed.length && e.note && e.source, id)
    assert.ok(e.installed.every((p: string) => !/[[?]/.test(p)), `${id}: no GLOB characters but *`)
  }
})

const want = (assetId: string, value: string, over: Partial<R12Want> = {}): R12Want => ({ assetId, value, severity: 'high', details: { rule: 'R12', installed_version: '1' }, ...over })
const have = (eventId: string, assetId: string, value: string, status: string, over: Partial<R12Have> = {}): R12Have =>
  ({ eventId, assetId, value, status, severity: 'high', details: { rule: 'R12', installed_version: '1' }, ...over })

test('reconcile: new matches open, gone ones resolve, resolved ones reopen, a person\'s closed decision stands', () => {
  const p = planR12(
    [want('a', 'MA-1:chrome'), want('b', 'MA-1:chrome'), want('c', 'MA-1:chrome'), want('d', 'MA-1:chrome', { details: { rule: 'R12', installed_version: '2' } })],
    [have('e-b', 'b', 'MA-1:chrome', 'resolved'), have('e-c', 'c', 'MA-1:chrome', 'false_positive'), have('e-d', 'd', 'MA-1:chrome', 'open'),
     have('e-x', 'x', 'MA-1:chrome', 'open'), have('e-y', 'y', 'MA-1:chrome', 'accepted_risk')])
  assert.deepEqual(p.create.map((w) => w.assetId), ['a'])
  assert.deepEqual(p.refresh.map((r) => [r.eventId, r.reopen]), [['e-b', true], ['e-d', false]])
  assert.deepEqual(p.resolve, ['e-x'])
  assert.equal(planR12([want('d', 'MA-1:chrome')], [have('e-d', 'd', 'MA-1:chrome', 'open')]).refresh.length, 0, 'unchanged: nothing written')
})

test('severity: the advisory\'s threat level, at least high when exploited', () => {
  assert.deepEqual([r12Severity('high', false), r12Severity('medium', false), r12Severity('low', false), r12Severity('low', true), r12Severity(null, false)],
    ['high', 'medium', 'low', 'high', 'medium'])
})
