// Data gaps (knowledge/dataGaps.ts): the public ids seen in alerts, with their official pages, P1 first.
import test from 'node:test'
import assert from 'node:assert/strict'
import { MAX_DATA_IDS, curatedCovers, dataGapStatement, dataIdsOf, nvdDescription, officialExcerpt, officialUrl } from './dataGaps'
import { GUIDANCE_MAX } from '../kg/knowledge'
import { ATT_HTML, CWE_HTML, NVD_BODY } from './dataGaps.fixtures'
import type { KgNode } from '../kg/extract'

const evNode = (priority: string, props: Record<string, unknown>): KgNode =>
  ({ key: `event:${Math.random()}`, tenantId: 't', visibility: 'company', roleGroup: 'analyst', type: 'event', title: 'x', body: 'x', props: { priority, ...props } }) as KgNode

test('officialUrl gives the official page for each id kind and nothing else', () => {
  assert.equal(officialUrl('CVE-2024-3094')?.url, 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094')
  assert.equal(officialUrl('CWE-79')?.url, 'https://cwe.mitre.org/data/definitions/79.html')
  assert.equal(officialUrl('T1021.001')?.url, 'https://attack.mitre.org/techniques/T1021/001/')
  assert.equal(officialUrl('T1190')?.url, 'https://attack.mitre.org/techniques/T1190/')
  assert.deepEqual([officialUrl('CVE-2024-3094')?.name, officialUrl('CWE-79')?.name, officialUrl('T1190')?.name], ['NVD', 'MITRE CWE', 'MITRE ATT&CK'])
  for (const bad of ['web01.corp.local', '10.1.2.3', 'CVE-2024-3094 x', 'NVD-CWE-Other', 'cwe-79', '', 'T1190/../x']) assert.equal(officialUrl(bad), null, bad)
})

test('curatedCovers: by tag or by the official link', () => {
  assert.equal(curatedCovers('CWE-79'), true)          // tag cwe-79
  assert.equal(curatedCovers('T1021.001'), true)       // source url
  assert.equal(curatedCovers('CVE-2021-44228'), true)  // tag cve-2021-44228
  assert.equal(curatedCovers('CWE-1333'), false)
})

test('dataIdsOf: event ids only, the most urgent tier per id, P1 first, curated ids left out, capped', () => {
  const r = dataIdsOf([evNode('P3', { cves: ['CVE-2024-3094'] }), evNode('P1', { cves: ['CVE-2024-3094'], cwes: ['CWE-1333', 'CWE-79'] }),
    { ...evNode('P1', { cves: ['CVE-2023-1111'] }), type: 'advisory' }])
  assert.deepEqual(r.map((x) => [x.id, x.tier]), [['CVE-2024-3094', 1], ['CWE-1333', 1]])
  assert.equal(dataIdsOf(Array.from({ length: 500 }, (_, i) => evNode('P3', { cves: [`CVE-2024-${10000 + i}`] }))).length, MAX_DATA_IDS)
  // no priority: tier 4; a bad id is dropped
  assert.deepEqual(dataIdsOf([evNode('', { techniques: ['T1059', 'evil.example'] })]).map((x) => [x.id, x.tier]), [['T1059', 4]])
})

test('dataGapStatement: one statement with one JSON parameter, none for no ids', () => {
  assert.equal(dataGapStatement([]), null)
  const s = dataGapStatement(dataIdsOf([evNode('P2', { cves: ['CVE-2024-3094'] })]))!
  assert.equal(s.params?.length, 1)
  assert.equal(typeof s.params![0], 'string')
  assert.deepEqual(JSON.parse(String(s.params![0])), [{ id: 'CVE-2024-3094', url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094', name: 'NVD', tier: 2 }])
})

test('officialExcerpt takes the CWE description and the technique description, word for word', () => {
  assert.match(officialExcerpt('cwe', CWE_HTML)!, /^The product does not neutralize/)
  assert.doesNotMatch(officialExcerpt('cwe', CWE_HTML)!, /Extended/)
  assert.equal(officialExcerpt('technique', ATT_HTML), 'Adversaries may use Valid Accounts to log into a computer using the Remote Desktop Protocol (RDP). The adversary may then perform actions as the logged-on user.')
  assert.equal(officialExcerpt('technique', '<html><body>app</body></html>'), null)
  assert.equal(officialExcerpt('cwe', '<div id="Description">Description Short.</div><div id="x">'), null)
})

test('a long description is cut at a sentence end, within GUIDANCE_MAX', () => {
  const long = `<div class="description-body"><p>${'This sentence explains the technique in plain words. '.repeat(40)}</p></div>`
  const e = officialExcerpt('technique', long)!
  assert.ok(e.length <= GUIDANCE_MAX, String(e.length))
  assert.match(e, /words\. …$/)
})

test('nvdDescription takes the English description of that CVE only', () => {
  assert.match(nvdDescription(NVD_BODY, 'CVE-2024-3094')!, /^Malicious code was discovered/)
  assert.equal(nvdDescription(NVD_BODY, 'CVE-2024-0001'), null)
  assert.equal(nvdDescription(null, 'CVE-2024-3094'), null)
  assert.equal(nvdDescription({ vulnerabilities: 'x' }, 'CVE-2024-3094'), null)
})
