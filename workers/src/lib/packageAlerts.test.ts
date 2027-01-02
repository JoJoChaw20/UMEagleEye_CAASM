import { test } from 'node:test'
import assert from 'node:assert/strict'
import { computeRiskScore } from './riskScore'
import {
  chooseKept, findingKey, legacyFindings, NO_FIX_NOTE, packageKey, planPackageAlerts, summarisePackage,
  type ExistingAlert, type Finding,
} from './packageAlerts'
import type { HostFacts } from './packageTriage'

const f = (cveId: string, over: Partial<Finding> = {}): Finding => ({
  cveId, advisoryId: null, packageType: 'npm', packageName: 'lodash', packageVersion: '4.17.15', severity: 'medium',
  cvss: 5, epss: 0.01, fixVersions: ['4.17.21'], cweIds: [], description: '', kev: false, hasCtiMatch: false,
  tiEventTitles: [], dismissed: false, ...over,
})
let n = 0
const ids = () => `new-${++n}`
const alert = (eventId: string, over: Partial<ExistingAlert> = {}): ExistingAlert => ({
  eventId, status: 'open', severity: 'medium', firstSeen: new Date('2026-11-01T00:00:00Z'), assignedTo: null,
  hasLiveAdvisory: false, knownCves: [],
  details: { shape: 'package', package_type: 'npm', package_name: 'lodash', package_version: '4.17.15' }, ...over,
})
const legacy = (eventId: string, cve: string, over: Partial<ExistingAlert> = {}): ExistingAlert => alert(eventId, {
  details: { cve_id: cve, package_type: 'npm', package_name: 'lodash', package_version: '4.17.15', cvss_base_score: 7.5,
    epss_score: 0.2, fix_versions: ['4.17.21'], affected_versions: [{ version: '4.17.15', fix_versions: ['4.17.21'] }] },
  knownCves: [cve], ...over,
})

test('one package: the worst CVE sets severity, KEV lifts it to high, the score is the riskiest CVE', () => {
  const s = summarisePackage([
    f('CVE-1', { severity: 'medium', cvss: 6.5, epss: 0.9 }),
    f('CVE-2', { severity: 'low', cvss: 3.1, epss: 0.001, kev: true }),
    f('CVE-3', { severity: 'medium', cvss: 5.3, epss: 0.02, hasCtiMatch: true }),
  ], 5)
  assert.equal(s.severity, 'high')                               // medium at worst, but a CVE is on KEV
  assert.equal(s.score, computeRiskScore(6.5, 0.9, 5, false))     // the highest per-CVE score
  assert.deepEqual([s.details.cve_count, s.details.kev_count, s.details.cti_count], [3, 1, 1])
  assert.equal(s.details.max_cvss, 6.5)
  assert.equal(s.details.max_epss, 0.9)
  assert.equal(s.details.kev, true)
  assert.equal(s.details.has_cti_match, true)
  assert.deepEqual(s.details.top_cves.map((c) => c.id), ['CVE-2', 'CVE-1', 'CVE-3'])   // KEV first, then score
  assert.equal(summarisePackage([f('CVE-9', { severity: 'critical', cvss: 9.8 })], 5).severity, 'critical')
})

// Firefox 150.0 on LAB-WIN11 (2 Jan): old NVD records with no fix (CVE-2007-2176 CVSS 10, CVE-2007-3670 EPSS 29%) set its
// score and its exploit-chance chip although upgrading fixes every CVE that has a fix
test('with CVEs that have a fix, a CVE with no fix is counted and listed but does not rank the alert', () => {
  const s = summarisePackage([
    f('CVE-2007-2176', { severity: 'critical', cvss: 10, epss: 0.03, fixVersions: [] }),
    f('CVE-2007-3670', { severity: 'medium', cvss: 4.3, epss: 0.29, fixVersions: [] }),
    f('CVE-2026-1', { severity: 'high', cvss: 8.8, epss: 0.005 }),
    f('CVE-2026-2', { severity: 'medium', cvss: 6.1, epss: 0.002 }),
  ], 4)
  assert.equal(s.severity, 'high')                                 // not critical from the no-fix record
  assert.equal(s.score, computeRiskScore(8.8, 0.005, 4, false))
  assert.deepEqual([s.details.max_cvss, s.details.max_epss], [8.8, 0.005])
  assert.deepEqual(s.details.top_cves.map((c) => c.id), ['CVE-2026-1', 'CVE-2026-2'])
  assert.deepEqual([s.details.cve_count, s.details.fixable_count, s.details.no_fix_count], [4, 2, 2])
  // a no-fix CVE that is exploited or named by threat intel still ranks it
  const kev = summarisePackage([f('CVE-X', { cvss: 9.8, epss: 0.9, fixVersions: [], kev: true, severity: 'critical' }), f('CVE-2026-1', { cvss: 5 })], 4)
  assert.deepEqual([kev.severity, kev.details.max_cvss, kev.details.top_cves[0]!.id], ['critical', 9.8, 'CVE-X'])
  // nothing fixable at all: every CVE ranks it, as before
  const none = summarisePackage([f('CVE-Y', { cvss: 7.5, fixVersions: [], severity: 'high' }), f('CVE-Z', { cvss: 4, fixVersions: [] })], 4)
  assert.deepEqual([none.severity, none.details.max_cvss], ['high', 7.5])
})

test('several installed copies stay one alert; fix_to covers every copy, no-fix CVEs are counted', () => {
  const s = summarisePackage([
    f('CVE-A', { packageVersion: '4.17.20', fixVersions: ['4.17.21'] }),
    f('CVE-A', { packageVersion: '4.17.15', fixVersions: ['4.17.16', '4.17.21'] }),
    f('CVE-B', { packageVersion: '4.17.15', fixVersions: ['4.17.19'] }),
    f('CVE-C', { packageVersion: '4.17.15', fixVersions: [] }),
  ], 5)
  assert.equal(s.details.package_version, '4.17.15')              // the oldest copy names the alert
  assert.deepEqual(s.details.installed_versions, [{ version: '4.17.15', cves: 3 }, { version: '4.17.20', cves: 1 }])
  assert.equal(s.details.cve_count, 3)                            // CVE-A counted once
  assert.equal(s.details.fix_to, '4.17.21')                       // 4.17.19 fixes the old copy's CVEs, 4.17.21 the newer copy's
  assert.deepEqual([s.details.fixable_count, s.details.no_fix_count], [2, 1])
})

test('threat-intel titles and CWEs are merged and capped', () => {
  const s = summarisePackage([
    f('CVE-1', { tiEventTitles: ['A', 'B'], cweIds: ['CWE-79'] }),
    f('CVE-2', { tiEventTitles: ['B', 'C', 'D'], cweIds: ['CWE-79', 'CWE-89'] }),
  ], 5)
  assert.deepEqual(s.details.ti_event_titles, ['A', 'B', 'C'])
  assert.deepEqual(s.details.cwe_ids, ['CWE-79', 'CWE-89'])
})

test('a package seen for the first time gets one open alert holding all its CVEs', () => {
  const p = planPackageAlerts({ findings: [f('CVE-1'), f('CVE-2'), f('CVE-3', { packageName: 'axios' })], existing: [], criticality: 5, newId: ids })
  assert.equal(p.alerts.length, 2)
  const lodash = p.alerts.find((a) => a.details.package_name === 'lodash')!
  assert.equal(lodash.isNew, true)
  assert.equal(lodash.status, 'open')
  assert.equal(lodash.details.cve_count, 2)
  assert.equal(p.owner.get(findingKey(f('CVE-1'))), lodash.eventId)
  assert.deepEqual([p.resolve, p.merge], [[], []])
})

test('an open alert is refreshed; a resolved one reopens; one with nothing left is resolved', () => {
  const open = planPackageAlerts({ findings: [f('CVE-1')], existing: [alert('e1', { status: 'in_progress' })], criticality: 5, newId: ids })
  assert.deepEqual([open.alerts[0]!.eventId, open.alerts[0]!.isNew, open.alerts[0]!.status], ['e1', false, undefined])

  const reopened = planPackageAlerts({ findings: [f('CVE-1')], existing: [alert('e1', { status: 'resolved' })], criticality: 5, newId: ids })
  assert.equal(reopened.alerts[0]!.status, 'open')
  assert.match(reopened.alerts[0]!.note!, /still vulnerable/)

  const gone = planPackageAlerts({ findings: [], existing: [alert('e1'), alert('e2', { status: 'resolved', details: { shape: 'package', package_name: 'axios' } })], criticality: 5, newId: ids })
  assert.deepEqual(gone.resolve.map((r) => r.eventId), ['e1'])     // the closed one is left alone
  assert.equal(gone.alerts.length, 0)
})

test('false positive / accepted risk stay closed, unless a CVE new to the package is on KEV', () => {
  const quiet = planPackageAlerts({ findings: [f('CVE-1'), f('CVE-2')], existing: [alert('e1', { status: 'accepted_risk', knownCves: ['CVE-1'] })], criticality: 5, newId: ids })
  assert.equal(quiet.alerts[0]!.status, undefined)

  const knownKev = planPackageAlerts({ findings: [f('CVE-1', { kev: true })], existing: [alert('e1', { status: 'false_positive', knownCves: ['CVE-1'] })], criticality: 5, newId: ids })
  assert.equal(knownKev.alerts[0]!.status, undefined)            // the person already judged this CVE

  const newKev = planPackageAlerts({ findings: [f('CVE-1'), f('CVE-2', { kev: true })], existing: [alert('e1', { status: 'accepted_risk', knownCves: ['CVE-1'] })], criticality: 5, newId: ids })
  assert.equal(newKev.alerts[0]!.status, 'open')
  assert.match(newKev.alerts[0]!.note!, /CVE-2.*CISA KEV/)
})

test('only dismissed CVEs left: the alert is resolved, and the alert still owns them', () => {
  const p = planPackageAlerts({ findings: [f('CVE-1', { dismissed: true })], existing: [alert('e1')], criticality: 5, newId: ids })
  assert.deepEqual(p.resolve, [{ eventId: 'e1', note: 'Auto-resolved: only CVEs marked not applicable remain' }])
  assert.equal(p.owner.get(findingKey(f('CVE-1'))), 'e1')
})

test('legacy per-CVE rows of a package fold into one alert: the one with an advisory stays', () => {
  const rows = [
    legacy('old-1', 'CVE-1', { firstSeen: new Date('2026-10-01T00:00:00Z') }),
    legacy('old-2', 'CVE-2', { hasLiveAdvisory: true }),
    legacy('old-3', 'CVE-3', { status: 'in_progress', assignedTo: 'u1' }),
  ]
  const p = planPackageAlerts({ findings: [f('CVE-1'), f('CVE-2'), f('CVE-3')], existing: rows, criticality: 5, newId: ids })
  assert.equal(p.alerts.length, 1)
  assert.equal(p.alerts[0]!.eventId, 'old-2')
  assert.equal(p.alerts[0]!.status, 'in_progress')                // the group's most active status
  assert.deepEqual(p.merge.map((m) => [m.from, m.into, m.moveAdvisory]).sort(), [['old-1', 'old-2', false], ['old-3', 'old-2', false]])
  assert.equal(p.alerts[0]!.details.cve_count, 3)
})

test('a legacy CVE closed as false positive inside a still-open package becomes a dismissed finding', () => {
  const rows = [legacy('old-1', 'CVE-1'), legacy('old-2', 'CVE-2', { status: 'false_positive' })]
  const p = planPackageAlerts({ findings: [f('CVE-1'), f('CVE-2')], existing: rows, criticality: 5, newId: ids })
  assert.deepEqual([...p.dismiss], [findingKey(f('CVE-2'))])
  assert.equal(p.alerts[0]!.details.cve_count, 1)                 // the alert counts only the live CVE
  // every row closed as false positive: the package stays closed, nothing is dismissed one by one
  const closed = planPackageAlerts({ findings: [f('CVE-1')], existing: [legacy('old-1', 'CVE-1', { status: 'false_positive' })], criticality: 5, newId: ids })
  assert.deepEqual([closed.alerts[0]!.status, closed.dismiss.size], [undefined, 0])
})

test('closed history of a package that is gone is not folded', () => {
  const p = planPackageAlerts({ findings: [], existing: [legacy('old-1', 'CVE-1', { status: 'resolved' }), legacy('old-2', 'CVE-2', { status: 'resolved' })], criticality: 5, newId: ids })
  assert.deepEqual([p.merge, p.resolve], [[], []])
})

test('chooseKept prefers a package alert, then an advisory, work in progress, an assignee, then the oldest', () => {
  const old = legacy('a', 'CVE-1', { firstSeen: new Date('2026-01-01T00:00:00Z') })
  const assigned = legacy('b', 'CVE-2', { assignedTo: 'u' })
  assert.equal(chooseKept([old, assigned]).eventId, 'b')
  assert.equal(chooseKept([old, legacy('c', 'CVE-3', { firstSeen: new Date('2026-05-01T00:00:00Z') })]).eventId, 'a')
  assert.equal(chooseKept([assigned, alert('pkg')]).eventId, 'pkg')
})

test('a legacy alert stands for its CVE on every installed version it listed', () => {
  const fs = legacyFindings({ cve_id: 'CVE-1', package_name: 'brace-expansion', package_type: 'npm', cvss_base_score: 7.5,
    epss_score: 0.01, kev: true, affected_versions: [{ version: '1.1.11', fix_versions: ['1.1.12'] }, { version: '2.0.1', fix_versions: ['2.0.2'] }] }, 'high')
  assert.deepEqual(fs.map((x) => [x.packageVersion, x.fixVersions, x.kev, x.severity]), [['1.1.11', ['1.1.12'], true, 'high'], ['2.0.1', ['2.0.2'], true, 'high']])
  assert.deepEqual(legacyFindings({ package_name: 'x' }, 'low'), [])
  assert.equal(packageKey('NPM', 'lodash'), 'npm::lodash')
})

// ── fewer alerts (21 Dec 2026): source packages and packages with no fix ──
const deb = (cveId: string, name: string, over: Partial<Finding> = {}): Finding =>
  f(cveId, { packageType: 'deb', packageName: name, sourceName: 'linux', packageVersion: '7.0.0-48.48', fixVersions: [], ...over })
const debAlert = (eventId: string, name: string, over: Partial<ExistingAlert> = {}): ExistingAlert =>
  alert(eventId, { details: { shape: 'package', package_type: 'deb', package_name: name, package_version: '7.0.0-48.48' }, ...over })

test('binaries of one source package are one alert named after the source, listing the binaries', () => {
  const plan = planPackageAlerts({
    findings: [deb('CVE-1', 'bpftool', { fixVersions: ['7.0.0-49.49'] }), deb('CVE-1', 'linux-perf', { fixVersions: ['7.0.0-49.49'] }),
      deb('CVE-2', 'linux-modules-7.0.0-48-generic'), f('CVE-3', { sourceName: 'ignored-for-npm' })],
    existing: [], criticality: 5, newId: ids, noFixAlerts: false,
  })
  const linux = plan.alerts.find((a) => a.details.package_name === 'linux')!
  assert.equal(plan.alerts.length, 2, 'one linux alert and one lodash alert (npm packages are their own source)')
  assert.deepEqual(linux.details.binary_packages.map((b) => b.name), ['bpftool', 'linux-modules-7.0.0-48-generic', 'linux-perf'])
  assert.equal(linux.details.cve_count, 2)
  assert.equal(linux.key, 'deb::linux')
})

test('older per-binary alerts fold into the source alert; a person\'s closed decision on the kept row stands', () => {
  const plan = planPackageAlerts({
    findings: [deb('CVE-1', 'bpftool', { fixVersions: ['7.0.0-49.49'] }), deb('CVE-1', 'linux-perf', { fixVersions: ['7.0.0-49.49'] })],
    existing: [
      debAlert('old-bpftool', 'bpftool', { status: 'accepted_risk', firstSeen: new Date('2026-11-01T00:00:00Z'), knownCves: ['CVE-1'] }),
      debAlert('old-perf', 'linux-perf', { status: 'false_positive', firstSeen: new Date('2026-11-02T00:00:00Z'), knownCves: ['CVE-1'] }),
    ],
    criticality: 5, newId: ids, noFixAlerts: false,
  })
  assert.equal(plan.alerts.length, 1)
  assert.equal(plan.alerts[0]!.eventId, 'old-bpftool', 'the oldest row stays the alert')
  assert.equal(plan.alerts[0]!.status, undefined, 'stays accepted risk: no new KEV')
  assert.deepEqual(plan.merge, [{ from: 'old-perf', into: 'old-bpftool', moveAdvisory: false }])
  assert.deepEqual(plan.resolve, [])
})

test('a package with no fix, no KEV and no intel raises no alert; its findings are kept without an owner', () => {
  const plan = planPackageAlerts({ findings: [deb('CVE-1', 'bpftool'), deb('CVE-2', 'linux-perf')], existing: [], criticality: 5, newId: ids, noFixAlerts: false })
  assert.deepEqual(plan.alerts, [])
  assert.deepEqual([...plan.owner.values()], [null, null])
})

test('a fix, a KEV CVE or a threat-intel match makes a no-fix package alert again', () => {
  for (const over of [{ fixVersions: ['7.0.0-49.49'] }, { kev: true }, { hasCtiMatch: true }]) {
    const plan = planPackageAlerts({ findings: [deb('CVE-1', 'bpftool'), deb('CVE-2', 'linux-perf', over)], existing: [], criticality: 5, newId: ids, noFixAlerts: false })
    assert.equal(plan.alerts.length, 1, JSON.stringify(over))
    assert.equal(plan.alerts[0]!.status, 'open')
  }
})

test('an open alert whose package has nothing fixable is resolved until a fix ships, then reopens saying so', () => {
  const open = planPackageAlerts({ findings: [deb('CVE-1', 'bpftool')], existing: [debAlert('ev', 'linux')], criticality: 5, newId: ids, noFixAlerts: false })
  assert.deepEqual(open.resolve, [{ eventId: 'ev', note: NO_FIX_NOTE }])
  assert.equal(open.owner.get(findingKey(deb('CVE-1', 'bpftool'))), 'ev', 'the findings stay with the alert')

  const waiting = debAlert('ev', 'linux', { status: 'resolved', resolutionNote: NO_FIX_NOTE })
  const still = planPackageAlerts({ findings: [deb('CVE-1', 'bpftool')], existing: [waiting], criticality: 5, newId: ids, noFixAlerts: false })
  assert.equal(still.alerts[0]!.status, undefined, 'still no fix: stays resolved')

  const fixed = planPackageAlerts({ findings: [deb('CVE-1', 'bpftool', { fixVersions: ['7.0.0-49.49'] })], existing: [waiting], criticality: 5, newId: ids, noFixAlerts: false })
  assert.equal(fixed.alerts[0]!.status, 'open')
  assert.equal(fixed.alerts[0]!.note, 'Reopened: a fix is available now (upgrade to 7.0.0-49.49)')

  const exploited = planPackageAlerts({ findings: [deb('CVE-9', 'bpftool', { kev: true })], existing: [waiting], criticality: 5, newId: ids, noFixAlerts: false })
  assert.equal(exploited.alerts[0]!.note, 'Reopened: CVE-9 in this package is exploited in the wild (CISA KEV)')

  const other = planPackageAlerts({ findings: [deb('CVE-1', 'bpftool', { fixVersions: ['7.0.0-49.49'] })],
    existing: [debAlert('ev', 'linux', { status: 'resolved', resolutionNote: 'Auto-resolved: no known vulnerability left' })], criticality: 5, newId: ids, noFixAlerts: false })
  assert.equal(other.alerts[0]!.note, 'Reopened: the package is still vulnerable in the latest SBOM')
})

test('with the tenant switch on (or by default in the pure planner), a no-fix package alerts as before', () => {
  for (const noFixAlerts of [true, undefined]) {
    const plan = planPackageAlerts({ findings: [deb('CVE-1', 'bpftool')], existing: [], criticality: 5, newId: ids, noFixAlerts })
    assert.equal(plan.alerts.length, 1)
  }
})

test('malware never waits for a fix: a GitHub malware advisory with no fix and no CWE still raises an alert flagged malware', () => {
  const mal = f('GHSA-qrq6-47g6-mmq7', { packageName: 'ngllibmanager', packageVersion: '1.26.0', fixVersions: [], cvss: 0, epss: null,
    description: 'Malware in ngllibmanager', severity: 'critical' })
  const plan = planPackageAlerts({ findings: [mal], existing: [], criticality: 5, newId: ids, noFixAlerts: false })
  assert.equal(plan.alerts.length, 1)
  assert.equal(plan.alerts[0]!.details.malware, true)
  // no fixed version: the advisory covers every version of the name (Adobe's own "ngllibmanager" matched it)
  assert.equal(plan.alerts[0]!.details.malware_scope, 'name')
  const hijacked = f('GHSA-hijack', { packageName: 'ua-parser-js', packageVersion: '0.7.29', fixVersions: ['0.7.30'], description: 'Embedded malicious code in ua-parser-js' })
  assert.equal(summarisePackage([hijacked], 5).details.malware_scope, 'version', 'an advisory that lists bad releases: this release')
  const open = planPackageAlerts({ findings: [mal], existing: [alert('ev', { details: { shape: 'package', package_type: 'npm', package_name: 'ngllibmanager' } })],
    criticality: 5, newId: ids, noFixAlerts: false })
  assert.deepEqual(open.resolve, [], 'an open malware alert is not resolved as "no fix yet"')
  // one resolved as "no fix yet" before this rule (JOJOCHAW, 22 Dec 05:16) reopens saying why
  const waited = planPackageAlerts({ findings: [mal], existing: [alert('ev', { status: 'resolved', resolutionNote: NO_FIX_NOTE,
    details: { shape: 'package', package_type: 'npm', package_name: 'ngllibmanager' } })], criticality: 5, newId: ids, noFixAlerts: false })
  assert.equal(waited.alerts[0]!.status, 'open')
  assert.equal(waited.alerts[0]!.note, 'Reopened: GHSA-qrq6-47g6-mmq7 names a malicious package of this name: check where it comes from')
  assert.deepEqual([summarisePackage([f('CVE-1')], 5).details.malware, summarisePackage([f('CVE-1')], 5).details.malware_scope], [false, null])
})

// ── offline AI triage verdicts (lib/aiTriage.ts) ──
const verdictOf = (closed: boolean) => ({ exploitability: 'unlikely_on_this_host' as const, justification: 'vulnerable_code_not_in_execute_path' as const,
  confidence: closed ? 'high' as const : 'medium' as const, reason: 'no daemon listening', model: 'm', run: 'r', at: '2026-12-22', input_hash: '0'.repeat(16), cve_count: 1, closed })
const triaged = (status: ExistingAlert['status'], closed: boolean) =>
  alert('ev', { status, details: { shape: 'package', package_type: 'npm', package_name: 'lodash', package_version: '4.17.15', ai_triage: verdictOf(closed) } })

test('an AI verdict stays on the alert when the next scan refreshes it', () => {
  const plan = planPackageAlerts({ findings: [f('CVE-1')], existing: [triaged('open', false)], criticality: 5, newId: ids })
  assert.deepEqual(plan.alerts[0]!.details.ai_triage, verdictOf(false))
  assert.equal(plan.alerts[0]!.status, undefined)
})

test('an alert the AI closed reopens when a CVE in it is exploited or named by intel, and the verdict is dropped', () => {
  const quiet = planPackageAlerts({ findings: [f('CVE-1')], existing: [triaged('accepted_risk', true)], criticality: 5, newId: ids })
  assert.equal(quiet.alerts[0]!.status, undefined, 'nothing new: stays closed')
  for (const [over, words] of [[{ kev: true }, 'exploited in the wild (CISA KEV)'], [{ hasCtiMatch: true }, 'named by threat intelligence']] as const) {
    const plan = planPackageAlerts({ findings: [f('CVE-1', over)], existing: [triaged('accepted_risk', true)], criticality: 5, newId: ids })
    assert.equal(plan.alerts[0]!.status, 'open')
    assert.equal(plan.alerts[0]!.note, `Reopened: AI triage closed it as unlikely to be exploitable here, but CVE-1 is now ${words}`)
    assert.equal(plan.alerts[0]!.details.ai_triage, undefined)
  }
  // a person's accepted risk is not reopened by intel on a CVE it already held (only by a new KEV CVE, as before)
  const person = alert('ev', { status: 'accepted_risk', knownCves: ['CVE-1'] })
  assert.equal(planPackageAlerts({ findings: [f('CVE-1', { hasCtiMatch: true })], existing: [person], criticality: 5, newId: ids }).alerts[0]!.status, undefined)
})

// ── package knowledge rules (lib/packageTriage.ts, step 6) ──
const vm: HostFacts = { platform: 'linux', virtual: true, runningKernel: '7.0.0-48-generic', listening: [{ port: 22, protocol: 'tcp', process: 'sshd', localOnly: false }] }
const fw = (cveId: string, over: Partial<Finding> = {}) => f(cveId, { packageType: 'deb', packageName: 'linux-firmware', packageVersion: '20260401', fixVersions: ['20260501'], ...over })

test('a package whose condition the device clearly lacks gets a rule verdict: unlikely, medium, still open', () => {
  const plan = planPackageAlerts({ findings: [fw('CVE-1')], existing: [], criticality: 5, newId: ids, host: vm })
  const t = plan.alerts[0]!.details.ai_triage!
  assert.deepEqual([plan.alerts[0]!.status, t.run, t.confidence, t.exploitability, t.closed], ['open', 'rule', 'medium', 'unlikely_on_this_host', false])
  assert.equal(planPackageAlerts({ findings: [fw('CVE-1')], existing: [], criticality: 5, newId: ids, host: { ...vm, virtual: false } }).alerts[0]!.details.ai_triage, undefined)
  assert.equal(planPackageAlerts({ findings: [fw('CVE-1', { kev: true })], existing: [], criticality: 5, newId: ids, host: vm }).alerts[0]!.details.ai_triage, undefined, 'never for an exploited package')
  assert.equal(planPackageAlerts({ findings: [fw('CVE-1')], existing: [], criticality: 5, newId: ids, host: null }).alerts[0]!.details.ai_triage, undefined, 'no inventory')
})

test('a model verdict wins over the rule; a rule verdict goes when the condition is met again; no host facts keep what is stored', () => {
  const stored = (ai: unknown) => alert('ev', { details: { shape: 'package', package_type: 'deb', package_name: 'linux-firmware', package_version: '20260401', ai_triage: ai } })
  const model = planPackageAlerts({ findings: [fw('CVE-1')], existing: [stored(verdictOf(false))], criticality: 5, newId: ids, host: vm })
  assert.deepEqual(model.alerts[0]!.details.ai_triage, verdictOf(false))
  const rule = planPackageAlerts({ findings: [fw('CVE-1')], existing: [], criticality: 5, newId: ids, host: vm }).alerts[0]!.details.ai_triage
  const physical = planPackageAlerts({ findings: [fw('CVE-1')], existing: [stored(rule)], criticality: 5, newId: ids, host: { ...vm, virtual: false } })
  assert.equal(physical.alerts[0]!.details.ai_triage, undefined, 'the machine is not a VM (any more): the rule verdict is gone')
  const replanned = planPackageAlerts({ findings: [fw('CVE-1')], existing: [stored(rule)], criticality: 5, newId: ids })
  assert.deepEqual(replanned.alerts[0]!.details.ai_triage, rule, 'a caller without host facts leaves it as stored')
})
