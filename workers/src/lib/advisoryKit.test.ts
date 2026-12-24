import { test } from 'node:test'
import assert from 'node:assert/strict'
import { commandsFor, parseAiDraft, parseAiDraftWithReason, ruleBasedDraft, type AdvisoryDraft, type AdvisoryFacts } from './advisoryKit'
import { buildContent } from './advisoryContent'
import { unsafeRecommendations } from '../kg/safety'

const fallback: AdvisoryDraft = {
  summary: 'fallback summary', steps: ['fallback step'], whyNow: 'now', verify: 'v', rollback: null,
  confidence: { level: 'Medium', reason: 'r' },
}
const ai = (steps: unknown[]) => JSON.stringify({ summary: 'A real summary here.', steps, why_now: 'soon', verify: 'check', rollback: 'undo' })

function facts(o: Partial<AdvisoryFacts> = {}): AdvisoryFacts {
  return {
    eventType: 'port_opened', severity: 'high',
    asset: { label: 'h1', type: 'server', os: null, owner: null, criticality: null, internetFacing: false, windows: false, ports: [] },
    neighbours: { total: 0, critical: 0 }, other: { port: '8080', protocol: 'tcp' },
    urgency: { level: 'planned', window: 'soon', reasons: [] },
    commands: { upgrade: [], verify: null, rollback: null }, sources: [], ...o,
  }
}

test('parseAiDraft accepts object steps with expert notes', () => {
  const d = parseAiDraft(ai([{ text: 'Do one thing.', expert_note: 'It changes X and can break Y.' }, { text: 'Second step.' }]), fallback)!
  assert.deepEqual(d.steps, ['Do one thing.', 'Second step.'])
  assert.deepEqual(d.stepNotes, ['It changes X and can break Y.', ''])
})

test('expert note with a URL is stripped of it, an unknown CVE drops the note, backticks are removed, the draft stays', () => {
  const d = parseAiDraft(ai([
    { text: 'Step one.', expert_note: 'See https://evil.example/x for details' },
    { text: 'Step two.', expert_note: 'Fixes CVE-2099-0001 completely' },
    { text: 'Step three.', expert_note: 'Use `rm -rf` here' },
  ]), fallback)!
  assert.ok(d)
  assert.equal(d.stepNotes[0], 'See for details')
  assert.equal(d.stepNotes[1], '')
  assert.ok(!/CVE-2099/.test(d.stepNotes.join(' ')))
  assert.ok(!/https?:/.test(d.stepNotes.join(' ')))
  assert.ok(!d.stepNotes[2].includes('`'))
})

test('expert note is capped at 280 characters', () => {
  const d = parseAiDraft(ai([{ text: 'Step.', expert_note: 'word '.repeat(100) }]), fallback)!
  assert.ok(d.stepNotes[0].length <= 280)
})

test('string steps still parse', () => {
  const d = parseAiDraft(ai(['1. First step.', 'Second step.']), fallback)!
  assert.deepEqual(d.steps, ['First step.', 'Second step.'])
  assert.deepEqual(d.stepNotes, ['', ''])
})

test('a bad step is dropped as before and keeps notes aligned', () => {
  const d = parseAiDraft(ai([{ text: '', expert_note: 'orphan note' }, { text: 'Good step.', expert_note: 'good note' }]), fallback)!
  assert.deepEqual(d.steps, ['Good step.'])
  assert.deepEqual(d.stepNotes, ['good note'])
})

test('content is built for the rule-based fallback', () => {
  const f = facts()
  const draft = ruleBasedDraft(f)
  const c = buildContent(draft, f, 'Rule-based (no AI)', { hasAgent: true, isNetworkDevice: false, remediationEnabled: false, capabilities: [] })
  assert.equal(c.version, 1)
  assert.ok(c.steps.length >= draft.steps.length)
  for (const s of c.steps) { assert.equal(typeof s.text, 'string'); assert.ok(s.kind) }
})

test('M3: an object step whose text is not a string is dropped', () => {
  const d = parseAiDraft(JSON.stringify({ summary: 'Sum text.', steps: [{ text: 123 }, { text: ['a'] }, { text: 'Real step.' }] }), fallback)!
  assert.deepEqual(d.steps, ['Real step.'])
})

test('parseAiDraftWithReason reports why a reply is not used', () => {
  const good = ai([{ text: 'Do one thing.', expert_note: 'Because X.' }, { text: 'Second step.' }])
  assert.equal(parseAiDraftWithReason(good, fallback).reason, 'ok')
  assert.ok(parseAiDraftWithReason(good, fallback).draft)
  const cut = good.slice(0, good.indexOf('Second step.') + 4)
  assert.deepEqual(parseAiDraftWithReason(cut, fallback), { draft: null, reason: 'not_json' })
  assert.equal(parseAiDraftWithReason('{}', fallback).reason, 'no_summary_or_steps')
  const bad = JSON.stringify({ summary: 'About CVE-2099-0001 here.', steps: ['Patch it.'] })
  assert.deepEqual(parseAiDraftWithReason(bad, fallback, ['CVE-2024-1111']), { draft: null, reason: 'unknown_cve' })
})

test('the rule-based advisory (the fallback for an unsafe AI draft) passes the same safety check for every alert type', () => {
  const asset = (internetFacing: boolean) => ({ label: 'h1', type: 'server', os: null, owner: null, criticality: null, internetFacing, windows: false, ports: [] })
  const cve = (fixTo: string | null) => ({
    id: 'CVE-2024-0001', pkg: 'openssl', packageType: 'deb', installed: '1.0', cvss: 9, epss: 0.5, kev: true, threatIntel: false,
    tiTitles: [], cwe: [], description: null, group: { openCves: 1, kevCves: 1, fixTo, fixedCount: fixTo ? 1 : 0, noFixCount: fixTo ? 0 : 1 },
  })
  const all: AdvisoryFacts[] = []
  for (const internetFacing of [false, true]) {
    for (const eventType of ['port_opened', 'new_device', 'cti_match', 'version_downgrade', 'exposure', 'os_patch_missing']) all.push(facts({ eventType, asset: asset(internetFacing) }))
    for (const fixTo of ['1.1', null]) all.push(facts({ eventType: 'cve_detected', asset: asset(internetFacing), cve: cve(fixTo) }))
  }
  for (const f of all) {
    const d = ruleBasedDraft(f)
    for (const text of [d.summary, ...d.steps, ...(d.stepNotes ?? []), d.whyNow, d.verify, d.rollback]) {
      if (text) assert.deepEqual(unsafeRecommendations(text), [], `${f.eventType} internet=${f.asset.internetFacing}: ${text}`)
    }
  }
})

// Words a non-specialist reader does not know; they belong in the step's expert note, not its text.
const JARGON = /\b(?:CVEs?|KEV|CTI|DHCP|netstat|ss -tulpn|subnets?|baseline|inbound|reverse proxy|mitigation|indicator|attack surface|change window|PID|MAC|VLAN|pom\.xml|build\.gradle|JAR|winget)\b/i

test('rule-based steps are plain words, with the technical detail in an expert note on every step', () => {
  const asset = (internetFacing: boolean, windows: boolean) => ({ label: 'h1', type: 'server', os: null, owner: null, criticality: null, internetFacing, windows, ports: [] })
  const cve = (fixTo: string | null, packageType: string) => ({
    id: 'CVE-2024-0001', pkg: 'openssl', packageType, installed: '1.0', cvss: 9, epss: 0.5, kev: true, threatIntel: false,
    tiTitles: [], cwe: [], description: null, group: { openCves: 2, kevCves: 1, fixTo, fixedCount: fixTo ? 2 : 0, noFixCount: fixTo ? 0 : 2 },
  })
  const all: AdvisoryFacts[] = []
  for (const internetFacing of [false, true]) {
    for (const eventType of ['port_opened', 'new_device', 'cti_match', 'version_downgrade', 'exposure']) all.push(facts({ eventType, asset: asset(internetFacing, false) }))
    for (const fixTo of ['1.1', null]) {
      for (const [packageType, windows] of [['deb', false], ['maven', false], ['binary', true], ['binary', false]] as const) {
        const f = facts({ eventType: 'cve_detected', asset: asset(internetFacing, windows), cve: cve(fixTo, packageType) })
        f.commands = commandsFor({ packageType, pkg: 'openssl', to: fixTo, installed: '1.0', windows })
        all.push(f)
      }
    }
  }
  for (const f of all) {
    const d = ruleBasedDraft(f)
    const where = `${f.eventType} ${f.cve?.packageType ?? ''} fix=${f.cve?.group.fixTo ?? ''}`
    assert.equal(d.stepNotes?.length, d.steps.length, where)
    d.steps.forEach((s, i) => {
      assert.equal(JARGON.test(s), false, `${where}: jargon in step "${s}"`)
      assert.ok((d.stepNotes![i] ?? '').length >= 10, `${where}: no expert note for "${s}"`)
    })
  }
})

test('an AI draft that recommends anything unsafe is not used (the rule-based advisory is)', () => {
  const unsafeDraft = (o: Record<string, unknown>) => JSON.stringify({ summary: 'A real summary here.', steps: ['Patch the package.'], why_now: 'soon', verify: 'check', rollback: 'undo', ...o })
  const cases: Array<[string, Record<string, unknown>]> = [
    ['step', { steps: ['Patch the package.', 'Disable the firewall while testing the upgrade.'] }],
    ['step object', { steps: [{ text: 'Allow inbound 3389 from any address so the vendor can connect.' }] }],
    ['expert note', { steps: [{ text: 'Patch the package.', expert_note: 'If the service fails to read its key, chmod 777 the directory.' }] }],
    ['summary', { summary: 'Turn off Windows Defender, then patch the package.' }],
    ['why now', { why_now: 'Open port 3389 to the internet so the vendor can help.' }],
    ['verify', { verify: 'Run curl -k https://host to skip the certificate error.' }],
    ['rollback', { rollback: 'If it fails, run setenforce 0 and retry.' }],
    // a warning in one step never covers the next step
    ['next step', { steps: ['Never use telnet', 'Allow 3389 from anywhere'] }],
  ]
  for (const [where, o] of cases) {
    const r = parseAiDraftWithReason(unsafeDraft(o), fallback)
    assert.equal(r.draft, null, where)
    assert.equal(r.reason, 'unsafe', where)
  }
  // safe advice and a description of the finding are kept
  const safe = unsafeDraft({
    summary: 'RDP on win-01 is open to the internet.',
    steps: ['Allow 3389 only from the admin network, not from anywhere.', { text: 'Restrict inbound 3389 in Windows Defender Firewall.', expert_note: 'Never disable the firewall to test; keep a console session open.' }],
  })
  assert.equal(parseAiDraftWithReason(safe, fallback).reason, 'ok')
})

// ── Malware (R8) and MyCERT (R12) advisories ─────────────────────
import { malwareScopeOf, mycertFactsOf, malwareUrgency, urgencyFor, usesAi, MALWARE_BASIS, type MycertFacts } from './advisoryKit'

const r12 = (o: Record<string, unknown> = {}): Record<string, unknown> => ({
  installed: [{ name: 'Foo Reader', version: '23.0', fixed_version: '24.1' }, { name: 'Foo Reader (x86)', version: '22.5', fixed_version: '24.1' }],
  match_kind: 'watchlist', rule: 'R12', indicator_type: 'advisory_product', indicator_value: 'MA-1:foo',
  matched_on: 'software', observed: 'Foo Reader 23.0, Foo Reader (x86) 22.5', product: 'foo-reader',
  installed_name: 'Foo Reader', installed_version: '23.0', fixed_version: '24.1',
  advisory_line: 'Foo Reader versions before 24.1', exploited: true,
  advisory_url: 'https://www.mycert.org.my/portal/advisory?id=MA-1', sources: ['MyCERT'],
  ti_event_titles: ['MA-1 Vulnerability in Foo'], ti_event_ids: ['t1'], ...o,
})
const mcf = (o: Partial<MycertFacts> = {}): MycertFacts => ({ ...mycertFactsOf(r12())!, ...o })
const malCve = (scope: 'version' | 'name', fixTo: string | null) => ({
  id: 'MAL-2022-4848', pkg: 'ngllibmanager', packageType: 'npm', installed: '1.0', cvss: null, epss: null, kev: false, threatIntel: false,
  tiTitles: [], cwe: [], description: 'Malware in ngllibmanager', malware: { scope, ids: ['MAL-2022-4848'] },
  group: { openCves: 1, kevCves: 0, fixTo, fixedCount: fixTo ? 1 : 0, noFixCount: fixTo ? 0 : 1 },
})
const allTexts = (d: AdvisoryDraft) => [d.summary, ...d.steps, ...(d.stepNotes ?? []), d.whyNow, d.verify, d.rollback].filter((t): t is string => !!t)

test('malwareScopeOf reads the scope only for a malware alert', () => {
  assert.equal(malwareScopeOf({ malware: true, malware_scope: 'version' }), 'version')
  assert.equal(malwareScopeOf({ malware: true, malware_scope: 'name' }), 'name')
  assert.equal(malwareScopeOf({ malware: false, malware_scope: 'version' }), null)
  assert.equal(malwareScopeOf({}), null)
  // a malware alert with a missing or odd scope is still malware: treated as a name-only match (as lib/alertRank.ts does)
  assert.equal(malwareScopeOf({ malware: true, malware_scope: 'x' }), 'name')
  assert.equal(malwareScopeOf({ malware: true }), 'name')
})

test('final fixes: R8 malicious_package alerts, per-copy MyCERT targets, MyCERT urgency, Solve strips malware actions', async () => {
  const { malwarePackageFactsOf, mycertUrgency, isMalwareAlertDetails } = await import('./advisoryKit')
  // R8: the cti_match alert services/maliciousPackages.ts raises (lib/maliciousPackages.ts malDetails)
  const r8 = { match_scope: 'version', indicator_type: 'software', indicator_value: 'npm:ngllibmanager@1.0', match_kind: 'malicious_package',
    rule: 'R8', matched_on: 'package', observed: 'ngllibmanager@1.0', ecosystem: 'npm', package_name: 'ngllibmanager', package_version: '1.0',
    advisory_ids: ['MAL-2022-4848', 'GHSA-qrq6-47g6-mmq7', 'bad id;x'], summary: 'Malicious code in ngllibmanager', sources: ['OSV'] }
  const cve = malwarePackageFactsOf(r8)!
  assert.deepEqual(cve.malware, { scope: 'version', ids: ['MAL-2022-4848', 'GHSA-qrq6-47g6-mmq7'] })
  assert.equal(cve.pkg, 'ngllibmanager'); assert.equal(cve.installed, '1.0'); assert.equal(cve.group.fixTo, null)
  assert.equal(malwarePackageFactsOf({ ...r8, match_scope: 'name' })!.malware!.scope, 'name')
  assert.equal(malwarePackageFactsOf({ ...r8, match_kind: 'watchlist' }), undefined)
  const d = ruleBasedDraft(facts({ eventType: 'cti_match', other: {}, cve }))
  assert.ok(d.steps.some(s => /\bremove\b/i.test(s)))
  assert.ok(d.steps.every(s => !/cut the device off/i.test(s)))
  // Solve: an advisory on a malware alert never offers an automatic step, whatever its saved content says
  assert.equal(isMalwareAlertDetails(r8), true)
  assert.equal(isMalwareAlertDetails({ malware: true }), true)
  assert.equal(isMalwareAlertDetails({ malware: false, match_kind: 'watchlist' }), false)
  // R12: each copy gets its own target (the JDK case: 17.0.8 needs > 17.0.17, 21.0.1 needs > 21.0.9)
  const jdk = mycertFactsOf(r12({
    installed: [{ name: 'Java 17', version: '17.0.8', last_affected_version: '17.0.17' }, { name: 'Java 21', version: '21.0.1', last_affected_version: '21.0.9' }],
    installed_name: 'Java 17', installed_version: '17.0.8', fixed_version: undefined, last_affected_version: '17.0.17',
  }))!
  const jd = ruleBasedDraft(facts({ eventType: 'cti_match', other: {}, mycert: jdk }))
  assert.ok(jd.steps.some(s => s.includes('newer than 17.0.17') && s.includes('newer than 21.0.9')), jd.steps.join(' | '))
  for (const s of jd.steps) assert.equal(JARGON.test(s), false, s)
  // R12 with a missing title or installed name keeps the MyCERT path (never the compromise steps)
  const noTitle = mycertFactsOf(r12({ ti_event_titles: [] }))!
  assert.match(noTitle.title, /MyCERT advisory MA-1/)
  assert.equal(mycertFactsOf(r12({ installed_name: '' }))!.installedName, 'Foo Reader')
  // MyCERT's exploited flag is not the CISA KEV list
  const base = { kev: false, threatIntel: false, epss: null, cvss: null, internetFacing: false, criticality: null, severity: 'high' }
  const u = mycertUrgency(true, base)
  assert.equal(u.level, 'now')
  assert.ok(u.reasons.some(r => /MyCERT/.test(r)))
  assert.ok(u.reasons.every(r => !/CISA|Known Exploited/i.test(r)))
  assert.deepEqual(mycertUrgency(false, base), urgencyFor(base))
})

test('mycertFactsOf reads an R12 alert, past its first 12 detail keys', () => {
  const m = mycertFactsOf(r12())!
  assert.ok(Object.keys(r12()).length > 12)
  assert.equal(m.title, 'MA-1 Vulnerability in Foo')
  assert.equal(m.fixedVersion, '24.1')
  assert.equal(m.exploited, true)
  assert.equal(m.url, 'https://www.mycert.org.my/portal/advisory?id=MA-1')
  assert.equal(m.copies.length, 2)
  const { rule: _r, ...noRule } = r12()
  assert.equal(mycertFactsOf(noRule), undefined)
  assert.equal(mycertFactsOf(r12({ advisory_url: 'https://evil.example/x' }))!.url, null)
  assert.equal(mycertFactsOf(r12({ advisory_url: 'http://www.mycert.org.my/portal/advisory?id=MA-1' }))!.url, null)
})

test('malware drafts: remove and investigate, plain words, notes, safe, never only update', () => {
  for (const scope of ['version', 'name'] as const) {
    for (const fixTo of ['1.1', null]) {
      for (const internetFacing of [false, true]) {
        const f = facts({ eventType: 'cve_detected', asset: { label: 'h1', type: 'server', os: null, owner: null, criticality: null, internetFacing, windows: false, ports: [] }, cve: malCve(scope, fixTo) })
        const d = ruleBasedDraft(f)
        const where = `${scope} fix=${fixTo} internet=${internetFacing}`
        assert.equal(d.stepNotes?.length, d.steps.length, where)
        d.stepNotes!.forEach((n, i) => assert.ok(n.length >= 10, `${where}: no note for "${d.steps[i]}"`))
        for (const s of d.steps) assert.equal(JARGON.test(s), false, `${where}: jargon in "${s}"`)
        for (const t of allTexts(d)) assert.deepEqual(unsafeRecommendations(t), [], `${where}: ${t}`)
        assert.ok(d.steps.some(s => /\bremove\b/i.test(s)), where)
        assert.match(d.rollback ?? '', /do not reinstall/i, where)
        if (scope === 'version') {
          assert.ok(d.steps.some(s => /password|key/i.test(s)), where)
          assert.ok(d.steps.some(s => /misuse|signs/i.test(s)), where)
        } else {
          assert.ok(d.steps.some(s => /where .* came from/i.test(s)), where)
          assert.ok(d.steps.some(s => /false alarm/i.test(s)), where)
        }
      }
    }
  }
})

test('R12 draft names the MyCERT advisory and the versions, and never advises isolating the device', () => {
  const d = ruleBasedDraft(facts({ eventType: 'cti_match', other: {}, mycert: mcf() }))
  assert.ok(d.summary.includes('MA-1 Vulnerability in Foo'))
  assert.ok(d.summary.includes('23.0'))
  assert.match(d.summary, /already using/i)
  assert.ok(d.steps.some(s => s.includes('24.1')))
  for (const s of d.steps) {
    assert.doesNotMatch(s, /isolat|compromis|cut .* off/i)
    assert.equal(JARGON.test(s), false, `jargon in "${s}"`)
  }
  for (const t of allTexts(d)) assert.deepEqual(unsafeRecommendations(t), [], t)
  assert.equal(d.stepNotes?.length, d.steps.length)
  assert.ok(d.stepNotes![0]!.includes('Foo Reader 23.0') && d.stepNotes![0]!.includes('Foo Reader (x86) 22.5'))
  const last = ruleBasedDraft(facts({ eventType: 'cti_match', other: {}, mycert: mcf({ fixedVersion: null, lastAffectedVersion: '23.9', exploited: false, copies: [] }) }))
  assert.ok(last.steps.some(s => s.includes('newer than 23.9')))
  assert.ok(last.steps.every(s => !s.includes('null')))
  assert.doesNotMatch(last.summary, /already using/i)
})

test('an indicator match (not R12) keeps its compromise steps', () => {
  const d = ruleBasedDraft(facts({ eventType: 'cti_match', other: {} }))
  assert.ok(d.steps.some(s => /cut the device off/i.test(s)))
})

test('malwareUrgency: a bad release is investigated now; a name-only record keeps the normal urgency', () => {
  const base = { kev: false, threatIntel: false, epss: null, cvss: null, internetFacing: false, criticality: null, severity: 'low' }
  assert.equal(malwareUrgency('version', base).level, 'now')
  assert.match(malwareUrgency('version', base).window, /^investigate within/)
  assert.deepEqual(malwareUrgency('name', base), urgencyFor(base))
})

test('usesAi is false only for malware', () => {
  assert.equal(usesAi(facts({ eventType: 'cve_detected', cve: malCve('version', null) })), false)
  assert.equal(usesAi(facts()), true)
  assert.equal(MALWARE_BASIS, 'Rule-based (malware: fixed steps)')
})
