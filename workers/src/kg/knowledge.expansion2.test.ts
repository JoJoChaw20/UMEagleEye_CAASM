import { test } from 'node:test'
import assert from 'node:assert/strict'
import { KNOWLEDGE, entryProblems, searchKnowledge } from './knowledge'

const NEW = () => KNOWLEDGE.filter(e => Number(e.id.slice(3)) >= 193)
const top = (q: string, n = 4) => searchKnowledge(q, [], n)

test('expansion 2 batch A: ten entries on ransomware, backup, phishing, email and log4j follow the rules', () => {
  const a = NEW().filter(e => Number(e.id.slice(3)) <= 202)
  assert.equal(a.length, 10)
  for (const e of a) assert.equal(entryProblems(e), null)
  const n = (t: string) => a.filter(e => e.tags.includes(t)).length
  assert.ok(n('ransomware') >= 2 && n('backup') >= 2 && n('phishing') >= 2 && n('email') >= 3 && n('log4j') >= 1)
  for (const t of ['spf', 'dkim', 'dmarc']) assert.ok(n(t) >= 1, t)
  assert.equal(new Set(KNOWLEDGE.map(e => e.id)).size, KNOWLEDGE.length)
})

test('expansion 2 batch A: the questions find them', () => {
  assert.ok(top('how do we recover from ransomware without paying').some(e => e.tags.includes('ransomware')))
  assert.ok(top('offline immutable backups tested restore').some(e => e.tags.includes('backup') && Number(e.id.slice(3)) >= 193))
  assert.ok(top('set up DMARC SPF DKIM for our email domain', 3).some(e => e.tags.includes('dmarc')))
  assert.ok(top('how can staff spot a phishing email').some(e => e.tags.includes('phishing')))
  assert.ok(top('is log4shell CVE-2021-44228 still a risk').some(e => e.tags.includes('log4j')))
})

test('expansion 2 batch B: ten entries on directory, containers, databases and end-of-life follow the rules', () => {
  const b = NEW().filter(e => { const n = Number(e.id.slice(3)); return n >= 203 && n <= 212 })
  assert.equal(b.length, 10)
  for (const e of b) assert.equal(entryProblems(e), null)
  const n = (t: string) => b.filter(e => e.tags.includes(t)).length
  assert.ok(n('active-directory') >= 2 && n('entra-id') >= 1 && n('kubernetes') >= 1 && (n('docker') + n('containers')) >= 2)
  assert.ok(n('postgresql') >= 1 && n('mysql') >= 1 && n('mssql') >= 1 && n('end-of-life') >= 1)
})

test('expansion 2 batch B: the questions find them', () => {
  assert.ok(top('harden active directory domain admins tiering').some(e => e.tags.includes('active-directory')))
  assert.ok(top('should I run docker containers as root').some(e => e.tags.includes('docker') || e.tags.includes('containers')))
  assert.ok(top('kubernetes RBAC and pod security').some(e => e.tags.includes('kubernetes')))
  assert.ok(top('postgresql pg_hba.conf hardening scram').some(e => e.tags.includes('postgresql') && Number(e.id.slice(3)) >= 193))
  assert.ok(top('what to do about end of life Windows Server 2012').some(e => e.tags.includes('end-of-life')))
})

test('expansion 2 batch C: ten entries on VPN, wireless, zero trust, EDR and SIEM logging follow the rules', () => {
  const c = NEW().filter(e => { const n = Number(e.id.slice(3)); return n >= 213 && n <= 222 })
  assert.equal(c.length, 10)
  for (const e of c) assert.equal(entryProblems(e), null)
  const n = (t: string) => c.filter(e => e.tags.includes(t)).length
  assert.ok(n('vpn') >= 2 && n('wireless') >= 2 && n('zero-trust') >= 2 && n('edr') >= 2 && n('siem') >= 1)
  assert.ok(n('logging') >= 1)
  for (const e of c.filter(e => e.tags.includes('vpn'))) assert.ok(!e.tags.includes('rdp'), e.id)
  assert.equal(new Set(KNOWLEDGE.map(e => e.id)).size, KNOWLEDGE.length)
})

test('expansion 2 batch C: the questions find them', () => {
  assert.ok(top('what is zero trust architecture').some(e => e.tags.includes('zero-trust')))
  assert.ok(top('secure our office wifi WPA3').some(e => e.tags.includes('wireless')))
  assert.ok(top('which logs should we send to the SIEM and how long to keep them').some(e => e.tags.includes('siem')))
  assert.ok(top('harden the remote access VPN gateway').some(e => e.tags.includes('vpn') && Number(e.id.slice(3)) >= 213))
  assert.ok(top('VPN vs RD Gateway for remote desktop').map(e => e.id).includes('kb-082'))
})

test('expansion 2 batch D: ten entries on OT/ICS, API security, CVSS/EPSS, ATT&CK use, risk acceptance and asset criticality follow the rules', () => {
  const d = NEW().filter(e => { const n = Number(e.id.slice(3)); return n >= 223 && n <= 232 })
  assert.equal(d.length, 10)
  for (const e of d) assert.equal(entryProblems(e), null)
  const n = (t: string) => d.filter(e => e.tags.includes(t)).length
  assert.ok(n('ot') + n('ics') >= 2 && n('api') >= 2 && (n('epss') + n('cvss')) >= 2)
  assert.ok(n('attack') >= 1 && n('mitre') >= 1 && n('risk-acceptance') >= 2 && n('asset-criticality') >= 1)
  assert.ok(KNOWLEDGE.length >= 232)
  // ids run kb-001 to the last with no gap (entries are only ever appended)
  KNOWLEDGE.forEach((e, i) => assert.equal(e.id, `kb-${String(i + 1).padStart(3, '0')}`))
  assert.equal(new Set(KNOWLEDGE.map(e => e.id)).size, KNOWLEDGE.length)
})

test('expansion 2 batch D: the questions find them', () => {
  assert.ok(top('how do we secure PLCs and SCADA').some(e => e.tags.includes('ot') || e.tags.includes('ics')))
  assert.ok(top('OWASP API top 10 broken object level authorization').some(e => e.tags.includes('api')))
  assert.ok(top('who should sign off accepting a risk we cannot patch').some(e => e.tags.includes('risk-acceptance') && Number(e.id.slice(3)) >= 223))
  assert.ok(top('how do I decide which assets are business critical').some(e => e.tags.includes('asset-criticality')))
  assert.ok(top('what changed in CVSS 4.0').some(e => e.tags.includes('cvss') && Number(e.id.slice(3)) >= 223))
})
