import test from 'node:test'
import assert from 'node:assert/strict'
import { extractAsset, extractEvent } from './extract'

const T = '11111111-1111-4111-8111-111111111111'
const ev = (event_type: string, details: Record<string, unknown>) => extractEvent({
  tenant_id: T, event_id: 'e1', asset_id: 'a1', event_type, severity: 'high', status: 'open', hostname: 'web-01',
  ip_address: '10.0.0.5', timestamp: '2026-12-01T00:00:00Z', occurrences: 1, details,
})
const body = (d: ReturnType<typeof extractEvent>) => d.nodes[0]!.body

test('event facts: an exposure alert carries its rule, title, fix and scalar evidence', () => {
  const b = body(ev('exposure', { rule: 'rdp_no_nla', port: 3389, title: 'RDP without Network Level Authentication',
    fix: 'Require Network Level Authentication for Remote Desktop.', evidence: { nla: false, banner: 'x', nested: { a: 1 } } }))
  assert.match(b, /rule: rdp_no_nla/)
  assert.match(b, /title: RDP without Network Level Authentication/)
  assert.match(b, /fix: Require Network Level Authentication for Remote Desktop\./)
  assert.match(b, /evidence: nla=false, banner=x/)
  assert.doesNotMatch(b, /nested/)
})

test('event facts: a baseline alert lists its failed checks and the score against the target', () => {
  const b = body(ev('security_baseline', { percent: 72, target: 95, failed_checks: [
    { id: 'bitlocker', label: 'Disk encryption (BitLocker) on', area: 'data', found: 'off' },
    { id: 'llmnr', label: 'LLMNR turned off', area: 'network', found: 'on' },
  ] }))
  assert.match(b, /percent: 72/)
  assert.match(b, /target: 95/)
  assert.match(b, /failed checks: Disk encryption \(BitLocker\) on \(found off\); LLMNR turned off \(found on\)/)
})

test('event facts: OS patch alerts carry build, latest build, KB, behind since, updates and restart', () => {
  const w = body(ev('os_patch_missing', { patch_status: 'behind', product: 'Windows 11 24H2', build: '26100.1000', latest_build: '26100.2894',
    kb: 'KB5050009', behind_since: '2026-10-14', cves: 12, critical: 2, exploited: 1, missing: [{ kb: 'KB1' }] }))
  assert.match(w, /latest build: 26100\.2894/)
  assert.match(w, /behind since: 2026-10-14/)
  assert.match(w, /critical: 2/)
  const l = body(ev('os_patch_missing', { platform: 'linux', patch_status: 'behind', product: 'Ubuntu 22.04', updates: 14,
    packages: ['openssl', 'openssh-server'], restart_pending: true }))
  assert.match(l, /updates: 14/)
  assert.match(l, /packages: openssl, openssh-server/)
  assert.match(l, /restart pending: true/)
})

test('event CVEs: a vulnerable-service alert links its CVEs (details.cves), KEV first as stored', () => {
  const d = ev('vulnerable_service', { product: 'openssh', version: '8.9p1', port: 22, cve_count: 2, max_cvss: 8.1, kev: true,
    cves: [{ id: 'CVE-2024-6387', cvss: 8.1, kev: true }, { id: 'cve-2023-48795', cvss: 5.9 }] })
  const cves = d.nodes.filter(n => n.type === 'cve').map(n => n.title)
  assert.deepEqual(cves, ['CVE-2024-6387', 'CVE-2023-48795'])
  assert.match(d.nodes.find(n => n.title === 'CVE-2024-6387')!.body, /CVSS 8\.1\. Known exploited \(CISA KEV\)\./)
  assert.equal(d.edges.filter(e => e.relation === 'ABOUT_CVE').length, 2)
})

test('event CVEs: a numeric cves count (OS patch alerts) adds no CVE nodes', () => {
  assert.equal(ev('os_patch_missing', { cves: 12 }).nodes.filter(n => n.type === 'cve').length, 0)
})

test('event facts: an investigated new device carries what the targeted scan found', () => {
  const b = body(ev('new_device', { source: 'passive_scan', investigation: { status: 'completed', os: 'Linux 5.x', hostname: 'cam-3',
    open_ports: [{ port: 80, service: 'http' }, { port: 554, service: 'rtsp' }] } }))
  assert.match(b, /investigation: completed; OS Linux 5\.x; hostname cam-3; open ports 80 \(http\), 554 \(rtsp\)/)
})

const asset = (over: Record<string, unknown> = {}) => extractAsset({
  tenant_id: T, asset_id: 'a1', hostname: 'web-01', ip_address: '10.0.0.5', device_type: 'server', criticality_score: 5,
  source: 'agent', in_my_assets: true, ...over,
}).nodes[0]!

test('asset: an asset without an IP never says "IP null"', () => {
  const n = asset({ ip_address: null })
  assert.doesNotMatch(n.body, /IP null/)
  assert.match(n.body, /no IP address recorded/)
})

test('asset: inventory fields reach the chatbot', () => {
  const n = asset({ serial_number: 'SN123', model: 'PowerEdge R650', asset_tag: 'UM-0042', location: 'Data centre A', department: 'IT',
    tags: ['prod', 'pci'], lifecycle: 'in_use', network_location: { switch: 'core-sw1', port: 'Gi1/0/12', vlan: 20 } })
  for (const re of [/Serial SN123/, /Model PowerEdge R650/, /Asset tag UM-0042/, /Location: Data centre A/, /Department: IT/, /Tags: prod, pci/,
    /Lifecycle: in use/, /Connected to switch core-sw1 port Gi1\/0\/12, VLAN 20/]) assert.match(n.body, re)
  assert.equal(n.props.inService, true)
})

test('asset: retired or archived assets are marked out of service', () => {
  assert.equal(asset({ lifecycle: 'retired' }).props.inService, false)
  assert.match(asset({ lifecycle: 'retired' }).body, /Lifecycle: retired/)
  assert.equal(asset({ archived_at: '2026-11-01T00:00:00Z' }).props.inService, false)
  assert.match(asset({ archived_at: '2026-11-01T00:00:00Z' }).body, /Archived/)
})
