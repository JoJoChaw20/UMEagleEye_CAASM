// A fix check (verification playbook run) as a knowledge-graph node (kg/extract.ts extractFixCheck, Plan A): the
// tenant's own fix history, linked to the advisory and the device, so the chat can say what worked before.
import test from 'node:test'
import assert from 'node:assert/strict'
import { extractFixCheck } from './extract'

const T = '22222222-2222-2222-2222-222222222222'
const base = {
  run_id: 'aaaaaaaa-1111-4111-8111-111111111111', tenant_id: T, playbook_id: 'verify-package-cve', playbook_name: 'Verify package CVE fix',
  target_id: 'bbbbbbbb-2222-4222-8222-222222222222', event_id: 'cccccccc-3333-4333-8333-333333333333', asset_id: 'dddddddd-4444-4444-8444-444444444444',
  status: 'completed', outcome: 'closed', auto_started: 1, started_at: new Date('2026-12-19T01:00:00Z'), completed_at: new Date('2026-12-20T01:00:00Z'),
  resurfaced_at: new Date('2027-01-05T01:00:00Z'), event_type: 'cve_detected', severity: 'high', hostname: 'web-01', ip_address: '10.0.0.5', cve_id: 'CVE-2026-0001',
}

test('a finished fix check: what was checked, where, how it ended, and that the problem came back', () => {
  const d = extractFixCheck(base)
  assert.equal(d.nodes.length, 1)
  const n = d.nodes[0]!
  assert.equal(n.key, `fix_check:${base.run_id}`)
  assert.equal(n.type, 'fix_check')
  assert.equal(n.tenantId, T)
  assert.match(n.body, /Verify package CVE fix/)
  assert.match(n.body, /web-01/)
  assert.match(n.body, /CVE-2026-0001/)
  assert.match(n.body, /fixed: the problem was gone.*2026-12-20/)
  assert.match(n.body, /started automatically/)
  assert.match(n.body, /came back on 2027-01-05/)
  assert.deepEqual(d.edges.map((e) => [e.relation, e.to]).sort(), [['CHECKS', `advisory:${base.target_id}`], ['ON_ASSET', `asset:${base.asset_id}`]])
  assert.ok(d.edges.every((e) => e.tenantId === T))
})

test('a fix that did not work, and one still going, read differently; no tenant gives nothing', () => {
  assert.match(extractFixCheck({ ...base, outcome: 'still_detected', resurfaced_at: null, auto_started: 0 }).nodes[0]!.body, /the problem was still there: the fix didn't work/)
  const going = extractFixCheck({ ...base, status: 'waiting_approval', outcome: null, completed_at: null, resurfaced_at: null }).nodes[0]!.body
  assert.match(going, /waiting for approval/)
  assert.doesNotMatch(going, /came back/)
  assert.equal(extractFixCheck({ ...base, tenant_id: null }).nodes.length, 0)
})
