import test from 'node:test'
import assert from 'node:assert/strict'
import { buildFixPlan } from './fixPlan'
import type { AdvisoryContent, AdvisoryStep } from './advisoryContent'

const content = (steps: AdvisoryStep[]): AdvisoryContent => ({
  summary: 'sum', why_now: null, steps, verify: 'check it', rollback: null, confidence: 'high', sources: [] as never, basis: 'b', version: 1,
})

test('auto step with a valid action gets a command and rollback', () => {
  const p = buildFixPlan(content([{ id: 's1', text: 'Block 8080', kind: 'auto', risk: 'medium', action: { key: 'firewall.block_port', params: { port: 8080, protocol: 'tcp', direction: 'inbound' } } }]), 'linux')
  assert.equal(p.catalog_version, 1)
  assert.equal(p.advisory_summary, 'sum')
  assert.equal(p.verify, 'check it')
  assert.deepEqual(p.steps[0], { id: 's1', text: 'Block 8080', kind: 'auto', risk: 'medium', needs_reboot: false, action_key: 'firewall.block_port',
    params: { port: 8080, protocol: 'tcp', direction: 'inbound' }, command: ['sudo ufw deny in 8080/tcp'], rollback: 'sudo ufw delete deny in 8080/tcp', reason: null })
})

test('manual and external steps keep reason and carry no command', () => {
  const p = buildFixPlan(content([
    { id: 's1', text: 'Read the notes', kind: 'manual', risk: 'low' },
    { id: 's2', text: 'Vendor patch', kind: 'external', risk: 'low', reason: 'No agent.', action: { key: 'pkg.upgrade', params: { manager: 'apt', package: 'openssl', version: '3' } }, device_blocked: true },
  ]), 'linux')
  assert.equal(p.steps[0]!.command, null); assert.equal(p.steps[0]!.action_key, null)
  assert.equal(p.steps[1]!.command, null); assert.equal(p.steps[1]!.reason, 'No agent.'); assert.equal(p.steps[1]!.kind, 'external')
})

test('a refused catalog step becomes external with the refusal as reason', () => {
  const p = buildFixPlan(content([
    { id: 's1', text: 'Stop sshd', kind: 'auto', risk: 'high', action: { key: 'service.stop_disable', params: { service: 'sshd' } } },
    { id: 's2', text: 'Patch', kind: 'auto', risk: 'medium', needs_reboot: true, action: { key: 'os.updates.apply', params: { scope: 'kb', kb: 'KB1234567' } } },
  ]), 'windows')
  for (const s of p.steps) { assert.equal(s.kind, 'external'); assert.equal(s.command, null); assert.ok(s.reason && s.reason.length > 5) }
  assert.equal(p.steps[1]!.needs_reboot, true)
})

test('unknown OS turns OS-specific steps external, never a guessed command', () => {
  const p = buildFixPlan(content([{ id: 's1', text: 'Check', kind: 'auto', risk: 'low', action: { key: 'check.port', params: { port: 80 } } }]), 'unknown')
  assert.equal(p.steps[0]!.kind, 'external'); assert.equal(p.steps[0]!.command, null); assert.match(p.steps[0]!.reason!, /OS/)
})

test('content with no steps array gives an empty plan', () => {
  const p = buildFixPlan({ ...content([]), steps: undefined as never }, 'linux')
  assert.deepEqual(p.steps, [])
})

test('a udp port block carries the protocol into the command and the rollback', () => {
  const p = buildFixPlan(content([{ id: 's1', text: 'Block 5353', kind: 'auto', risk: 'medium', action: { key: 'firewall.block_port', params: { port: 5353, protocol: 'udp', direction: 'inbound' } } }]), 'linux')
  assert.equal(p.steps[0]!.params!.protocol, 'udp')
  assert.deepEqual(p.steps[0]!.command, ['sudo ufw deny in 5353/udp'])
  assert.equal(p.steps[0]!.rollback, 'sudo ufw delete deny in 5353/udp')
})
