// Which graph records and problem rules each role may read in chat (kg/typeAccess.ts,
// docs/superpowers/specs/2027-01-02-chatbot-rbac-scope-design.md): the same action as the page that shows them.
import test from 'node:test'
import assert from 'node:assert/strict'
import { PRESETS } from '../lib/actions'
import { TENANT_RULES, TENANT_TYPES, VIEW_ACTIONS, allowedRules, allowedTypes, missingAreasLine, tenantTypeOf, typeRefusal } from './typeAccess'

const T = '11111111-1111-1111-1111-111111111111'
const u = (actions: string[]) => ({ role: 'tenant_user', tenantId: T, actions })

test('every type and rule needs its page action; problem needs at least one rule', () => {
  assert.equal(TENANT_TYPES.length, 24)
  assert.deepEqual(allowedTypes(u(['asset.view'])), ['asset', 'address', 'identifier', 'identification', 'drift', 'software', 'problem'])
  assert.deepEqual(allowedRules(u(['asset.view'])), ['exposed_risky_port'])
  assert.deepEqual(allowedTypes(u(['cti.view'])), [])
  assert.deepEqual(allowedTypes(u(['cti.view', 'alert.view'])).sort(), ['cve', 'event', 'indicator', 'problem'])
  assert.deepEqual(allowedTypes(u(['dashboard.view'])).sort(), ['posture', 'problem', 'status'])
  assert.deepEqual(allowedTypes(u(['breach.view'])), ['breach'])
  assert.deepEqual(allowedTypes(u(['chatbot.use'])), [])
})

test('the Tenant Superadmin and the Platform Superadmin get every type and rule', () => {
  assert.deepEqual(allowedTypes({ role: 'tenant_superadmin', tenantId: T, actions: [] }), [...TENANT_TYPES])
  assert.deepEqual(allowedTypes({ role: 'superadmin', actions: [] }), [...TENANT_TYPES])
  assert.deepEqual(allowedRules({ role: 'superadmin', actions: [] }), [...TENANT_RULES])
  assert.deepEqual(allowedTypes({ role: 'tenant_user', tenantId: null, actions: [...VIEW_ACTIONS] }), [])
})

test('tenantTypeOf reads plural, case and alias spellings, and nothing else', () => {
  for (const [given, want] of [['SBOMs', 'sbom'], [' Agent ', 'agent'], ['dependencies', 'dependency'], ['addresses', 'address'], ['status', 'status'], ['alerts', 'event'], ['Breaches', 'breach'], ['devices', 'asset']] as const) assert.equal(tenantTypeOf(given), want, given)
  for (const x of ['doc', 'route', 'mystery', '']) assert.equal(tenantTypeOf(x), null, x)
})

test('typeRefusal names the missing action labels and says nothing about how many there are', () => {
  assert.equal(typeRefusal('SBOMs', ['asset']), 'Your role doesn\'t include "View SBOMs", so sbom records can\'t be counted. Ask your Tenant Superadmin.')
  assert.match(String(typeRefusal('indicator', [])), /"View threat intelligence" and "View alerts"/)
  assert.match(String(typeRefusal('problem', [])), /problems can't be counted/)
  assert.equal(typeRefusal('sbom', ['sbom']), null)
  assert.equal(typeRefusal('doc', []), null)
  assert.notEqual(typeRefusal('sbom', undefined), null)
})

test('missingAreasLine lists label (area) for each missing view, and is null for full roles', () => {
  const viewerNoSbom = PRESETS.find(p => p.key === 'viewer')!.actions.filter(a => a !== 'sbom.view')
  const line = String(missingAreasLine(u([...viewerNoSbom])))
  assert.match(line, /^This user's role does not include: /)
  assert.match(line, /View SBOMs \(device SBOMs and dependencies\)/)
  assert.match(line, /View the breach register \(the PDPA breach register\)/)
  assert.doesNotMatch(line, /View assets/)
  assert.match(line, /Ask your Tenant Superadmin\." and give nothing else about them\.$/)
  assert.equal(missingAreasLine({ role: 'tenant_superadmin', tenantId: T, actions: [] }), null)
  assert.equal(missingAreasLine({ role: 'superadmin', actions: [] }), null)
})
