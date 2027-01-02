import test from 'node:test'
import assert from 'node:assert/strict'
import { z } from 'zod'
import { intelRunner, intelTenant } from './intelRunner'
import { INTEL_TOOLS } from '../mcp/intel'
import { canUse, type ToolDef } from '../mcp/tools'
import type { Env } from '../types'

const T = '11111111-1111-1111-1111-111111111111'
const env = {} as unknown as Env

test('intel tenant comes from the user, never the model; the superadmin only with a valid picked tenant', () => {
  assert.equal(intelTenant({ userId: 'u', role: 'tenant_user', tenantId: T, actions: [] }, 'ffffffff-ffff-ffff-ffff-ffffffffffff'), T)
  assert.equal(intelTenant({ userId: 'u', role: 'superadmin', tenantId: null, actions: [] }, T), T)
  assert.equal(intelTenant({ userId: 'u', role: 'superadmin', tenantId: null, actions: [] }, "x' OR 1=1"), undefined)
  assert.equal(intelTenant({ userId: 'u', role: 'tenant_user', tenantId: null, actions: [] }, T), undefined)
})

test('intel runner refuses unknown tools, roles without access and bad arguments before any database use', async () => {
  const noChat = intelRunner(env, { userId: 'u', role: 'tenant_user', tenantId: T, actions: ['asset.view'] }, null)
  assert.match(JSON.stringify(await noChat('lookup_cve', { cve_id: 'CVE-2024-3094' })), /cannot use that lookup/)
  const analyst = intelRunner(env, { userId: 'u', role: 'tenant_superadmin', tenantId: T, actions: [] }, null)
  assert.match(JSON.stringify(await analyst('lookup_cve', { cve_id: 'not-a-cve' })), /Invalid arguments/)
  assert.match(JSON.stringify(await analyst('lookup_cve', { cve_id: 'CVE-2024-3094', extra: 1 })), /Invalid arguments/)
  assert.match(JSON.stringify(await analyst('nope' as never, {})), /Unknown lookup/)
})

test('intel runner answers bundled CWE and ATT&CK lookups with no network or database', async () => {
  const run = intelRunner(env, { userId: 'u', role: 'tenant_user', tenantId: T, actions: ['chatbot.use'] }, null)
  const cwe = await run('lookup_cwe', { cwe_id: 'CWE-79' }) as { url?: string }
  assert.equal(cwe.url, 'https://cwe.mitre.org/data/definitions/79.html')
  const attack = await run('lookup_attack_technique', { query: 'T1190' }) as { url?: string }
  assert.equal(attack.url, 'https://attack.mitre.org/techniques/T1190/')
})

const fakeCve = { name: 'lookup_cve', title: '', description: '', access: 'analyst', input: { cve_id: z.string() },
  run: async (_c: unknown, a: { cve_id: string }) => ({ cve_id: a.cve_id, in_this_organisation: { open_alerts: 2, affected_assets: 1 } }) } as unknown as ToolDef

test('chat lookup_cve: any chatbot user; organisation counts only with alert.view and asset.view', async () => {
  const chatOnly = await intelRunner(env, { userId: 'u', role: 'tenant_user', tenantId: T, actions: ['chatbot.use'] }, null, [fakeCve])('lookup_cve', { cve_id: 'CVE-2024-3094' }) as Record<string, unknown>
  assert.equal(chatOnly.cve_id, 'CVE-2024-3094')
  assert.equal('in_this_organisation' in chatOnly, false)
  const both = await intelRunner(env, { userId: 'u', role: 'tenant_user', tenantId: T, actions: ['chatbot.use', 'alert.view', 'asset.view'] }, null, [fakeCve])('lookup_cve', { cve_id: 'CVE-2024-3094' }) as Record<string, unknown>
  assert.deepEqual(both.in_this_organisation, { open_alerts: 2, affected_assets: 1 })
  const alertOnly = await intelRunner(env, { userId: 'u', role: 'tenant_user', tenantId: T, actions: ['chatbot.use', 'alert.view'] }, null, [fakeCve])('lookup_cve', { cve_id: 'CVE-2024-3094' }) as Record<string, unknown>
  assert.equal('in_this_organisation' in alertOnly, false)
  assert.match(JSON.stringify(await intelRunner(env, { userId: 'u', role: 'tenant_user', tenantId: T, actions: [] }, null, [fakeCve])('lookup_cve', { cve_id: 'CVE-2024-3094' })), /cannot use that lookup/)
})

test('MCP keeps lookup_cve analyst-only', () => {
  assert.equal(canUse(INTEL_TOOLS.find(t => t.name === 'lookup_cve')!, { userId: 'u', role: 'tenant_user', tenantId: T, actions: ['chatbot.use'] }), false)
})
