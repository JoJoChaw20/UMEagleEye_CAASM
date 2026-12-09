import test from 'node:test'
import assert from 'node:assert/strict'
import { TOOLS, toolsFor, runTool, type ToolContext, type ToolUser } from './tools'
import { PRESETS } from '../lib/actions'

const T = '11111111-1111-1111-1111-111111111111'
const viewer = PRESETS.find(p => p.key === 'viewer')!.actions
const user = (role: string, actions: readonly string[] = viewer): ToolUser => ({ userId: 'u1', role, tenantId: T, actions })
const ctxOf = (u: ToolUser): ToolContext => ({ db: {} as never, env: {} as never, user: u, tenantId: T })
const tool = (n: string) => TOOLS.find(t => t.name === n)!

test('mcp exposes list_integration', () => {
  assert.ok(tool('list_integration'))
  const d = tool('list_integration').description
  assert.ok(d.includes('Azure ids are shown as resource-group/vm-name.'))
  assert.ok(d.includes('When the result says it is not complete, say so.'))
  assert.ok(!d.includes('count_nodes'), 'MCP has no count_nodes')
  assert.ok(d.includes('Tenant Superadmin only'))
})

test('mcp list_integration is tenant superadmin only', async () => {
  for (const role of ['tenant_user', 'superadmin']) {
    const r = await tool('list_integration').run(ctxOf(user(role)), { integration: 'aws' }) as { error?: string }
    assert.match(r.error ?? '', /Tenant Superadmin/, role)
  }
})

test('mcp list_integration rejects a bad filter', async () => {
  const r = await runTool(ctxOf(user('tenant_superadmin')), tool('list_integration'), { integration: 'aws', filter: 'x' }) as { error?: string }
  assert.equal(r.error, 'Invalid arguments')
})

test('mcp lists list_integration for a tenant superadmin', () => {
  const all = PRESETS.flatMap(p => p.actions)
  const names = toolsFor(user('tenant_superadmin', [...new Set(all)]), { actions: false }).map(t => t.name)
  assert.ok(names.includes('list_integration'))
})

test('only chatbot.use still gets the four open tools', () => {
  const n = toolsFor(user('tenant_user', ['chatbot.use']), { actions: false }).map(t => t.name)
  assert.deepEqual(n.sort(), ['get_cve_coverage', 'get_security_overview', 'lookup_attack_technique', 'lookup_cwe'])
})
