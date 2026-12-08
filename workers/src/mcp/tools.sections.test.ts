import test from 'node:test'
import assert from 'node:assert/strict'
import { TOOLS, toolsFor, type ToolContext, type ToolUser } from './tools'
import { PRESETS } from '../lib/actions'

const T = '11111111-1111-1111-1111-111111111111'
const viewer = PRESETS.find(p => p.key === 'viewer')!.actions
const user = (role: string, actions: readonly string[] = viewer): ToolUser => ({ userId: 'u1', role, tenantId: T, actions })
const ctxOf = (u: ToolUser): ToolContext => ({ db: {} as never, env: {} as never, user: u, tenantId: T })
const tool = (n: string) => TOOLS.find(t => t.name === n)!

test('mcp exposes get_section, get_frameworks and lookup_integration', () => {
  for (const n of ['get_section', 'get_frameworks', 'lookup_integration']) assert.ok(tool(n), n)
  const names = toolsFor(user('tenant_user'), { actions: false }).map(t => t.name)
  assert.ok(names.includes('get_section') && names.includes('get_frameworks'))
})

test('mcp get_section enforces the runner permission', async () => {
  // a viewer-level user without the page permission gets the role error, no database touched
  const noAlert = user('tenant_user', viewer.filter(a => a !== 'alert.view'))
  const r = await tool('get_section').run(ctxOf(noAlert), { section: 'alert_rules' }) as { error?: string }
  assert.match(r.error ?? '', /role cannot see that section/)
  const integ = await tool('get_section').run(ctxOf(user('tenant_user')), { section: 'integrations' }) as { error?: string }
  assert.match(integ.error ?? '', /Tenant Superadmin/)
})

test('mcp get_frameworks enforces report.view', async () => {
  const r = await tool('get_frameworks').run(ctxOf(user('tenant_user', viewer.filter(a => a !== 'report.view'))), {}) as { error?: string }
  assert.match(r.error ?? '', /role cannot see that section/)
})

test('mcp lookup_integration is tenant superadmin only', async () => {
  for (const role of ['tenant_user', 'superadmin']) {
    const r = await tool('lookup_integration').run(ctxOf(user(role)), { query: 'web-01' }) as { error?: string }
    assert.match(r.error ?? '', /Tenant Superadmin/, role)
  }
})

test('mcp lists lookup_integration for a tenant superadmin only among tenant roles', () => {
  const all = PRESETS.flatMap(p => p.actions)
  const names = toolsFor(user('tenant_superadmin', [...new Set(all)]), { actions: false }).map(t => t.name)
  assert.ok(names.includes('lookup_integration'))
})

test('mcp get_frameworks takes an optional framework, rmit or pdpa only', async () => {
  const { runTool } = await import('./tools')
  const noReport = ctxOf(user('tenant_user', viewer.filter(a => a !== 'report.view')))
  const bad = await runTool(noReport, tool('get_frameworks'), { framework: 'gdpr' }) as { error?: string }
  assert.equal(bad.error, 'Invalid arguments')
  // Accepted by the schema; the runner then refuses this role before any database call.
  const ok = await runTool(noReport, tool('get_frameworks'), { framework: 'pdpa' }) as { error?: string }
  assert.match(ok.error ?? '', /role cannot see that section/)
})
