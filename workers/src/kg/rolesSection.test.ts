import test from 'node:test'
import assert from 'node:assert/strict'
import { rolesView } from './rolesSection'
import { sectionsRunner, sectionCost } from './sections'
import { ACTIONS, PRESETS } from '../lib/actions'
import type { Env } from '../types'

test('roles: the whole catalogue by default, preset counts from lib/actions.ts, within the chat result size', () => {
  const r = rolesView() as any
  assert.deepEqual(r.roles.map((x: any) => x.role), ['Platform Superadmin', 'Tenant Superadmin', 'Tenant user'])
  assert.equal(r.presets.Viewer.count, PRESETS[0]!.actions.length)
  assert.equal(r.presets.Analyst.count, PRESETS[1]!.actions.length)
  assert.equal(r.presets.Operator.count, PRESETS[2]!.actions.length)
  assert.ok(r.presets.Analyst.adds_to_viewer.includes('Close advisories from the assistant'))
  assert.ok(r.in_no_preset.includes('View the breach register'))
  assert.ok(r.in_no_preset.includes('Delete assets'))
  const listed = r.presets.Viewer.actions.length + r.presets.Analyst.adds_to_viewer.length + r.presets.Operator.adds_to_analyst.length + r.in_no_preset.length
  assert.equal(listed, ACTIONS.length)
  assert.ok(JSON.stringify(r).length < 5800, `${JSON.stringify(r).length} chars`)
})

test('roles: value narrows to a preset, a group or an action', () => {
  const viewer = rolesView('Viewer') as any
  assert.equal(viewer.preset, 'Viewer')
  assert.ok(viewer.actions.includes('Download reports'))
  assert.ok(!viewer.actions.includes('Manage alerts'))
  const group = rolesView('alerts') as any
  assert.equal(group.group, 'Alerts')
  assert.ok(group.actions.every((a: any) => a.group === 'Alerts'))
  const close = (rolesView('advisory.close_via_chat') as any).actions[0]
  assert.equal(close.action, 'Close advisories from the assistant')
  assert.deepEqual(close.in_presets, ['Analyst', 'Operator'])
  assert.ok(close.also_grants.includes('Update advisories') && close.also_grants.includes('Use AI assistant'))
  assert.equal(close.platform_superadmin_may, false)
  assert.equal((rolesView('close advisories') as any).actions[0].key, 'advisory.close_via_chat')
  assert.ok((rolesView('zzz nothing') as any).not_found)
})

test('roles: no personal data, and the note says who-holds-what is not here', () => {
  for (const v of [undefined, 'viewer', 'alerts', 'close advisories']) {
    const s = JSON.stringify(rolesView(v))
    assert.ok(!/@|user_id|username|email|password|totp/i.test(s), v ?? 'default')
    assert.match(s, /does not say which person holds/)
  }
})

test('roles via get_section: no queries, needs Use AI assistant, the Platform Superadmin keeps its value', async () => {
  assert.equal(sectionCost('roles'), 0)
  const env = {} as Env
  const tenant = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
  const without = await sectionsRunner(env, { userId: 'u', role: 'tenant_user', tenantId: tenant, actions: ['asset.view'] } as any, null)('roles', {})
  assert.deepEqual(without, { error: 'This user\'s role cannot see that section.' })
  const viewer = await sectionsRunner(env, { userId: 'u', role: 'tenant_user', tenantId: tenant, actions: ['chatbot.use'] } as any, null)('roles', { value: 'operator' }) as any
  assert.equal(viewer.preset, 'Operator')
  const platform = await sectionsRunner(env, { userId: 'p', role: 'superadmin', tenantId: null, actions: [] } as any, null)('roles', { value: 'viewer' }) as any
  assert.equal(platform.preset, 'Viewer')
})
