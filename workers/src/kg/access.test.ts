import test from 'node:test'
import assert from 'node:assert/strict'
import { accessFor, accessSql } from './access'
import { MIGRATION_ACTIONS } from '../lib/actions'

const ADMIN = { role: 'tenant_user', actions: MIGRATION_ACTIONS.tenant_admin }

const T = '11111111-1111-1111-1111-111111111111'

test('company staff never get platform nodes', () => {
  const params: unknown[] = []
  const sql = accessSql(accessFor({ ...ADMIN, tenantId: T }), 'n', params)
  assert.ok(!sql.includes("'platform'"))
  assert.equal(params[0], T)
})

test('accessSql filters company rows by the role\'s types and rules, with 3 parameters', () => {
  const p: unknown[] = []
  const a = { tenantId: T, platform: false, analyst: true, none: false, types: ['asset', 'problem'], rules: ['exposed_risky_port'] }
  assert.equal(accessSql(a, 'n', p), "(((n.tenant_id IS NULL AND n.visibility = 'all_staff') OR (n.tenant_id = ?1 AND n.type IN (SELECT value FROM json_each(?2)) AND (n.type <> 'problem' OR json_extract(n.props,'$.rule') IN (SELECT value FROM json_each(?3))))) AND n.type <> 'breach')")
  assert.deepEqual(p, [T, '["asset","problem"]', '["exposed_risky_port"]'])
  const r: unknown[] = ['performance_window']
  assert.match(accessSql(a, 'n', r), /n\.tenant_id = \?2 AND n\.type IN \(SELECT value FROM json_each\(\?3\)\)/)
  assert.deepEqual(r.slice(0, 2), ['performance_window', T])
})

test('an Access without types or with none sees no company rows and binds nothing', () => {
  for (const types of [undefined, []]) {
    const p: unknown[] = []
    assert.doesNotMatch(accessSql({ tenantId: T, platform: false, analyst: false, none: false, types }, 'n', p), /tenant_id = \?/)
    assert.deepEqual(p, [])
  }
})

test('accessSql never filters by role_group', () => {
  assert.doesNotMatch(accessSql(accessFor({ role: 'tenant_user', tenantId: T, actions: ['dashboard.view'] }), 'n', []), /role_group/)
  assert.doesNotMatch(accessSql(accessFor({ role: 'tenant_user', actions: MIGRATION_ACTIONS.business_owner, tenantId: T }), 'n', []), /role_group/)
})

test('a superadmin with no company picked sees shared knowledge only', () => {
  const params: unknown[] = []
  const sql = accessSql(accessFor({ role: 'superadmin', actions: [] }), 'n', params)
  assert.ok(sql.includes("'platform'"))
  assert.ok(!sql.includes('n.tenant_id = $'))
  assert.deepEqual(params, [])
})

test('a superadmin with a picked company sees that company', () => {
  const params: unknown[] = []
  accessSql(accessFor({ role: 'superadmin', actions: [] }, T), 'n', params)
  assert.equal(params[0], T)
})

test('a user with no company sees nothing', () => {
  assert.equal(accessSql(accessFor({ ...ADMIN }), 'n', []), 'false')
})

test('a non-superadmin cannot pick another company', () => {
  const other = '22222222-2222-2222-2222-222222222222'
  const params: unknown[] = []
  accessSql(accessFor({ ...ADMIN, tenantId: T }, other), 'n', params)
  assert.equal(params[0], T)
})
