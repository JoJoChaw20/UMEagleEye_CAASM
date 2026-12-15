import test from 'node:test'
import assert from 'node:assert/strict'
import { accessFor, accessSql, breachAccess } from './access'
import { breachCountRefusal, BREACH_TYPE } from './breachAccess'

const T = '11111111-1111-1111-1111-111111111111'
const ANALYST = ['asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view']

test('breach access follows breach.view, as the breach register page does', () => {
  assert.equal(accessFor({ role: 'tenant_user', tenantId: T, actions: ANALYST }).breach, false)
  assert.equal(accessFor({ role: 'tenant_user', tenantId: T, actions: [...ANALYST, 'breach.view'] }).breach, true)
  assert.equal(accessFor({ role: 'tenant_superadmin', tenantId: T, actions: [] }).breach, true)
  assert.equal(accessFor({ role: 'superadmin', actions: [] }, T).breach, true)
  assert.equal(accessFor({ role: 'tenant_user', actions: [...ANALYST, 'breach.view'] }).breach, false) // no tenant
  assert.equal(breachAccess({ role: 'tenant_user', tenantId: T, actions: ['breach.edit'] }), false)
})

test('accessSql hides breach nodes unless the flag is true (fails closed)', () => {
  const p1: unknown[] = []
  assert.match(accessSql({ tenantId: T, platform: false, analyst: true, none: false }, 'n', p1), /n\.type <> 'breach'/)
  assert.deepEqual(p1, [T])
  assert.match(accessSql({ tenantId: T, platform: false, analyst: true, none: false, breach: false }, 'n', []), /n\.type <> 'breach'/)
  assert.doesNotMatch(accessSql({ tenantId: T, platform: false, analyst: true, none: false, breach: true }, 'n', []), /<> 'breach'/)
  assert.equal(accessSql({ tenantId: null, platform: false, analyst: false, none: true, breach: true }, 'n', []), 'false')
})

test('breachCountRefusal refuses a count without breach.view', () => {
  const a = { tenantId: T, platform: false, analyst: true, none: false }
  assert.match(String(breachCountRefusal('breach', a)), /cannot see the breach register/)
  assert.equal(breachCountRefusal('breach', { ...a, breach: true }), null)
  assert.equal(breachCountRefusal('asset', a), null)
  assert.equal(BREACH_TYPE, 'breach')
})

test('the gate only adds the breach filter: scopes, role filter and parameters are as before', () => {
  // The exact strings accessSql returned before the breach flag existed.
  const before = "(((n.tenant_id IS NULL AND n.visibility = 'all_staff') OR n.tenant_id = ?1))"
  const beforeOwner = "(((n.tenant_id IS NULL AND n.visibility = 'all_staff') OR n.tenant_id = ?1) AND n.role_group = 'all')"
  const beforePlatform = "(((n.tenant_id IS NULL AND n.visibility = 'all_staff') OR (n.tenant_id IS NULL AND n.visibility = 'platform')))"
  const p: unknown[] = []
  assert.equal(accessSql({ tenantId: T, platform: false, analyst: true, none: false, breach: true }, 'n', p), before)
  assert.deepEqual(p, [T])
  assert.equal(accessSql({ tenantId: T, platform: false, analyst: false, none: false, breach: true }, 'n', []), beforeOwner)
  assert.equal(accessSql({ tenantId: null, platform: true, analyst: true, none: false, breach: true }, 'n', []), beforePlatform)
  // Without the flag, the same condition with one more AND that removes only type 'breach' (type is NOT NULL).
  const q: unknown[] = []
  assert.equal(accessSql({ tenantId: T, platform: false, analyst: true, none: false }, 'n', q), before.slice(0, -1) + " AND n.type <> 'breach')")
  assert.deepEqual(q, [T])
  assert.equal(accessSql({ tenantId: T, platform: false, analyst: false, none: false }, 'n', []), beforeOwner.slice(0, -1) + " AND n.type <> 'breach')")
  // A later parameter keeps its number: the filter adds no parameter.
  const r: unknown[] = ['performance_window']
  assert.match(accessSql({ tenantId: T, platform: false, analyst: true, none: false }, 'n', r), /n\.tenant_id = \?2/)
  assert.deepEqual(r, ['performance_window', T])
})

test('breach.view without analyst access gives no breach nodes (analyst AND breach.view)', () => {
  const owner = { role: 'tenant_user', tenantId: T, actions: ['asset.view', 'alert.view', 'advisory.view', 'breach.view'] }
  const a = accessFor(owner)
  assert.equal(a.analyst, false)
  assert.equal(a.breach, false)
  assert.match(accessSql(a, 'n', []), /n\.type <> 'breach'/)
  assert.match(String(breachCountRefusal('breach', a)), /cannot see the breach register/)
})

test('breachCountRefusal also refuses other spellings of breach, and says what access is needed', () => {
  const a = { tenantId: T, platform: false, analyst: true, none: false }
  for (const type of ['Breach', 'breaches', ' BREACH ', 'Breaches', 'breachs']) {
    assert.match(String(breachCountRefusal(type, a)), /cannot see the breach register/, type)
    assert.equal(breachCountRefusal(type, { ...a, breach: true }), null, type)
  }
  const message = String(breachCountRefusal('breach', a))
  assert.match(message, /analyst access/)
  assert.match(message, /breach\.view/)
  assert.doesNotMatch(message, /\d/) // says nothing about how many breaches there are
  for (const type of ['asset', 'event', 'advisory', 'breachx', 'nobreach', 'bre']) assert.equal(breachCountRefusal(type, a), null, type)
})

test('a picked company in upper case is lower-cased once in accessFor, so every caller sees the text id D1 stores', () => {
  const upper = T.toUpperCase()
  const a = accessFor({ role: 'superadmin', actions: [] }, upper)
  assert.equal(a.tenantId, T)
  const params: unknown[] = []
  assert.match(accessSql(a, 'n', params), /n\.tenant_id = \?1/)
  assert.deepEqual(params, [T])
  assert.equal(accessFor({ role: 'superadmin', actions: [] }, 'not-a-uuid').tenantId, null)
  assert.equal(accessFor({ role: 'tenant_user', tenantId: T, actions: ANALYST }, upper).tenantId, T, 'a company user keeps their own company, whatever is picked')
})
