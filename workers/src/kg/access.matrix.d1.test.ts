// The permission matrix (docs/superpowers/specs/2027-01-02-chatbot-rbac-scope-design.md): for every view action, a
// role without it gets nothing from that area, whatever graph read it uses (get, search, follow links, count, problems),
// and a role with only it sees exactly that area. Unknown types and rules are hidden from everyone.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedTenant } from '../db/testing/seed'
import { ACTION_BY_KEY } from '../lib/actions'
import { kgQuery, type Q } from './store'
import { accessFor, accessSql, type Access } from './access'
import { countNodes, followLinks, getNode, searchGraphDetailed, type CountResult } from './retrieve'
import { RULE_ACTIONS, TENANT_RULES, TENANT_TYPES, TYPE_ACTIONS, VIEW_ACTIONS, typeRefusal } from './typeAccess'
import type { Env } from '../types'

type T = ReturnType<typeof testDb>
const BAD_RULES = ['problem:unknown', 'problem:norule', 'problem:numrule']

async function world() {
  const t = testDb()
  const A = await seedTenant(t.db)
  const B = await seedTenant(t.db)
  const q = kgQuery(testEnv(t))
  const ins = t.raw.prepare(`INSERT INTO kg_nodes (key, tenant_id, visibility, role_group, type, title, body, props) VALUES (?, ?, 'company', 'analyst', ?, ?, 'matrixword', ?)`)
  const keys: string[] = []
  for (const type of TENANT_TYPES.filter(x => x !== 'problem')) { ins.run(`${type}:1`, A, type, `matrix ${type}`, '{}'); keys.push(`${type}:1`) }
  for (const rule of TENANT_RULES) { ins.run(`problem:${rule}`, A, 'problem', `matrix problem ${rule}`, JSON.stringify({ rule })); keys.push(`problem:${rule}`) }
  ins.run('problem:unknown', A, 'problem', 'matrix problem unknown', JSON.stringify({ rule: 'made_up_rule' }))
  ins.run('problem:norule', A, 'problem', 'matrix problem norule', '{}')
  ins.run('problem:numrule', A, 'problem', 'matrix problem numrule', JSON.stringify({ rule: 5 }))
  ins.run('mystery:1', A, 'mystery', 'matrix mystery', '{}')
  ins.run('asset:b1', B, 'asset', 'matrix asset b', '{}')
  const edge = t.raw.prepare(`INSERT INTO kg_edges (from_key, to_key, relation, tenant_id) VALUES (?, ?, 'REL', ?)`)
  for (const hub of ['asset:1', 'status:1']) for (const k of [...keys, ...BAD_RULES, 'mystery:1']) if (k !== hub) edge.run(hub, k, A)
  return { t, A, B, q, keys }
}

const ALL = [...VIEW_ACTIONS, 'chatbot.use']
const user = (A: string, actions: readonly string[]) => ({ role: 'tenant_user', tenantId: A, actions })
const shows = async (q: Q, a: Access, key: string) => (await getNode(q, a, key)) !== null
const hiddenKeys = (action: string) => [
  ...TENANT_TYPES.filter(x => x !== 'problem' && TYPE_ACTIONS[x]!.includes(action as never)).map(x => `${x}:1`),
  ...TENANT_RULES.filter(r => RULE_ACTIONS[r]!.includes(action as never)).map(r => `problem:${r}`),
]
const expectedOnly = (action: string) => [
  ...TENANT_TYPES.filter(x => x !== 'problem' && TYPE_ACTIONS[x]!.every(k => k === action)).map(x => `${x}:1`),
  ...TENANT_RULES.filter(r => RULE_ACTIONS[r]!.every(k => k === action)).map(r => `problem:${r}`),
].sort()
async function visibleCompanyKeys(q: Q, a: Access, A: string): Promise<string[]> {
  const params: unknown[] = []
  const where = accessSql(a, 'n', params)
  const rows = await q(`SELECT n.key FROM kg_nodes n WHERE n.tenant_id IS NOT NULL AND ${where} ORDER BY n.key`, params)
  void A
  return rows.map(r => String(r.key)).sort()
}

for (const action of VIEW_ACTIONS) {
  test(`without ${action} a role gets nothing from that area`, async () => {
    const { t, A, q } = await world()
    try {
      const a = accessFor(user(A, ALL.filter(k => k !== action)))
      const hidden = hiddenKeys(action)
      const hiddenTypes = TENANT_TYPES.filter(x => TYPE_ACTIONS[x]?.includes(action as never))
      for (const k of hidden) assert.equal(await shows(q, a, k), false, k)
      if (hiddenTypes.length) assert.deepEqual((await searchGraphDetailed(q, {} as Env, a, 'matrixword', { mode: 'keyword', types: hiddenTypes, limit: 25 })).results, [])
      const hub = action === 'asset.view' ? 'status:1' : 'asset:1'
      const linked = (await followLinks(q, a, hub, 1, 60)).map(l => l.node.key)
      assert.ok(linked.length > 0, 'the hub is visible and links somewhere')
      for (const k of hidden) assert.ok(!linked.includes(k), `${k} via follow_links`)
      for (const x of hiddenTypes) {
        assert.equal(((await countNodes(q, a, { type: x })) as CountResult).total, 0, x)
        assert.match(String(typeRefusal(x, a.types)), new RegExp(ACTION_BY_KEY[action].label))
      }
      const groups = ((await countNodes(q, a, { type: 'problem', groupBy: 'rule' })) as CountResult).groups!.map(g => g.value)
      for (const r of TENANT_RULES.filter(r => RULE_ACTIONS[r]!.includes(action as never))) assert.ok(!groups.includes(r), r)
    } finally { t.close() }
  })

  test(`with only ${action} a role sees exactly that area`, async () => {
    const { t, A, q } = await world()
    try {
      assert.deepEqual(await visibleCompanyKeys(q, accessFor(user(A, [action, 'chatbot.use'])), A), expectedOnly(action))
    } finally { t.close() }
  })
}

test('the Tenant Superadmin and the Platform Superadmin with the company picked see every known type and rule', async () => {
  const { t, A, q, keys } = await world()
  try {
    const want = [...keys].sort()
    assert.deepEqual(await visibleCompanyKeys(q, accessFor({ role: 'tenant_superadmin', tenantId: A, actions: [] }), A), want)
    assert.deepEqual(await visibleCompanyKeys(q, accessFor({ role: 'superadmin', tenantId: null, actions: [] }, A), A), want)
  } finally { t.close() }
})

test('an unknown type and an unknown, missing or numeric rule are hidden from every role', async () => {
  const { t, A, q } = await world()
  try {
    const roles = [
      accessFor({ role: 'tenant_superadmin', tenantId: A, actions: [] }),
      accessFor({ role: 'superadmin', tenantId: null, actions: [] }, A),
      accessFor(user(A, ALL)),
    ]
    for (const a of roles) {
      for (const k of ['mystery:1', ...BAD_RULES]) assert.equal(await shows(q, a, k), false, k)
      assert.equal(((await countNodes(q, a, { type: 'mystery' })) as CountResult).total, 0)
      const groups = ((await countNodes(q, a, { type: 'problem', groupBy: 'rule' })) as CountResult).groups!.map(g => g.value)
      for (const bad of ['made_up_rule', null, 5, '5']) assert.ok(!groups.includes(bad as never), String(bad))
    }
  } finally { t.close() }
})
