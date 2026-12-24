// get_advisory_fix_plan: tenant scope, the Solve switch, permission and the plan itself.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { TOOLS, toolsFor, runTool, type ToolContext, type ToolUser } from './tools'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { advisories, agents, events, tenants } from '../db/schema.d1'
import { PRESETS } from '../lib/actions'

const NAME = 'get_advisory_fix_plan'
const tool = TOOLS.find(t => t.name === NAME)!
const preset = (k: string) => PRESETS.find(p => p.key === k)!.actions

const steps = [
  { id: 's1', text: 'Block 8080', kind: 'auto', risk: 'medium', action: { key: 'firewall.block_port', params: { port: 8080, protocol: 'tcp', direction: 'inbound' } } },
  { id: 's2', text: 'Stop sshd', kind: 'auto', risk: 'high', action: { key: 'service.stop_disable', params: { service: 'sshd' } } },
  { id: 's3', text: 'Read the notes', kind: 'manual', risk: 'low' },
]

async function world(inv: unknown = { os: { name: 'Ubuntu', version: '22.04' } }) {
  const t = testDb()
  const tenantId = await seedTenant(t.db, { name: 'Acme', slug: 'acme' })
  const otherId = await seedTenant(t.db, { name: 'Other', slug: 'other' })
  const mk = async (tid: string, endpointInventory: unknown) => {
    const assetId = await seedAsset(t.db, { tenantId: tid, hostname: 'h', endpointInventory } as never)
    const eventId = await seedEvent(t.db, { assetId })
    const [a] = await t.db.insert(advisories).values({
      eventId, summary: 'S', recommendedAction: 'r',
      content: { summary: 'S', why_now: null, steps, verify: 'v', rollback: null, confidence: 'high', sources: [], basis: 'b', version: 1 },
    } as never).returning({ id: advisories.advisoryId })
    return { assetId, advisoryId: a!.id }
  }
  const mine = await mk(tenantId, inv)
  const theirs = await mk(otherId, inv)
  const on = (v: boolean, id = tenantId) => t.db.update(tenants).set({ solveEnabled: v }).where(eq(tenants.tenantId, id))
  const user = (actions: readonly string[] = preset('analyst'), tid: string | undefined = tenantId): ToolUser => ({ userId: 'u1', role: 'tenant_user', tenantId: tid, actions })
  const ctx = (u = user(), tid: string | undefined = tenantId): ToolContext => ({ db: t.db, env: testEnv(t), user: u, tenantId: tid })
  const call = (id: string, c = ctx()) => runTool(c, tool, { advisory_id: id }) as Promise<Record<string, any>>
  return { t, tenantId, otherId, mine, theirs, on, user, ctx, call }
}

test('returns the plan for a same-tenant advisory when Solve is on', async () => {
  const w = await world(); await w.on(true)
  try {
    const r = await w.call(w.mine.advisoryId)
    assert.equal(r.error, undefined)
    assert.equal(r.catalog_version, 1)
    assert.equal(r.advisory_summary, 'S'); assert.equal(r.verify, 'v')
    assert.equal(r.os, 'linux')
    assert.equal(r.steps[0].command[0], 'sudo ufw deny in 8080/tcp')
    assert.equal(r.steps[1].kind, 'external'); assert.equal(r.steps[1].command, null)   // sshd protected
    assert.equal(r.steps[2].kind, 'manual')
    const text = JSON.stringify(r)
    assert.ok(!text.includes(w.tenantId) && !text.includes(w.mine.assetId), 'no tenant or asset internals')
  } finally { w.t.close() }
})

test('Windows inventory gives PowerShell; no inventory gives unknown OS and external steps', async () => {
  let w = await world({ os: { name: 'Microsoft Windows 11 Pro' } }); await w.on(true)
  try { assert.match((await w.call(w.mine.advisoryId)).steps[0].command[0], /^New-NetFirewallRule/) } finally { w.t.close() }
  w = await world(null); await w.on(true)
  try {
    const r = await w.call(w.mine.advisoryId)
    assert.equal(r.os, 'unknown'); assert.equal(r.steps[0].kind, 'external'); assert.equal(r.steps[0].command, null)
  } finally { w.t.close() }
})

test('another company advisory, a missing id and a bad id give the same not found', async () => {
  const w = await world(); await w.on(true); await w.on(true, w.otherId)
  try {
    const a = await w.call(w.theirs.advisoryId)
    const b = await w.call('00000000-0000-4000-8000-000000000000')
    const c = await w.call('not-a-uuid')
    assert.equal(a.error, 'Advisory not found'); assert.deepEqual(a, b); assert.deepEqual(a, c)
  } finally { w.t.close() }
})

test('Solve off for the tenant is refused, before any advisory lookup', async () => {
  const w = await world()
  try {
    assert.match((await w.call(w.mine.advisoryId)).error, /Solve is off for this company/)
    assert.match((await w.call(w.theirs.advisoryId)).error, /Solve is off for this company/)
    assert.match((await w.call('nope')).error, /Solve is off for this company/)
    await w.on(false)
  } finally { w.t.close() }
})

test('a host agent does not change the plan; the tool needs advisory.update to be listed', async () => {
  const w = await world(); await w.on(true)
  try {
    await w.t.db.insert(agents).values({ tenantId: w.tenantId, name: 'a', apiKeyHash: 'x', hostAssetId: w.mine.assetId } as never)
    assert.equal((await w.call(w.mine.advisoryId)).steps[0].kind, 'auto')
    const names = (u: ToolUser) => toolsFor(u, { actions: false }).map(t => t.name)
    assert.ok(names(w.user(preset('analyst'))).includes(NAME))
    assert.ok(!names(w.user(preset('viewer'))).includes(NAME))
    assert.ok(!names(w.user(preset('analyst').filter(a => a !== 'advisory.update'))).includes(NAME))
    assert.ok(!names(w.user(preset('analyst').filter(a => a !== 'chatbot.use'))).includes(NAME))
  } finally { w.t.close() }
})

test('called without advisory.update, the tool refuses', async () => {
  const w = await world(); await w.on(true)
  try {
    const r = await w.call(w.mine.advisoryId, w.ctx(w.user(preset('viewer'))))
    assert.ok(r.error && !r.steps)
  } finally { w.t.close() }
})

test('osOfAsset fails closed on an ambiguous or unknown OS name', async () => {
  const { osOfAsset } = await import('./solve')
  const inv = (name: string) => ({ os: { name } })
  assert.equal(osOfAsset(inv('Microsoft Windows 11 Pro')), 'windows')
  assert.equal(osOfAsset(inv('Ubuntu 22.04')), 'linux')
  assert.equal(osOfAsset(inv('Ubuntu on Windows Subsystem')), 'unknown')
  assert.equal(osOfAsset(inv('Debian GNU/Linux (windows-compat)')), 'unknown')
  assert.equal(osOfAsset(inv('FreeBSD')), 'unknown')
  assert.equal(osOfAsset(null), 'unknown')
})

test('an advisory on a malware alert offers no automatic step, even if its saved content has one', async () => {
  const w = await world(); await w.on(true)
  try {
    const [a] = await w.t.db.select({ eventId: advisories.eventId }).from(advisories).where(eq(advisories.advisoryId, w.mine.advisoryId))
    for (const details of [{ malware: true, malware_scope: 'version' }, { match_kind: 'malicious_package', rule: 'R8' }]) {
      await w.t.db.update(events).set({ details }).where(eq(events.eventId, a!.eventId!))
      const r = await w.call(w.mine.advisoryId)
      assert.equal(r.error, undefined)
      assert.ok(r.steps.every((s: any) => s.kind !== 'auto' && s.command === null), JSON.stringify(details))
    }
  } finally { w.t.close() }
})
