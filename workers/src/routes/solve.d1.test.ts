// /api/v1/solve: runs, signed grants, results, cancel, resume, idle cancel. Real routes over testDb() and a test key pair.
import test from 'node:test'
import assert from 'node:assert/strict'
import { and, eq, sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { TEST_PASSWORD, freshCode, seedAsset, seedEvent, seedLogin, seedTenant } from '../db/testing/seed'
import { advisories, agents, auditLogs, playbookRunsD1, scanResults, solveGrantsD1, tenants } from '../db/schema.d1'
import { PRESETS } from '../lib/actions'
import { verifyGrant } from '../lib/solveGrant'
import { cancelIdleSolveRuns } from '../lib/solveRuns'
import { solveDeps } from './solve'

const json = async (r: Response) => (await r.json()) as Record<string, any>
const preset = (k: string) => [...PRESETS.find(p => p.key === k)!.actions]

// One Ed25519 pair for the whole file, in the PEM forms the server reads (PKCS8 private, SPKI public).
const toPem = (label: string, buf: ArrayBuffer) =>
  `-----BEGIN ${label}-----\n${btoa(String.fromCharCode(...new Uint8Array(buf))).match(/.{1,64}/g)!.join('\n')}\n-----END ${label}-----\n`
let keys: Promise<{ priv: string; pub: string }> | undefined
const keyPair = () => (keys ??= (async () => {
  const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']) as CryptoKeyPair
  return {
    priv: toPem('PRIVATE KEY', await crypto.subtle.exportKey('pkcs8', kp.privateKey) as ArrayBuffer),
    pub: toPem('PUBLIC KEY', await crypto.subtle.exportKey('spki', kp.publicKey) as ArrayBuffer),
  }
})())

type Step = Record<string, unknown>
const STEPS: Step[] = [
  { id: 's1', text: 'Check port 8080', kind: 'auto', risk: 'low', action: { key: 'check.port', params: { port: 8080 } } },
  { id: 's2', text: 'Stop telnet', kind: 'auto', risk: 'medium', action: { key: 'service.stop_disable', params: { service: 'telnetd' } } },
  { id: 's3', text: 'Read the notes', kind: 'manual', risk: 'low' },
]

async function world(opts: { steps?: Step[]; agent?: boolean; hostname?: string | null; keys?: boolean } = {}) {
  const t = testDb()
  const k = await keyPair()
  const env = testEnv(t, opts.keys === false ? {} : { SOLVE_GRANT_PRIVATE_KEY: k.priv, SOLVE_GRANT_PUBLIC_KEY: k.pub } as never)
  const tenantId = await seedTenant(t.db, { name: 'Acme', slug: 'acme' })
  const otherId = await seedTenant(t.db, { name: 'Other', slug: 'other' })
  const login = async (tid: string, name: string, role: 'tenant_user' | 'tenant_superadmin', actions: string[]) => {
    const u = await seedLogin(t.db, { tenantId: tid, role, username: name, actions })
    return { ...u, h: await authHeaders(env, { userId: u.userId, role, tenantId: tid, username: name }) }
  }
  const eng = await login(tenantId, 'eng', 'tenant_user', preset('analyst'))
  const eng2 = await login(tenantId, 'eng2', 'tenant_user', preset('analyst'))
  const viewer = await login(tenantId, 'view', 'tenant_user', preset('viewer'))
  const owner = await login(tenantId, 'owner', 'tenant_superadmin', [])
  const stranger = await login(otherId, 'stranger', 'tenant_user', preset('analyst'))

  const mk = async (tid: string) => {
    const assetId = await seedAsset(t.db, {
      tenantId: tid, hostname: opts.hostname === undefined ? 'eng-laptop' : opts.hostname, ipAddress: '10.0.0.9',
      endpointInventory: { os: { name: 'Ubuntu', version: '22.04' } },
    } as never)
    let agentId: string | null = null
    if (opts.agent !== false) {
      agentId = (await t.db.insert(agents).values({ tenantId: tid, name: 'a', apiKeyHash: 'x', hostAssetId: assetId } as never)
        .returning({ id: agents.agentId }))[0]!.id
    }
    const eventId = await seedEvent(t.db, { assetId })
    const content = { summary: 'S', why_now: null, steps: opts.steps ?? STEPS, verify: 'v', rollback: null, confidence: 'high', sources: [], basis: 'b', version: 1 }
    const [a] = await t.db.insert(advisories).values({ eventId, summary: 'S', recommendedAction: 'r', content } as never)
      .returning({ id: advisories.advisoryId })
    return { assetId, agentId, eventId, advisoryId: a!.id }
  }
  const mine = await mk(tenantId)
  const theirs = await mk(otherId)
  const on = (v: boolean, id = tenantId) => t.db.update(tenants).set({ solveEnabled: v }).where(eq(tenants.tenantId, id))
  await on(true); await on(true, otherId)

  const call = (h: Record<string, string>, method: string, path: string, body?: unknown) =>
    callApi(env, method, `/api/v1/solve${path}`, { headers: h, ...(body === undefined ? {} : { body }) })
  const start = (h = eng.h, advisoryId = mine.advisoryId) => call(h, 'POST', `/advisories/${advisoryId}/runs`, {})
  const grant = (runId: string, stepId: string, body: unknown = {}, h = eng.h) => call(h, 'POST', `/runs/${runId}/steps/${stepId}/grant`, body)
  const result = (runId: string, stepId: string, body: unknown, h = eng.h) => call(h, 'POST', `/runs/${runId}/steps/${stepId}/result`, body)
  const grants = () => t.db.select().from(solveGrantsD1)
  const audits = (action: string) => t.db.select().from(auditLogs).where(eq(auditLogs.actionType, action))
  const runRow = async (id: string) => (await t.db.select().from(playbookRunsD1).where(eq(playbookRunsD1.run_id, id)))[0]!
  return { t, env, k, tenantId, otherId, eng, eng2, viewer, owner, stranger, mine, theirs, on, call, start, grant, result, grants, audits, runRow }
}

/** Counts signer calls for the "never signs" cases; restores the real signer after. */
async function countingSigner<T>(fn: (calls: () => number) => Promise<T>): Promise<T> {
  const real = solveDeps.sign
  let n = 0
  solveDeps.sign = (async (...a: Parameters<typeof real>) => { n++; return real(...a) }) as typeof real
  try { return await fn(() => n) } finally { solveDeps.sign = real }
}

/** Runs `before` right before the grant row is stored (after every early read); counts store calls. */
async function beforeStore<T>(before: () => Promise<unknown>, fn: (stores: () => number) => Promise<T>): Promise<T> {
  const real = solveDeps.issue
  let n = 0
  solveDeps.issue = (async (...a: Parameters<typeof real>) => { n++; await before(); return real(...a) }) as typeof real
  try { return await fn(() => n) } finally { solveDeps.issue = real }
}

test('public key route returns the PEM and catalog version; missing keys answer 503 on every route after auth', async () => {
  const w = await world()
  try {
    const r = await w.call(w.eng.h, 'GET', '/public-key')
    assert.equal(r.status, 200)
    assert.deepEqual(await json(r), { public_key_pem: w.k.pub, catalog_version: 1 })
    assert.equal((await w.call({}, 'GET', '/public-key')).status, 401)
  } finally { w.t.close() }
  const n = await world({ keys: false })
  try {
    for (const [m, p] of [['GET', '/public-key'], ['POST', `/advisories/${n.mine.advisoryId}/runs`],
      ['POST', '/runs/00000000-0000-4000-8000-000000000000/steps/s1/grant'], ['POST', '/runs/00000000-0000-4000-8000-000000000000/cancel']] as const) {
      const r = await n.call(n.eng.h, m, p, m === 'POST' ? {} : undefined)
      assert.equal(r.status, 503, p)
      assert.deepEqual(await json(r), { detail: 'Solve is not set up on this server' })
    }
    assert.equal((await n.call({}, 'GET', '/public-key')).status, 401, 'auth comes first')
  } finally { n.t.close() }
})

test('starting a run: steps with local flags, target from the asset and its agent, one audit, reused on repeat', async () => {
  const w = await world()
  try {
    const r = await w.start()
    assert.equal(r.status, 200)
    const b = await json(r)
    assert.match(b.run_id, /^[0-9a-f-]{36}$/)
    assert.deepEqual(b.target, { hostname: 'eng-laptop', agent_id: w.mine.agentId })
    assert.equal(b.os, 'linux')
    assert.deepEqual(b.steps.map((s: any) => [s.step_id, s.kind, s.risk, s.action_key, s.local, s.reboot]), [
      ['s1', 'auto', 'low', 'check.port', true, false],
      ['s2', 'auto', 'high', 'service.stop_disable', true, false],   // catalog risk is high whatever the content says
      ['s3', 'manual', 'low', null, false, false],
    ])
    assert.equal(b.steps[0].text, 'Check port 8080')
    assert.equal((await w.audits('solve.run_started')).length, 1)
    const again = await json(await w.start())
    assert.equal(again.run_id, b.run_id)
    assert.equal((await w.audits('solve.run_started')).length, 1, 'a reused run is not started again')
  } finally { w.t.close() }
})

test('no agent or no hostname on the asset refuses the run with a clear message', async () => {
  for (const o of [{ agent: false }, { hostname: null }]) {
    const w = await world(o)
    try {
      const r = await w.start()
      assert.equal(r.status, 409)
      assert.match((await json(r)).detail, /agent/i)
      assert.equal((await w.t.db.select().from(playbookRunsD1)).length, 0)
    } finally { w.t.close() }
  }
})

test('grant: signed for the next step, verifies with the public key route, target is the asset hostname and agent', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    const before = Date.now()
    const r = await w.grant(run_id, 's1')
    assert.equal(r.status, 200)
    const { grant } = await json(r)
    const pub = (await json(await w.call(w.eng.h, 'GET', '/public-key'))).public_key_pem
    const v = await verifyGrant(grant, pub, new Date())
    assert.equal(v.ok, true)
    if (!v.ok) return
    assert.equal(v.grant.run_id, run_id); assert.equal(v.grant.step_id, 's1'); assert.equal(v.grant.action_key, 'check.port')
    assert.deepEqual(v.grant.params, { port: 8080 })
    assert.deepEqual(v.grant.target, { hostname: 'eng-laptop', agent_id: w.mine.agentId })
    assert.equal(v.grant.catalog_version, 1)
    assert.equal(Date.parse(v.grant.expires_at) - Date.parse(v.grant.issued_at), 5 * 60_000)
    assert.ok(Date.parse(v.grant.issued_at) >= before - 1000)
    const [row] = await w.grants()
    assert.equal(row!.nonce, v.grant.nonce); assert.equal(row!.step_index, 0)
    const [a] = await w.audits('solve.grant_issued')
    assert.deepEqual(a!.newState, { run_id, step_id: 's1', action_key: 'check.port' })
    assert.ok(!JSON.stringify(await w.t.db.select().from(auditLogs)).includes(grant.split('.')[1]), 'no grant token in the audit log')
  } finally { w.t.close() }
})

test('I1: advisory regenerated mid-run with the same step ids and action keys but new params or text: PLAN_CHANGED, nothing signed', async () => {
  const PLAN_CHANGED = 'The fix plan changed since this run started. Cancel the run and start again.'
  const regen = async (w: Awaited<ReturnType<typeof world>>, steps: Step[]) => {
    const content = { summary: 'S', why_now: null, steps, verify: 'v', rollback: null, confidence: 'high', sources: [], basis: 'b', version: 1 }
    await w.t.db.update(advisories).set({ content } as never).where(eq(advisories.advisoryId, w.mine.advisoryId))
  }
  const variants: Array<[string, Step[]]> = [
    ['service switched', [STEPS[0]!, { ...STEPS[1]!, action: { key: 'service.stop_disable', params: { service: 'cupsd' } } }, STEPS[2]!]],
    ['port changed', [{ ...STEPS[0]!, action: { key: 'check.port', params: { port: 9090 } } }, STEPS[1]!, STEPS[2]!]],
    ['text changed', [{ ...STEPS[0]!, text: 'Check port 9090' }, STEPS[1]!, STEPS[2]!]],
  ]
  for (const [label, steps] of variants) {
    const w = await world()
    try {
      const { run_id } = await json(await w.start())
      await regen(w, steps)
      await countingSigner(async (signed) => {
        const r = await w.grant(run_id, 's1')
        assert.equal(r.status, 409, label)
        assert.deepEqual(await json(r), { detail: PLAN_CHANGED }, label)
        assert.equal(signed(), 0, label)
      })
      assert.equal((await w.grants()).length, 0, label)
      const rr = await w.result(run_id, 's1', { outcome: 'skipped' })
      assert.equal(rr.status, 409, `${label}: results refused too`)
    } finally { w.t.close() }
  }
  // a run whose snapshot predates params (older runs) counts as changed
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    const old = STEPS.map(s => ({ id: s.id, text: s.text, kind: s.kind, risk: s.risk, action_key: (s.action as { key?: string } | undefined)?.key ?? null }))
    await w.t.db.update(playbookRunsD1).set({ steps_snapshot: old } as never).where(eq(playbookRunsD1.run_id, run_id))
    const r = await w.grant(run_id, 's1')
    assert.equal(r.status, 409)
    assert.deepEqual(await json(r), { detail: PLAN_CHANGED })
    assert.equal((await w.grants()).length, 0)
  } finally { w.t.close() }
})

test('G2: a regeneration that changes a step\'s risk or kind: PLAN_CHANGED, nothing signed', async () => {
  const PLAN_CHANGED = 'The fix plan changed since this run started. Cancel the run and start again.'
  const HIGH_CHECK: Step = { ...STEPS[0]!, risk: 'high' }   // check.port is low in the catalog: high only from the advisory
  const variants: Array<[string, Step[], Step[]]> = [
    // the advisory lowered the risk: without the comparison the grant would skip the step-up
    ['risk lowered', [HIGH_CHECK, STEPS[2]!], [{ ...HIGH_CHECK, risk: 'low' }, STEPS[2]!]],
    ['risk raised', [STEPS[0]!, STEPS[2]!], [{ ...STEPS[0]!, risk: 'medium' }, STEPS[2]!]],
    ['kind changed', [STEPS[0]!, STEPS[2]!], [STEPS[0]!, { ...STEPS[2]!, kind: 'auto' }]],
  ]
  for (const [label, first, second] of variants) {
    const w = await world({ steps: first })
    try {
      const { run_id } = await json(await w.start())
      const content = { summary: 'S', why_now: null, steps: second, verify: 'v', rollback: null, confidence: 'high', sources: [], basis: 'b', version: 1 }
      await w.t.db.update(advisories).set({ content } as never).where(eq(advisories.advisoryId, w.mine.advisoryId))
      await countingSigner(async (signed) => {
        const r = await w.grant(run_id, 's1')
        assert.equal(r.status, 409, label)
        assert.deepEqual(await json(r), { detail: PLAN_CHANGED }, label)
        assert.equal(signed(), 0, label)
      })
      assert.equal((await w.grants()).length, 0, label)
    } finally { w.t.close() }
  }
})

test('G2: a run snapshot without risk or without kind (older runs) counts as changed', async () => {
  const PLAN_CHANGED = 'The fix plan changed since this run started. Cancel the run and start again.'
  for (const drop of ['risk', 'kind'] as const) {
    const w = await world()
    try {
      const { run_id } = await json(await w.start())
      const snap = (await w.runRow(run_id)).steps_snapshot as Array<Record<string, unknown>>
      const old = snap.map(s => { const c = { ...s }; delete c[drop]; return c })
      await w.t.db.update(playbookRunsD1).set({ steps_snapshot: old } as never).where(eq(playbookRunsD1.run_id, run_id))
      await countingSigner(async (signed) => {
        const r = await w.grant(run_id, 's1')
        assert.equal(r.status, 409, drop)
        assert.deepEqual(await json(r), { detail: PLAN_CHANGED }, drop)
        assert.equal(signed(), 0, drop)
      })
      assert.equal((await w.grants()).length, 0, drop)
    } finally { w.t.close() }
  }
})

test('G2: a catalog-high action whose advisory says low still needs confirm_name and the step-up', async () => {
  const w = await world({ steps: [{ ...STEPS[1]!, risk: 'low' }] })
  try {
    const b = await json(await w.start())
    assert.equal(b.steps[0].risk, 'high', 'the panel shows the catalog risk')
    await countingSigner(async (signed) => {
      let r = await w.grant(b.run_id, 's2')
      assert.equal(r.status, 400); assert.match((await json(r)).detail, /high-risk/)
      r = await w.grant(b.run_id, 's2', { confirm_name: 'service.stop_disable' })
      assert.equal(r.status, 401, 'no step-up, no grant')
      assert.equal(signed(), 0)
      r = await w.grant(b.run_id, 's2', { password: TEST_PASSWORD, code: await freshCode(w.t.db, w.eng.userId, w.eng.secret), confirm_name: 'service.stop_disable' })
      assert.equal(r.status, 200)
      assert.equal(signed(), 1)
    })
  } finally { w.t.close() }
})

test('G2: the run snapshot carries each step\'s kind and risk as the advisory gave them', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    const snap = (await w.runRow(run_id)).steps_snapshot as Array<Record<string, unknown>>
    assert.deepEqual(snap.map(s => [s.kind, s.risk]), [['auto', 'low'], ['auto', 'medium'], ['manual', 'low']])
  } finally { w.t.close() }
})

test('I1: the run snapshot carries each step\'s params; an unchanged plan still grants', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    const snap = (await w.runRow(run_id)).steps_snapshot as Array<Record<string, unknown>>
    assert.deepEqual(snap.map(s => s.params), [{ port: 8080 }, { service: 'telnetd' }, null])
    assert.equal((await w.grant(run_id, 's1')).status, 200)
  } finally { w.t.close() }
})

test('I4: npm/pip upgrade steps are not local (no grant); an apt upgrade stays local', async () => {
  const w = await world({ steps: [
    { id: 's1', text: 'Upgrade lodash', kind: 'auto', risk: 'low', action: { key: 'pkg.upgrade', params: { manager: 'npm', package: 'lodash', version: '4.17.21' } } },
    { id: 's2', text: 'Upgrade requests', kind: 'auto', risk: 'low', action: { key: 'pkg.upgrade', params: { manager: 'pip', package: 'requests', version: '2.32.0' } } },
    { id: 's3', text: 'Upgrade curl', kind: 'auto', risk: 'low', action: { key: 'pkg.upgrade', params: { manager: 'apt', package: 'curl', version: '8.0.0' } } },
  ] })
  try {
    const b = await json(await w.start())
    assert.deepEqual(b.steps.map((s: any) => [s.step_id, s.local]), [['s1', false], ['s2', false], ['s3', true]])
    const r = await w.grant(b.run_id, 's1')
    assert.equal(r.status, 409)
    assert.match((await json(r)).detail, /not run by the local tool/)
    assert.equal((await w.grants()).length, 0)
  } finally { w.t.close() }
})

test('grant twice for one step gives 409 and the second never signs', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    await countingSigner(async (calls) => {
      assert.equal((await w.grant(run_id, 's1')).status, 200)
      const second = await w.grant(run_id, 's1')
      assert.equal(second.status, 409)
      assert.equal((await json(second)).grant, undefined)
      assert.equal(calls(), 1)
    })
    assert.equal((await w.grants()).length, 1)
    assert.equal((await w.audits('solve.grant_issued')).length, 1)
  } finally { w.t.close() }
})

test('two grant requests at once for one step: one signature, one 409', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    await countingSigner(async (calls) => {
      const rs = await Promise.all([w.grant(run_id, 's1'), w.grant(run_id, 's1'), w.grant(run_id, 's1')])
      assert.deepEqual(rs.map(r => r.status).sort(), [200, 409, 409])
      assert.equal(calls(), 1)
    })
    assert.equal((await w.grants()).length, 1)
  } finally { w.t.close() }
})

test('a concurrent winner stores first: the store refuses with 409 and nothing is signed', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    // the other request's row lands after this one's early grantFor check, right before its own store
    const winner = () => w.t.db.insert(solveGrantsD1).values({ run_id, step_index: 0, nonce: 'other', issued_at: new Date().toISOString(), expires_at: new Date().toISOString() })
    await countingSigner(async (calls) => beforeStore(winner, async (stores) => {
      const r = await w.grant(run_id, 's1')
      assert.equal(r.status, 409)
      assert.deepEqual(await json(r), { detail: 'A grant was already issued for this step.' })
      assert.equal(stores(), 1, 'the refusal came from the store, not the early check')
      assert.equal(calls(), 0)
    }))
    assert.deepEqual((await w.grants()).map(g => g.nonce), ['other'])
  } finally { w.t.close() }
})

test('a cancel, switch-off or reboot wait landing after the early reads: the store refuses, nothing signed, no row', async () => {
  const cases: [string, (w: Awaited<ReturnType<typeof world>>, runId: string) => Promise<unknown>, number, RegExp][] = [
    ['cancel', (w, runId) => w.call(w.eng2.h, 'POST', `/runs/${runId}/cancel`), 409, /finished|cancelled/i],
    ['switch-off', (w) => w.on(false), 403, /Solve is off/],
    ['reboot wait', (w, runId) => w.t.db.update(playbookRunsD1).set({ status: 'awaiting_reconnect' }).where(eq(playbookRunsD1.run_id, runId)), 409, /resume after reconnecting/],
  ]
  for (const [name, act, status, detail] of cases) {
    const w = await world()
    try {
      const { run_id } = await json(await w.start())
      await countingSigner(async (calls) => beforeStore(() => act(w, run_id), async (stores) => {
        const r = await w.grant(run_id, 's1')
        assert.equal(r.status, status, name)
        assert.match((await json(r)).detail, detail, name)
        assert.equal(stores(), 1, name)
        assert.equal(calls(), 0, name)
      }))
      assert.equal((await w.grants()).length, 0, name)
      assert.equal((await w.audits('solve.grant_issued')).length, 0, name)
    } finally { w.t.close() }
  }
})

test('the high-risk path: a cancel while the step-up runs leaves no grant', async () => {
  const w = await world({ steps: [STEPS[1]!] })
  try {
    const { run_id } = await json(await w.start())
    await countingSigner(async (calls) => beforeStore(() => w.call(w.eng2.h, 'POST', `/runs/${run_id}/cancel`), async () => {
      const r = await w.grant(run_id, 's2', { password: TEST_PASSWORD, code: await freshCode(w.t.db, w.eng.userId, w.eng.secret), confirm_name: 'service.stop_disable' })
      assert.equal(r.status, 409)
      assert.equal(calls(), 0)
    }))
    assert.equal((await w.grants()).length, 0)
  } finally { w.t.close() }
})

test('only the next unreported step may be granted; a non-local step is refused', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    assert.equal((await w.grant(run_id, 's2', { confirm_name: 'service.stop_disable' })).status, 409, 's1 has no result yet')
    assert.equal((await w.grant(run_id, 'nope')).status, 404)
    assert.equal((await w.result(run_id, 's1', { outcome: 'skipped' })).status, 200, 'an unticked step is skipped without a grant')
    assert.equal((await w.result(run_id, 's2', { outcome: 'skipped' })).status, 200)
    const manual = await w.grant(run_id, 's3')
    assert.equal(manual.status, 409)
    assert.match((await json(manual)).detail, /local tool/i)
    assert.equal((await w.grants()).length, 0)
  } finally { w.t.close() }
})

test('a user without advisory.update gets 403 on every route and no grant', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    for (const [m, p] of [['GET', '/public-key'], ['POST', `/advisories/${w.mine.advisoryId}/runs`], ['POST', `/runs/${run_id}/steps/s1/grant`],
      ['POST', `/runs/${run_id}/steps/s1/result`], ['POST', `/runs/${run_id}/cancel`], ['POST', `/runs/${run_id}/resume`]] as const) {
      const r = await w.call(w.viewer.h, m, p, m === 'POST' ? { outcome: 'done' } : undefined)
      assert.equal(r.status, 403, p)
    }
    assert.equal((await w.grants()).length, 0)
    assert.equal((await w.runRow(run_id)).status, 'running')
  } finally { w.t.close() }
})

test('Solve switched off: the Solve-off message and no grant, before any lookup', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    await w.on(false)
    for (const p of [`/runs/${run_id}/steps/s1/grant`, `/advisories/${w.mine.advisoryId}/runs`, '/runs/00000000-0000-4000-8000-000000000000/steps/s1/grant']) {
      const r = await w.call(w.eng.h, 'POST', p, {})
      assert.equal(r.status, 403, p)
      assert.deepEqual(await json(r), { detail: 'Solve is off for this company' })
    }
    assert.equal((await w.grants()).length, 0)
  } finally { w.t.close() }
})

test('another tenant\'s advisory or run answers 404 not found', async () => {
  const w = await world()
  try {
    const r = await w.start(w.eng.h, w.theirs.advisoryId)
    assert.equal(r.status, 404)
    assert.match((await json(r)).detail, /not found/i)
    const { run_id } = await json(await w.start(w.stranger.h, w.theirs.advisoryId))
    for (const p of [`/runs/${run_id}/steps/s1/grant`, `/runs/${run_id}/steps/s1/result`, `/runs/${run_id}/cancel`, `/runs/${run_id}/resume`]) {
      const x = await w.call(w.eng.h, 'POST', p, { outcome: 'skipped' })
      assert.equal(x.status, 404, p)
      assert.match((await json(x)).detail, /not found/i)
    }
    assert.equal((await w.grants()).length, 0)
    assert.equal((await w.runRow(run_id)).status, 'running')
  } finally { w.t.close() }
})

test('a high-risk step needs confirm_name and a passing step-up; a failed step-up issues nothing', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    const g1 = await w.grant(run_id, 's1')
    const { grant } = await json(g1)
    assert.ok(grant)
    assert.equal((await w.result(run_id, 's1', { outcome: 'done' })).status, 200)

    await countingSigner(async (calls) => {
      const code = await freshCode(w.t.db, w.eng.userId, w.eng.secret)
      let r = await w.grant(run_id, 's2', { password: TEST_PASSWORD, code })
      assert.equal(r.status, 400, 'no confirm_name'); assert.match((await json(r)).detail, /service\.stop_disable/)
      r = await w.grant(run_id, 's2', { password: TEST_PASSWORD, code, confirm_name: 'Stop telnet' })
      assert.equal(r.status, 400, 'confirm_name must be the action key')
      r = await w.grant(run_id, 's2', { password: 'wrong-password', code: await freshCode(w.t.db, w.eng.userId, w.eng.secret), confirm_name: 'service.stop_disable' })
      assert.equal(r.status, 401)
      r = await w.grant(run_id, 's2', { password: TEST_PASSWORD, code: '000000', confirm_name: 'service.stop_disable' })
      assert.equal(r.status, 401)
      r = await w.grant(run_id, 's2', { confirm_name: 'service.stop_disable' })
      assert.equal(r.status, 401)
      assert.equal(calls(), 0)
      assert.equal((await w.grants()).length, 1, 'only s1')

      r = await w.grant(run_id, 's2', { password: TEST_PASSWORD, code: await freshCode(w.t.db, w.eng.userId, w.eng.secret), confirm_name: 'service.stop_disable' })
      assert.equal(r.status, 200)
      assert.equal(calls(), 1)
    })
    assert.equal((await w.grants()).length, 2)
  } finally { w.t.close() }
})

test('results: an unissued local step is refused; the last result moves the run to awaiting_detection and queues the re-check; advisory untouched', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    const before = (await w.t.db.select().from(advisories).where(eq(advisories.advisoryId, w.mine.advisoryId)))[0]!
    let r = await w.result(run_id, 's1', { outcome: 'done' })
    assert.equal(r.status, 409)
    assert.deepEqual(await json(r), { detail: 'no grant for this step' })
    assert.equal((await w.result(run_id, 's1', { outcome: 'maybe' })).status, 400)

    await w.grant(run_id, 's1')
    r = await w.result(run_id, 's1', { outcome: 'done', note: 'ok' })
    assert.equal(r.status, 200)
    let b = await json(r)
    assert.equal(b.recorded, true); assert.equal(b.outcome, 'done'); assert.equal(b.run_status, 'running')
    assert.equal((await json(await w.result(run_id, 's1', { outcome: 'failed' }))).recorded, false, 'first report wins')
    assert.equal((await w.result(run_id, 's3', { outcome: 'done' })).status, 409, 'steps are reported in order')
    await w.result(run_id, 's2', { outcome: 'skipped' })
    r = await w.result(run_id, 's3', { outcome: 'done' })
    b = await json(r)
    assert.equal(b.run_status, 'awaiting_detection')
    assert.equal(b.recheck.queued, true)
    const audits = await w.audits('solve.fix_step_reported')
    assert.deepEqual(audits.map(a => (a.newState as any).source), ['local', 'local', 'local'])
    const jobs = await w.t.db.select().from(scanResults).where(eq(scanResults.subnet, w.mine.assetId))
    assert.equal(jobs.length, 1)
    assert.equal(jobs[0]!.scanType, 'sbom')
    assert.equal((jobs[0]!.networkInfo as any).playbook_run_id, run_id)
    const after = (await w.t.db.select().from(advisories).where(eq(advisories.advisoryId, w.mine.advisoryId)))[0]!
    assert.deepEqual(after, before)
  } finally { w.t.close() }
})

test('a re-check that cannot be queued does not fail the result', async () => {
  const w = await world({ steps: [STEPS[2]!] })
  try {
    const { run_id } = await json(await w.start())
    await w.t.db.delete(agents)   // the re-check needs the host agent: gone after the run started
    const warns: string[] = []
    const orig = console.warn
    console.warn = (...a: unknown[]) => { warns.push(a.map(String).join(' ')) }
    let r: Response
    try { r = await w.result(run_id, 's3', { outcome: 'done' }) } finally { console.warn = orig }
    assert.equal(r.status, 200)
    const b = await json(r)
    assert.equal(b.run_status, 'awaiting_detection'); assert.equal(b.recheck.queued, false)
    assert.equal(warns.length, 1)
    assert.match(warns[0]!, new RegExp(`re-check not queued for run ${run_id}`))
    assert.ok(!/PRIVATE|BEGIN/.test(warns[0]!), 'no key material in the log line')
  } finally { w.t.close() }
})

test('reboot step: done sets awaiting_reconnect; grants refused until the starting user resumes', async () => {
  const steps = [{ ...STEPS[0]!, needs_reboot: true }, STEPS[1]!, STEPS[2]!]
  const w = await world({ steps })
  try {
    const b = await json(await w.start())
    const run_id = b.run_id
    assert.equal(b.steps[0].reboot, true)
    await w.grant(run_id, 's1')
    const r = await json(await w.result(run_id, 's1', { outcome: 'done' }))
    assert.equal(r.run_status, 'awaiting_reconnect')
    assert.equal((await w.runRow(run_id)).status, 'awaiting_reconnect')
    const g = await w.grant(run_id, 's2', { confirm_name: 'service.stop_disable' })
    assert.equal(g.status, 409)
    assert.deepEqual(await json(g), { detail: 'resume after reconnecting your local tool' })
    assert.equal((await w.start()).status, 200, 'the run stays the advisory\'s open run')
    assert.equal((await json(await w.start())).run_id, run_id)
    assert.equal((await w.call(w.eng2.h, 'POST', `/runs/${run_id}/resume`)).status, 403)
    const ok = await w.call(w.eng.h, 'POST', `/runs/${run_id}/resume`)
    assert.equal(ok.status, 200)
    assert.equal((await w.runRow(run_id)).status, 'running')
    assert.equal((await w.call(w.eng.h, 'POST', `/runs/${run_id}/resume`)).status, 409, 'only from a reboot wait')
    const next = await w.grant(run_id, 's2', { password: TEST_PASSWORD, code: await freshCode(w.t.db, w.eng.userId, w.eng.secret), confirm_name: 'service.stop_disable' })
    assert.equal(next.status, 200)
  } finally { w.t.close() }
})

test('cancel: run cancelled, its grants deleted, audited; later grants and results refused', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    await w.grant(run_id, 's1')
    const r = await w.call(w.eng2.h, 'POST', `/runs/${run_id}/cancel`)
    assert.equal(r.status, 200)
    assert.equal((await w.runRow(run_id)).status, 'cancelled')
    assert.ok((await w.runRow(run_id)).completed_at)
    assert.equal((await w.grants()).length, 0)
    const [a] = await w.audits('solve.run_cancelled')
    assert.equal(a!.targetEntity, w.mine.advisoryId)
    assert.equal((await w.call(w.eng.h, 'POST', `/runs/${run_id}/cancel`)).status, 409)
    assert.equal((await w.grant(run_id, 's1')).status, 409)
    assert.equal((await w.result(run_id, 's1', { outcome: 'done' })).status, 409)
    assert.equal((await w.audits('solve.run_cancelled')).length, 1)
  } finally { w.t.close() }
})

test('cancel checks the advisory is in the caller\'s scope, like grant and result', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    // advScope is the tenant today: the advisory's device now belongs to another company, so the run is out of scope
    await w.t.db.run(sql`UPDATE assets SET tenant_id = ${w.otherId} WHERE asset_id = ${w.mine.assetId}`)
    for (const p of [`/runs/${run_id}/cancel`, `/runs/${run_id}/steps/s1/grant`]) {
      const r = await w.call(w.eng.h, 'POST', p, {})
      assert.equal(r.status, 404, p)
      assert.match((await json(r)).detail, /not found/i, p)
    }
    assert.equal((await w.runRow(run_id)).status, 'running')
    assert.equal((await w.audits('solve.run_cancelled')).length, 0)
  } finally { w.t.close() }
})

test('switching Solve off cancels open runs (reboot wait included) and drops their grants; a later grant is refused', async () => {
  const w = await world()
  try {
    const { run_id } = await json(await w.start())
    await w.grant(run_id, 's1')
    const off = await callApi(w.env, 'PUT', `/api/v1/tenants/${w.tenantId}/solve`, { headers: w.owner.h, body: { enabled: false } })
    assert.equal(off.status, 200)
    assert.equal((await w.runRow(run_id)).status, 'cancelled')
    assert.equal((await w.grants()).length, 0)
    assert.equal((await w.grant(run_id, 's2')).status, 403)
    await w.on(true)
    const again = await w.grant(run_id, 's2')
    assert.equal(again.status, 409)
    assert.equal((await w.grants()).length, 0)
  } finally { w.t.close() }
})

test('cancelIdleSolveRuns: a run idle 25 hours is cancelled with its grants; 23 hours is not', async () => {
  const w = await world()
  try {
    const now = new Date('2026-12-23T12:00:00.000Z')
    const ago = (h: number) => new Date(now.getTime() - h * 3600_000).toISOString()
    const { run_id: idle } = await json(await w.start())
    const { run_id: fresh } = await json(await w.start(w.stranger.h, w.theirs.advisoryId))
    await w.grant(idle, 's1')
    await w.t.db.run(sql`UPDATE playbook_runs SET updated_at = ${ago(25)}, started_at = ${ago(26)} WHERE run_id = ${idle}`)
    await w.t.db.run(sql`UPDATE solve_grants SET issued_at = ${ago(25)} WHERE run_id = ${idle}`)
    await w.t.db.run(sql`UPDATE playbook_runs SET updated_at = ${ago(23)}, started_at = ${ago(30)} WHERE run_id = ${fresh}`)
    // a reboot wait idle for 25 hours is abandoned too; a non-fix playbook run is not this cron's
    const [waiting] = await w.t.db.insert(playbookRunsD1).values({ tenant_id: w.tenantId, playbook_id: 'mcp-fix', playbook_name: 'x', target_type: 'advisory', target_id: 'a2', status: 'awaiting_reconnect' }).returning({ id: playbookRunsD1.run_id })
    const [other] = await w.t.db.insert(playbookRunsD1).values({ tenant_id: w.tenantId, playbook_id: 'verify-port-closed', playbook_name: 'x', target_type: 'advisory', target_id: 'a3', status: 'running' }).returning({ id: playbookRunsD1.run_id })
    // R16: a run waiting for detection is not abandoned; detection may take longer than 24 hours
    const [detecting] = await w.t.db.insert(playbookRunsD1).values({ tenant_id: w.tenantId, playbook_id: 'mcp-fix', playbook_name: 'x', target_type: 'advisory', target_id: 'a4', status: 'awaiting_detection' }).returning({ id: playbookRunsD1.run_id })
    await w.t.db.run(sql`UPDATE playbook_runs SET updated_at = ${ago(25)}, started_at = ${ago(25)} WHERE run_id IN (${waiting!.id}, ${other!.id}, ${detecting!.id})`)
    // a step reported 2 hours ago keeps a run alive even when the run row is old
    const { run_id: busy } = await json(await w.start(w.eng.h, (await w.t.db.insert(advisories).values({ eventId: w.mine.eventId, summary: 'S2', recommendedAction: 'r', content: { summary: 'S', steps: STEPS, verify: null, rollback: null, confidence: 'high', sources: [], basis: 'b', version: 1 } } as never).returning({ id: advisories.advisoryId }))[0]!.id))
    await w.t.db.run(sql`INSERT INTO playbook_run_steps (run_id, step_index, kind, name, status, updated_at) VALUES (${busy}, 0, 'auto', 's', 'done', ${ago(2)})`)
    await w.t.db.run(sql`UPDATE playbook_runs SET updated_at = ${ago(25)} WHERE run_id = ${busy}`)

    const n = await cancelIdleSolveRuns(w.t.db, now)
    assert.equal(n, 2)
    assert.equal((await w.runRow(idle)).status, 'cancelled')
    assert.equal((await w.runRow(waiting!.id)).status, 'cancelled')
    assert.equal((await w.runRow(fresh)).status, 'running')
    assert.equal((await w.runRow(other!.id)).status, 'running')
    assert.equal((await w.runRow(busy)).status, 'running')
    assert.equal((await w.runRow(detecting!.id)).status, 'awaiting_detection')
    assert.equal((await w.t.db.select().from(solveGrantsD1).where(eq(solveGrantsD1.run_id, idle))).length, 0)
    assert.equal((await w.t.db.select().from(auditLogs).where(and(eq(auditLogs.actionType, 'solve.run_cancelled')))).length, 2)
    assert.equal(await cancelIdleSolveRuns(w.t.db, now), 0, 'a second pass finds nothing')
  } finally { w.t.close() }
})
