import test from 'node:test'
import assert from 'node:assert/strict'
import type { Env } from '../types'
import { frameworksRunner, FRAMEWORKS_SUBREQUESTS, type FrameworksResult } from './sections'

const A = '11111111-1111-4111-8111-111111111111'
const B = '22222222-2222-4222-8222-222222222222'
const tenantUser = { userId: 'u', role: 'tenant_user', tenantId: A, actions: ['report.view'] }
const noReport = { userId: 'u', role: 'tenant_user', tenantId: A, actions: [] as string[] }
const platform = { userId: 'u', role: 'superadmin', tenantId: null, actions: [] as string[] }

const result: FrameworksResult = {
  frameworks: [
    { framework: 'rmit', title: 'RMiT', counts: { met: 1 }, rows: [{ id: 'r1' }] },
    { framework: 'pdpa', title: 'PDPA', counts: { met: 2 }, rows: [{ id: 'p1' }] },
  ] as unknown as FrameworksResult['frameworks'],
  breaches: { total: 3, commissioner_notified: 2, subjects_notified: 1 },
}

test('frameworks: own tenant, rows included', async () => {
  const asked: (string | undefined)[] = []
  const out = await frameworksRunner({} as Env, tenantUser, B, async (t) => { asked.push(t); return result })()
  assert.deepEqual(asked, [A])
  assert.deepEqual(out, result)
})

test('frameworks: platform superadmin without a pick gets counts only', async () => {
  const out = await frameworksRunner({} as Env, platform, null, async () => result)() as { frameworks: Record<string, unknown>[]; breaches?: unknown }
  assert.equal('breaches' in out, false)
  assert.deepEqual(out.frameworks, [
    { framework: 'rmit', title: 'RMiT', counts: { met: 1 } },
    { framework: 'pdpa', title: 'PDPA', counts: { met: 2 } },
  ])
  for (const f of out.frameworks) assert.equal('rows' in f, false)
})

test('frameworks: platform superadmin with a pick gets the full result', async () => {
  const asked: (string | undefined)[] = []
  const out = await frameworksRunner({} as Env, platform, A, async (t) => { asked.push(t); return result })()
  assert.deepEqual(asked, [A])
  assert.deepEqual(out, result)
})

test('frameworks: no report.view is refused', async () => {
  let called = false
  const out = await frameworksRunner({} as Env, noReport, null, async () => { called = true; return result })()
  assert.equal(called, false)
  assert.ok((out as { error: string }).error)
})

test('frameworks: failure is a plain error', async () => {
  const out = await frameworksRunner({} as Env, tenantUser, null, async () => { throw new Error('boom') })()
  assert.deepEqual(out, { error: 'Frameworks failed; answer without it.' })
})

test('frameworks: subrequest count fits the chat budget', () => {
  assert.ok(FRAMEWORKS_SUBREQUESTS > 0 && FRAMEWORKS_SUBREQUESTS <= 30)
})

test('frameworks: one framework can be asked for', async () => {
  const out = await frameworksRunner({} as Env, tenantUser, null, async () => result)('pdpa') as FrameworksResult
  assert.deepEqual(out.frameworks.map(f => f.framework), ['pdpa'])
  assert.deepEqual(out.breaches, result.breaches)
  const counts = await frameworksRunner({} as Env, platform, null, async () => result)('rmit') as { frameworks: { framework: string }[] }
  assert.deepEqual(counts.frameworks.map(f => f.framework), ['rmit'])
})

test('frameworks chat view: slim rows, breaches first, and it fits even with every row flagged', async () => {
  const { frameworksChatView } = await import('./sections')
  const view = frameworksChatView({
    frameworks: [{ framework: 'rmit', title: 'RMiT', intro: 'x', outside: [], counts: { attention: 1 }, rows: [{ id: 'r1', ref: 'RMiT 10.49', title: 'T', asks: 'a', rule: 'b', link: '/x', status: 'attention', figure: 'f', detail: 'd' }] }],
    breaches: { total: 1, commissioner_notified: 1, subjects_notified: 0 },
  }) as Record<string, unknown>
  assert.deepEqual(Object.keys(view), ['breaches', 'frameworks'])
  assert.deepEqual((view.frameworks as { rows: unknown[] }[])[0]!.rows, [{ id: 'r1', ref: 'RMiT 10.49', title: 'T', status: 'attention', figure: 'f', detail: 'd' }])
  // 2 frameworks x 40 flagged rows with long details: still under the limit, breaches and PDPA kept.
  const rows = (fw: string) => Array.from({ length: 40 }, (_, i) => ({ id: `${fw}${i}`, ref: `${fw} ${i}`, title: 'A requirement title of some length', status: i % 3 ? 'attention' : 'ok', figure: 'x'.repeat(70), detail: '<'.repeat(150) }))
  const big = frameworksChatView({ frameworks: [{ framework: 'rmit', title: 'RMiT', counts: {}, rows: rows('r') }, { framework: 'pdpa', title: 'PDPA', counts: {}, rows: rows('p') }], breaches: { total: 2, commissioner_notified: 1, subjects_notified: 1 } }, 5900)
  const s = JSON.stringify(big).replace(/</g, '\u003c')
  assert.ok(s.length <= 5900, String(s.length))
  assert.ok(s.includes('commissioner_notified') && s.includes('"pdpa"'))
  // Not the frameworks shape: passed as is.
  assert.deepEqual(frameworksChatView({ rmit: [] }), { rmit: [] })
})
