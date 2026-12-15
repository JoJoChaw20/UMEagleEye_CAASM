import test from 'node:test'
import assert from 'node:assert/strict'
import { confirmAdvisory, type ConfirmKv, type ConfirmUser } from './confirm'
import { proposalKey } from './agent'
import { analystAccess } from './access'
import { PRESETS, MIGRATION_ACTIONS } from '../lib/actions'
import type { Q } from './store'

const T = '11111111-1111-1111-1111-111111111111'
const OTHER_T = '99999999-9999-9999-9999-999999999999'
const ADV = '44444444-4444-4444-4444-444444444444'
const TOKEN = 'tok123'
const record = JSON.stringify({ userId: 'u1', tenantId: T, advisoryId: ADV })
const admin: ConfirmUser = { userId: 'u1', role: 'tenant_user', tenantId: T, actions: ['advisory.view', 'advisory.update', 'chatbot.use', 'advisory.close_via_chat'] }

function setup(opts: { raw?: string | null; rows?: Array<Record<string, unknown>> | 'once' } = {}) {
  const store = new Map<string, string>()
  if (opts.raw !== null) store.set(proposalKey(TOKEN), opts.raw ?? record)
  const deleted: string[] = []
  const kv: ConfirmKv = {
    get: async (k) => store.get(k) ?? null,
    delete: async (k) => { deleted.push(k); store.delete(k) },
  }
  const calls: Array<{ text: string; params: unknown[] }> = []
  let won = false
  // closeAdvisory reads the target and the live check, then (only if it may close) runs UPDATE and the audit INSERT.
  // `rows` stands for the target row (with still_detected as the live check); [] is no such advisory in this company.
  const target = opts.rows === 'once' || opts.rows === undefined ? [{ advisory_id: ADV, summary: 'Old OpenSSH on web-01', prev_status: 'open', still_detected: false }] : opts.rows
  const q: Q = async (text, params = []) => {
    calls.push({ text, params })
    if (text.includes('UPDATE advisories')) {
      if (won) return []
      won = true
      return [{ advisory_id: ADV, summary: 'Old OpenSSH on web-01' }]
    }
    if (text.includes('INSERT INTO audit_logs')) return [{ audited: 1 }]
    if (text.includes('AS live')) return target[0]?.still_detected ? [{ live: 1 }] : []
    return target.map(r => ({ prev_status: 'open', ...r }))
  }
  return { kv, q, calls, deleted, store }
}

test('an unknown or expired token is refused and nothing is written', async () => {
  const s = setup({ raw: null })
  const r = await confirmAdvisory({ kv: s.kv, q: s.q, user: admin, token: TOKEN })
  assert.equal(r.ok, false)
  assert.equal(s.calls.length, 0)
})

test('a token that is not a whole record is refused', async () => {
  const s = setup({ raw: '{"userId":"u1"}' })
  const r = await confirmAdvisory({ kv: s.kv, q: s.q, user: admin, token: TOKEN })
  assert.equal(r.ok, false)
  assert.equal(s.calls.length, 0)
})

test('another user is refused and the token survives', async () => {
  const s = setup()
  const r = await confirmAdvisory({ kv: s.kv, q: s.q, user: { ...admin, userId: 'u2' }, token: TOKEN })
  assert.equal(r.ok, false)
  assert.equal(s.calls.length, 0)
  assert.deepEqual(s.deleted, [])
  assert.ok(s.store.has(proposalKey(TOKEN)))
})

test('a user from another company is refused', async () => {
  const s = setup()
  const r = await confirmAdvisory({ kv: s.kv, q: s.q, user: { ...admin, tenantId: OTHER_T }, token: TOKEN })
  assert.equal(r.ok, false)
  assert.equal(s.calls.length, 0)
})

test('a user without the close action is refused', async () => {
  for (const who of [{ role: 'tenant_user', actions: ['advisory.view'] }, { role: 'superadmin', actions: [] as string[] }]) {
    const s = setup()
    const r = await confirmAdvisory({ kv: s.kv, q: s.q, user: { ...admin, ...who }, token: TOKEN })
    assert.equal(r.ok, false, who.role)
    assert.equal(s.calls.length, 0, who.role)
  }
})

test('analystAccess is true for the viewer preset and false for the migrated business owner', () => {
  const viewer = PRESETS.find(p => p.key === 'viewer')!.actions
  assert.equal(analystAccess({ role: 'tenant_user', tenantId: T, actions: viewer }), true)
  assert.equal(analystAccess({ role: 'tenant_user', tenantId: T, actions: MIGRATION_ACTIONS.business_owner }), false)
})

test('success: a read, then one batch that updates the advisory and writes the audit record', async () => {
  const s = setup()
  const r = await confirmAdvisory({ kv: s.kv, q: s.q, user: admin, token: TOKEN })
  assert.deepEqual(r, { ok: true, advisoryId: ADV, summary: 'Old OpenSSH on web-01' })
  assert.equal(s.calls.length, 4)
  const upd = s.calls.find(c => c.text.includes('UPDATE advisories'))!
  assert.match(upd.text, /status = 'resolved'/)
  assert.match(upd.text, /status IN \(SELECT value FROM json_each\(\?5\)\)/)
  assert.deepEqual(upd.params.slice(0, 3), [ADV, T, 'open'])
  assert.deepEqual(upd.params[4], ['open', 'acknowledged', 'in_progress'])
  const aud = s.calls.find(c => c.text.includes('INSERT INTO audit_logs'))!
  assert.match(aud.text, /advisory_status_update/)
  assert.match(aud.text, /'via', 'chatbot'/)
  assert.deepEqual(aud.params.slice(0, 4), [ADV, T, 'u1', 'open'])
  assert.equal(aud.params[4], upd.params[3], 'one stamp per call ties the audit row to this call\'s update')
  assert.deepEqual(s.deleted, [proposalKey(TOKEN)])
})

test('an advisory already handled gives zero rows: refused, no audit, token deleted', async () => {
  const s = setup({ rows: [] })
  const r = await confirmAdvisory({ kv: s.kv, q: s.q, user: admin, token: TOKEN })
  assert.equal(r.ok, false)
  assert.equal(s.calls.length, 2, 'only the read: nothing to update, no audit')
  assert.ok(!s.calls.some(c => /UPDATE|INSERT/.test(c.text)))
  assert.deepEqual(s.deleted, [proposalKey(TOKEN)])
})

test('a used token cannot be replayed', async () => {
  const s = setup()
  assert.equal((await confirmAdvisory({ kv: s.kv, q: s.q, user: admin, token: TOKEN })).ok, true)
  const again = await confirmAdvisory({ kv: s.kv, q: s.q, user: admin, token: TOKEN })
  assert.equal(again.ok, false)
  assert.equal(s.calls.length, 4)
})

test('two concurrent requests with one token: only one wins', async () => {
  const s = setup()
  const [a, b] = await Promise.all([
    confirmAdvisory({ kv: s.kv, q: s.q, user: admin, token: TOKEN }),
    confirmAdvisory({ kv: s.kv, q: s.q, user: admin, token: TOKEN }),
  ])
  assert.equal([a, b].filter(r => r.ok).length, 1)
  assert.equal(s.calls.filter(c => c.text.includes('UPDATE advisories')).length, 2)
})

test('a database failure refuses cleanly and keeps the token for a retry', async () => {
  const s = setup()
  const q: Q = async () => { throw new Error('connection reset') }
  const r = await confirmAdvisory({ kv: s.kv, q, user: admin, token: TOKEN })
  assert.equal(r.ok, false)
  assert.deepEqual(s.deleted, [])
})

// ── The latest scan decides: a problem still detected is not closed ──

const detected = { still_detected: true, hostname: 'web-01', ip_address: '10.0.0.5', last_scanned: '2026-10-08T08:57:34.532Z', alert_type: 'port_opened', port: '445' }

test('a problem the latest scan still detects is not closed, and says why', async () => {
  const s = setup({ rows: [detected] })
  const r = await confirmAdvisory({ kv: s.kv, q: s.q, user: admin, token: TOKEN })
  assert.equal(r.ok, false)
  assert.equal(r.ok === false && r.status, 409)
  assert.match(r.ok === false ? r.error : '', /^Not closed: Port 445 is still detected on web-01\. .*2026-10-08 08:57 UTC/)
  assert.equal(s.calls.length, 2, 'only the read: nothing is closed while the problem is detected')
})

test('the close statement only updates when no alert for the same problem is open', async () => {
  const s = setup()
  await confirmAdvisory({ kv: s.kv, q: s.q, user: admin, token: TOKEN })
  const text = s.calls.find(c => c.text.includes('UPDATE advisories'))!.text
  assert.match(text, /NOT EXISTS \(SELECT 1 FROM events o JOIN events e ON /)
  assert.match(text, /o\.status IN \('open', 'in_progress'\)/)
  assert.match(text, /CAST\(o\.details->>'port' AS TEXT\) IS CAST\(e\.details->>'port' AS TEXT\)/)
  assert.match(text, /a\.tenant_id = \?2/)
  assert.match(s.calls.find(c => c.text.includes('INSERT INTO audit_logs'))!.text, /'last_scanned'/)
  assert.match(s.calls.find(c => c.text.includes('FROM advisories v') && !c.text.includes('AS live'))!.text, /a\.tenant_id = \?2/)
})

test('an advisory already handled, with nothing still detected, gives the plain refusal', async () => {
  const s = setup({ rows: [{ ...detected, still_detected: false, prev_status: 'resolved' }] })
  const r = await confirmAdvisory({ kv: s.kv, q: s.q, user: admin, token: TOKEN })
  assert.equal(r.ok, false)
  assert.match(r.ok === false ? r.error : '', /already resolved or is no longer available/)
})
