// Sign-in, MFA, break-glass and account routes (routes/auth.ts, middleware/auth.ts) on D1.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { authenticator } from 'otplib'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { TEST_PASSWORD, freshCode, seedLogin, seedTenant, seedUser, testPasswordHash } from '../db/testing/seed'
import { auditLogs, mfaRecoveryCodes, platformMfaResets, users } from '../db/schema.d1'
import { hashRecoveryCode, sha256Hex } from '../lib/mfa'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as Record<string, any>

async function userRow(t: ReturnType<typeof testDb>, userId: string) {
  return t.raw.prepare('SELECT * FROM users WHERE user_id = ?').get(userId) as Record<string, any>
}

test('login with password then TOTP returns a session for the user', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const u = await seedLogin(t.db, { tenantId, role: 'tenant_user', username: 'carol' })
    const login = await callApi(env, 'POST', '/api/v1/auth/login', { body: { username: 'carol', password: TEST_PASSWORD } })
    assert.equal(login.status, 200)
    const step = await json(login)
    assert.equal(step.stage, 'verify')
    assert.equal((await userRow(t, u.userId)).last_login, null, 'last_login waits for the MFA step')

    const verify = await callApi(env, 'POST', '/api/v1/auth/mfa/verify', { body: { mfa_token: step.mfa_token, code: authenticator.generate(u.secret) } })
    assert.equal(verify.status, 200)
    const out = await json(verify)
    assert.equal(typeof out.access_token, 'string')
    assert.equal(out.user_id, u.userId)
    assert.equal(out.role, 'tenant_user')
    const row = await userRow(t, u.userId)
    assert.match(row.last_login, ISO)
    assert.ok(typeof row.totp_last_step === 'number')
    // the token works, and the profile carries booleans and an ISO date, not 0/1
    const me = await json(await callApi(env, 'GET', '/api/v1/auth/me', { headers: { Authorization: `Bearer ${out.access_token}` } }))
    assert.equal(me.mfaEnabled, true)
    assert.equal(me.isActive, true)
    assert.equal(me.hasPassword, true)
    assert.equal(me.google_connected, false)
    assert.equal(me.password_change_required, false)
    assert.match(me.lastLogin, ISO)
    assert.match(me.createdAt, ISO)
    assert.deepEqual(me.actions, [])
    // the same code again is a replay
    const again = await callApi(env, 'POST', '/api/v1/auth/mfa/verify', { body: { mfa_token: step.mfa_token, code: authenticator.generate(u.secret) } })
    assert.equal(again.status, 401)
    // wrong password
    assert.equal((await callApi(env, 'POST', '/api/v1/auth/login', { body: { username: 'carol', password: 'nope' } })).status, 401)
    const failed = await t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'auth.login_failed'))
    assert.equal(failed.length, 1)
  } finally { t.close() }
})

test('a token issued before sessions_valid_after is refused', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const u = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'dave' })
    const headers = await authHeaders(env, { userId: u, role: 'tenant_user', tenantId, username: 'dave' })
    assert.equal((await callApi(env, 'GET', '/api/v1/auth/me', { headers })).status, 200)
    await t.db.update(users).set({ sessionsValidAfter: new Date(Date.now() + 60_000) }).where(eq(users.userId, u))
    const refused = await callApi(env, 'GET', '/api/v1/auth/me', { headers })
    assert.equal(refused.status, 401)
    assert.equal((await json(refused)).detail, 'Your session has ended. Sign in again.')
    // a stamp in the past does not end the session
    await t.db.update(users).set({ sessionsValidAfter: new Date(Date.now() - 3_600_000) }).where(eq(users.userId, u))
    assert.equal((await callApi(env, 'GET', '/api/v1/auth/me', { headers })).status, 200)
  } finally { t.close() }
})

test('the middleware refuses a deactivated account, flips a due scheduled deactivation, and a tenantless account', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const due = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'due', scheduledDeactivationAt: new Date(Date.now() - 1000) })
    const res = await callApi(env, 'GET', '/api/v1/auth/me', { headers: await authHeaders(env, { userId: due, role: 'tenant_user', tenantId, username: 'due' }) })
    assert.equal(res.status, 401)
    assert.equal((await userRow(t, due)).is_active, 0, 'flipIfDue stored the flag')
    const future = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'later', scheduledDeactivationAt: new Date(Date.now() + 3_600_000) })
    assert.equal((await callApi(env, 'GET', '/api/v1/auth/me', { headers: await authHeaders(env, { userId: future, role: 'tenant_user', tenantId, username: 'later' }) })).status, 200)
    assert.equal((await userRow(t, future)).is_active, 1)
    const lone = await seedUser(t.db, { tenantId: null, role: 'tenant_user', username: 'lone' })
    const h = await authHeaders(env, { userId: lone, role: 'tenant_user', tenantId: null, username: 'lone' })
    assert.equal((await callApi(env, 'GET', '/api/v1/notices', { headers: h })).status, 403)
    assert.equal((await callApi(env, 'GET', '/api/v1/auth/me', { headers: h })).status, 200)
  } finally { t.close() }
})

test('MFA set-up: start, then finish in one guarded batch (pending secret becomes the secret, ten recovery codes)', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const u = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'erin', passwordHash: await testPasswordHash(), mfaEnabled: false })
    const step = await json(await callApi(env, 'POST', '/api/v1/auth/login', { body: { username: 'erin', password: TEST_PASSWORD } }))
    assert.equal(step.stage, 'enrol')
    const start = await callApi(env, 'POST', '/api/v1/auth/mfa/enrol/start', { body: { mfa_token: step.mfa_token } })
    assert.equal(start.status, 200)
    const started = await json(start)
    assert.equal(typeof started.totp_secret, 'string')
    assert.equal(started.two_devices, false)
    assert.equal((await userRow(t, u)).mfa_pending_secret, started.totp_secret)
    // a second start without new_secret keeps the same secret (two tabs show the same QR)
    const resumed = await json(await callApi(env, 'POST', '/api/v1/auth/mfa/enrol/start', { body: { mfa_token: step.mfa_token } }))
    assert.equal(resumed.totp_secret, started.totp_secret)
    const replaced = await json(await callApi(env, 'POST', '/api/v1/auth/mfa/enrol/start', { body: { mfa_token: step.mfa_token, new_secret: true } }))
    assert.notEqual(replaced.totp_secret, started.totp_secret)

    // stale recovery codes from an earlier attempt are replaced, not added to
    await t.db.insert(mfaRecoveryCodes).values({ userId: u, codeHash: 'old-hash' })
    const code = authenticator.generate(replaced.totp_secret)
    const fin = await callApi(env, 'POST', '/api/v1/auth/mfa/enrol/finish', { body: { mfa_token: step.mfa_token, code } })
    assert.equal(fin.status, 200)
    const done = await json(fin)
    assert.equal(typeof done.access_token, 'string')
    assert.equal(done.recovery_codes.length, 10)
    const row = await userRow(t, u)
    assert.equal(row.mfa_enabled, 1)
    assert.equal(row.totp_secret, replaced.totp_secret)
    assert.equal(row.mfa_pending_secret, null)
    assert.match(row.last_login, ISO)
    assert.ok(typeof row.totp_last_step === 'number')
    const codes = await t.db.select().from(mfaRecoveryCodes).where(eq(mfaRecoveryCodes.userId, u))
    assert.equal(codes.length, 10)
    assert.ok(!codes.some((c) => c.codeHash === 'old-hash'))
    assert.ok(codes.every((c) => c.usedAt === null))

    // finishing again: MFA is already on
    const twice = await callApi(env, 'POST', '/api/v1/auth/mfa/enrol/finish', { body: { mfa_token: step.mfa_token, code } })
    assert.equal(twice.status, 409)
    assert.equal((await t.db.select().from(mfaRecoveryCodes).where(eq(mfaRecoveryCodes.userId, u))).length, 10)
  } finally { t.close() }
})

test('a lost race on MFA set-up writes nothing (no codes added when the guard fails)', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const u = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'finn', passwordHash: await testPasswordHash(), mfaEnabled: false })
    const step = await json(await callApi(env, 'POST', '/api/v1/auth/login', { body: { username: 'finn', password: TEST_PASSWORD } }))
    const started = await json(await callApi(env, 'POST', '/api/v1/auth/mfa/enrol/start', { body: { mfa_token: step.mfa_token } }))
    const code = authenticator.generate(started.totp_secret)
    const [a, b] = await Promise.all([
      callApi(env, 'POST', '/api/v1/auth/mfa/enrol/finish', { body: { mfa_token: step.mfa_token, code } }),
      callApi(env, 'POST', '/api/v1/auth/mfa/enrol/finish', { body: { mfa_token: step.mfa_token, code } }),
    ])
    const statuses = [a.status, b.status]
    assert.equal(statuses.filter((s) => s === 200).length, 1)
    assert.ok(statuses.some((s) => s === 401 || s === 409))
    assert.equal((await t.db.select().from(mfaRecoveryCodes).where(eq(mfaRecoveryCodes.userId, u))).length, 10)
  } finally { t.close() }
})

test('a recovery code signs in once, and the codes left count follows', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const u = await seedLogin(t.db, { tenantId, role: 'tenant_user', username: 'gus' })
    const raw = ['AAAAA-BBBBB', 'CCCCC-DDDDD', 'EEEEE-FFFFF']
    for (const r of raw) await t.db.insert(mfaRecoveryCodes).values({ userId: u.userId, codeHash: await hashRecoveryCode(r) })
    const mfaToken = async () => (await json(await callApi(env, 'POST', '/api/v1/auth/login', { body: { username: 'gus', password: TEST_PASSWORD } }))).mfa_token
    const ok = await callApi(env, 'POST', '/api/v1/auth/mfa/verify', { body: { mfa_token: await mfaToken(), recovery_code: raw[0] } })
    assert.equal(ok.status, 200)
    const out = await json(ok)
    assert.equal(out.recovery_codes_left, 2)
    assert.equal(typeof out.recovery_codes_left, 'number')
    const used = await t.db.select().from(mfaRecoveryCodes).where(eq(mfaRecoveryCodes.userId, u.userId))
    assert.equal(used.filter((c) => c.usedAt !== null).length, 1)
    assert.ok(used.find((c) => c.usedAt)!.usedAt instanceof Date)
    assert.equal((await callApi(env, 'POST', '/api/v1/auth/mfa/verify', { body: { mfa_token: await mfaToken(), recovery_code: raw[0] } })).status, 401)
    const status = await json(await callApi(env, 'GET', '/api/v1/auth/mfa/status', { headers: { Authorization: `Bearer ${out.access_token}` } }))
    assert.deepEqual(status, { mfa_enabled: true, mfa_exempt: false, recovery_codes_left: 2 })
  } finally { t.close() }
})

test('new recovery codes replace the old ones (step-up with password and code)', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const u = await seedLogin(t.db, { tenantId, role: 'tenant_user', username: 'hana' })
    await t.db.insert(mfaRecoveryCodes).values({ userId: u.userId, codeHash: 'old-1' })
    const headers = await authHeaders(env, { userId: u.userId, role: 'tenant_user', tenantId, username: 'hana' })
    const res = await callApi(env, 'POST', '/api/v1/auth/mfa/recovery-codes', {
      headers, body: { password: TEST_PASSWORD, code: await freshCode(t.db, u.userId, u.secret) },
    })
    assert.equal(res.status, 200)
    assert.equal((await json(res)).recovery_codes.length, 10)
    const rows = await t.db.select().from(mfaRecoveryCodes).where(eq(mfaRecoveryCodes.userId, u.userId))
    assert.equal(rows.length, 10)
    assert.ok(!rows.some((r) => r.codeHash === 'old-1'))
    const bad = await callApi(env, 'POST', '/api/v1/auth/mfa/recovery-codes', { headers, body: { password: 'wrong', code: '000000' } })
    assert.equal(bad.status, 401)
  } finally { t.close() }
})

test('change password, set password, language and actions', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const u = await seedLogin(t.db, { tenantId, role: 'tenant_user', username: 'ivy' })
    const headers = await authHeaders(env, { userId: u.userId, role: 'tenant_user', tenantId, username: 'ivy' })
    assert.equal((await callApi(env, 'POST', '/api/v1/auth/change-password', { headers, body: { current_password: 'bad', new_password: 'Another-Pass-77x' } })).status, 400)
    const ok = await callApi(env, 'POST', '/api/v1/auth/change-password', { headers, body: { current_password: TEST_PASSWORD, new_password: 'Another-Pass-77x' } })
    assert.equal(ok.status, 200)
    assert.equal((await userRow(t, u.userId)).password_change_required, 0)
    assert.equal((await callApi(env, 'POST', '/api/v1/auth/set-password', { headers, body: { new_password: 'Third-Pass-88xy' } })).status, 409)
    const g = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'gina', passwordHash: 'google_oauth_no_password' })
    const gh = await authHeaders(env, { userId: g, role: 'tenant_user', tenantId, username: 'gina' })
    assert.equal((await callApi(env, 'POST', '/api/v1/auth/set-password', { headers: gh, body: { new_password: 'Third-Pass-88xy' } })).status, 200)
    const lang = await callApi(env, 'PUT', '/api/v1/auth/me/language', { headers, body: { language: 'ms' } })
    assert.equal(lang.status, 200)
    assert.equal((await userRow(t, u.userId)).language, 'ms')
    assert.equal((await callApi(env, 'GET', '/api/v1/auth/actions', { headers })).status, 200)
  } finally { t.close() }
})

const realFetch = globalThis.fetch
function fakeGoogle(info: { sub: string; email: string; email_verified?: boolean }) {
  globalThis.fetch = (async (url: unknown) => {
    const u = String(url)
    if (u.includes('tokeninfo')) return new Response(JSON.stringify({ aud: 'client-1' }), { status: 200 })
    return new Response(JSON.stringify(info), { status: 200 })
  }) as typeof fetch
}

test('Google sign-in links a verified email, then the MFA step follows; Google connect sets google_id and email', async () => {
  const t = testDb()
  try {
    const env = testEnv(t, { GOOGLE_CLIENT_ID: 'client-1' })
    const tenantId = await seedTenant(t.db)
    const u = await seedLogin(t.db, { tenantId, role: 'tenant_user', username: 'jon', email: 'jon@example.com' })
    fakeGoogle({ sub: 'g-1', email: 'jon@example.com', email_verified: true })
    const res = await callApi(env, 'POST', '/api/v1/auth/google', { body: { access_token: 'tok' } })
    assert.equal(res.status, 200)
    assert.equal((await json(res)).stage, 'verify')
    assert.equal((await userRow(t, u.userId)).google_id, 'g-1')
    // unknown address
    fakeGoogle({ sub: 'g-2', email: 'nobody@example.com', email_verified: true })
    assert.equal((await callApi(env, 'POST', '/api/v1/auth/google', { body: { access_token: 'tok' } })).status, 403)

    // connect: an account with no email gets the verified one
    const k = await seedLogin(t.db, { tenantId, role: 'tenant_user', username: 'kim' })
    fakeGoogle({ sub: 'g-3', email: 'kim@example.com', email_verified: true })
    const headers = await authHeaders(env, { userId: k.userId, role: 'tenant_user', tenantId, username: 'kim' })
    const conn = await callApi(env, 'POST', '/api/v1/auth/google/connect', {
      headers, body: { access_token: 'tok', password: TEST_PASSWORD, code: await freshCode(t.db, k.userId, k.secret) },
    })
    assert.equal(conn.status, 200)
    const row = await userRow(t, k.userId)
    assert.equal(row.google_id, 'g-3')
    assert.equal(row.email, 'kim@example.com')
    // a second connect with another Google account is refused
    fakeGoogle({ sub: 'g-4', email: 'kim2@example.com', email_verified: true })
    const again = await callApi(env, 'POST', '/api/v1/auth/google/connect', {
      headers, body: { access_token: 'tok', password: TEST_PASSWORD, code: await freshCode(t.db, k.userId, k.secret) },
    })
    assert.equal(again.status, 409)
    // a Google id or email that belongs to someone else: unique violation reads as 409, not 500
    const l = await seedLogin(t.db, { tenantId, role: 'tenant_user', username: 'lee' })
    fakeGoogle({ sub: 'g-3', email: 'lee@example.com', email_verified: true })
    const clash = await callApi(env, 'POST', '/api/v1/auth/google/connect', {
      headers: await authHeaders(env, { userId: l.userId, role: 'tenant_user', tenantId, username: 'lee' }),
      body: { access_token: 'tok', password: TEST_PASSWORD, code: await freshCode(t.db, l.userId, l.secret) },
    })
    assert.equal(clash.status, 409)
  } finally { globalThis.fetch = realFetch; t.close() }
})

test('break-glass: request, confirm (24 h hold), cancel and the due reset at sign-in', async () => {
  const t = testDb()
  try {
    const sent: unknown[] = []
    const env = testEnv(t, { PLATFORM_MFA_RESET: 'the-one-time-secret', FRONTEND_URL: 'https://app.test', MAIL_FROM: 'x@test',
      EMAIL: { send: async (m: unknown) => { sent.push(m) } } as never })
    const p = await seedLogin(t.db, { tenantId: null, role: 'superadmin', username: 'root', email: 'root@example.com' })
    const ask = await callApi(env, 'POST', '/api/v1/auth/mfa/break-glass/request', {
      body: { email: 'root@example.com', password: TEST_PASSWORD, reset_secret: 'the-one-time-secret' },
    })
    assert.equal(ask.status, 202)
    assert.equal(sent.length, 1)
    const text = String((sent[0] as { text: string }).text)
    const confirm = /confirm=([\w-]+)/.exec(text)![1]!
    assert.match(text, /cancel=[\w-]+/)
    const [reset] = await t.db.select().from(platformMfaResets).where(eq(platformMfaResets.userId, p.userId))
    assert.equal(reset!.status, 'requested')
    assert.ok(reset!.requestedAt instanceof Date)
    // the same secret twice: refused (the unique index), same answer
    assert.equal((await callApi(env, 'POST', '/api/v1/auth/mfa/break-glass/request', {
      body: { email: 'root@example.com', password: TEST_PASSWORD, reset_secret: 'the-one-time-secret' },
    })).status, 202)
    assert.equal((await t.db.select().from(platformMfaResets)).length, 1)

    const conf = await callApi(env, 'POST', '/api/v1/auth/mfa/break-glass/confirm', { body: { token: confirm } })
    assert.equal(conf.status, 200)
    const confirmed = await json(conf)
    assert.match(confirmed.effective_at, ISO)
    const afterConfirm = await t.raw.prepare('SELECT status, confirmed_at, effective_at FROM platform_mfa_resets').get() as Record<string, any>
    assert.equal(afterConfirm.status, 'confirmed')
    assert.match(afterConfirm.confirmed_at, ISO)
    assert.equal(afterConfirm.effective_at, confirmed.effective_at)
    assert.equal((await callApi(env, 'POST', '/api/v1/auth/mfa/break-glass/confirm', { body: { token: confirm } })).status, 400)

    // hold not over: sign-in still asks for the code
    const early = await json(await callApi(env, 'POST', '/api/v1/auth/login', { body: { username: 'root', password: TEST_PASSWORD } }))
    assert.equal(early.stage, 'verify')
    // hold over: the next sign-in clears MFA and starts set-up again
    t.raw.prepare("UPDATE platform_mfa_resets SET effective_at = '2020-01-01T00:00:00.000Z'").run()
    const late = await json(await callApi(env, 'POST', '/api/v1/auth/login', { body: { username: 'root', password: TEST_PASSWORD } }))
    assert.equal(late.stage, 'enrol')
    const row = await userRow(t, p.userId)
    assert.equal(row.mfa_enabled, 0)
    assert.equal(row.totp_secret, null)
    assert.match(row.sessions_valid_after, ISO)
    const done = t.raw.prepare('SELECT status, completed_at FROM platform_mfa_resets').get() as Record<string, any>
    assert.equal(done.status, 'done')
    assert.match(done.completed_at, ISO)
    assert.equal((await t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'auth.break_glass_applied'))).length, 1)

    // cancel link of a second request
    await t.db.delete(platformMfaResets)
    const cancelToken = 'cancel-token-1'
    await t.db.insert(platformMfaResets).values({
      userId: p.userId, secretHash: await sha256Hex('s2'), confirmHash: await sha256Hex('c2'), cancelHash: await sha256Hex(cancelToken),
    })
    const canc = await callApi(env, 'POST', '/api/v1/auth/mfa/break-glass/cancel', { body: { token: cancelToken } })
    assert.equal(canc.status, 200)
    assert.equal((t.raw.prepare('SELECT status FROM platform_mfa_resets').get() as { status: string }).status, 'cancelled')
  } finally { t.close() }
})

test('login with no such user and a deactivated user both answer 401', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    await seedLogin(t.db, { tenantId, role: 'tenant_user', username: 'off', isActive: false })
    assert.equal((await callApi(env, 'POST', '/api/v1/auth/login', { body: { username: 'ghost', password: 'x' } })).status, 401)
    assert.equal((await callApi(env, 'POST', '/api/v1/auth/login', { body: { username: 'off', password: TEST_PASSWORD } })).status, 401)
  } finally { t.close() }
})
