// An Env for route tests: the D1 stand-in, Map-backed KV, array-backed queues, and a signed-in user.
import app from '../../index'
import { createToken } from '../../lib/auth'
import type { Env } from '../../types'
import type { testDb } from './sqliteDb'
import { fakeVectorize } from './fakeVectorize'

function fakeKv() {
  const m = new Map<string, string>()
  return {
    get: async (k: string, type?: unknown) => {
      const v = m.get(k)
      if (v === undefined) return null
      return type === 'json' || (type as { type?: string } | undefined)?.type === 'json' ? JSON.parse(v) : v
    },
    put: async (k: string, v: string) => { m.set(k, String(v)) },
    delete: async (k: string) => { m.delete(k) },
    list: async ({ prefix = '' }: { prefix?: string } = {}) => ({
      keys: [...m.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })), list_complete: true,
    }),
  }
}

function fakeQueue() {
  const sent: unknown[] = []
  return {
    sent,
    send: async (body: unknown) => { sent.push(body) },
    sendBatch: async (msgs: { body: unknown }[]) => { for (const m of msgs) sent.push(m.body) },
  }
}

export type TestEnv = Env & { ADVISORY_QUEUE: ReturnType<typeof fakeQueue>; REPORT_QUEUE: ReturnType<typeof fakeQueue> }

export function testEnv(t: ReturnType<typeof testDb>, over: Partial<Env> = {}): TestEnv {
  const env = {
    DB: t.d1,
    DATABASE_URL: '', JWT_SECRET_KEY: 'test-secret', GOOGLE_CLIENT_ID: '', OPENROUTER_API_KEY: '',
    DEEPSEEK_API_KEY: '', OTX_API_KEY: '', THREATFOX_API_KEY: '',
    APP_ENV: 'test', OPENROUTER_MODEL: '', SCAN_DEFAULT_SUBNET: '', JWT_EXPIRE_MINUTES: '60', FRONTEND_URL: '',
    KV_CACHE: fakeKv(), ADVISORY_QUEUE: fakeQueue(), REPORT_QUEUE: fakeQueue(),
    REPORTS_BUCKET: {},
    VECTORIZE: fakeVectorize(),
    ...over,
  }
  return env as unknown as TestEnv
}

/**
 * Authorization header for a seeded user (db/testing/seed.ts seedUser sets mfaEnabled, so the auth
 * middleware's MFA gate passes; role, tenant and actions are read from the users row, not the token).
 */
export async function authHeaders(
  env: Env, user: { userId: string; role: string; tenantId: string | null; username: string },
): Promise<Record<string, string>> {
  const token = await createToken(
    { sub: user.userId, role: user.role, username: user.username, ...(user.tenantId ? { tenant_id: user.tenantId } : {}) },
    env.JWT_SECRET_KEY,
  )
  return { Authorization: `Bearer ${token}` }
}

export async function callApi(
  env: Env, method: string, path: string, opts: { body?: unknown; headers?: Record<string, string>; background?: Promise<unknown>[] } = {},
): Promise<Response> {
  const headers: Record<string, string> = { ...opts.headers }
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json'
  const req = new Request(`http://localhost${path}`, {
    method, headers, body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
  })
  // `background`: a test that wants to await what the request leaves to waitUntil (a relationship refresh) passes an array
  const ctx = { waitUntil: (p: Promise<unknown>) => { opts.background?.push(p) }, passThroughOnException: () => {} } as unknown as ExecutionContext
  return app.fetch!(req as never, env, ctx) as unknown as Promise<Response>
}
