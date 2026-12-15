// The URL-host helpers (services/ctiSql.ts) stay small once compiled. D1's engine (workerd) refuses a statement whose
// program is too big (measured 15 Dec 2026: 10,948 VDBE opcodes accepted, 32,818 refused with "out of memory:
// SQLITE_NOMEM"); node:sqlite has no such cap, so these tests count the opcodes (EXPLAIN rows) themselves.
import test from 'node:test'
import assert from 'node:assert/strict'
import { sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedTenant, seedUser } from '../db/testing/seed'
import { agents, ctiIndicators } from '../db/schema.d1'
import { urlHostAfterUserSql, urlHostSql, urlOnIpv4Sql } from './ctiSql'
import { indicatorUseSql } from './threatIntel'

const CAP = 10_000
const KEY = 'agent-key-for-the-ctisql-test'
const ops = (t: ReturnType<typeof testDb>, text: string) => t.raw.prepare(`EXPLAIN ${text}`).all().length

test('each URL-host helper compiles to a small program', () => {
  const t = testDb()
  try {
    const one = (helper: ReturnType<typeof sql>) => t.db.all(sql`SELECT ${helper} AS x FROM cti_indicators c`).getQuery()
    for (const [name, helper] of [
      ['urlHostSql', urlHostSql(sql`c.value`)],
      ['urlHostAfterUserSql', urlHostAfterUserSql(sql`c.value`)],
      ['urlOnIpv4Sql', urlOnIpv4Sql(sql`c.value`)],
      ['indicatorUseSql', indicatorUseSql('c')],
    ] as const) {
      const n = ops(t, (one(helper) as { sql: string }).sql)
      assert.ok(n < 1_000, `${name}: ${n} opcodes`)
    }
  } finally { t.close() }
})

test('the CTI list, lookup and the agents\' sightings re-check stay under the engine cap, with the same answers', async () => {
  const t = testDb()
  const seen = new Set<string>()
  const prepare = t.d1.prepare.bind(t.d1)
  ;(t.d1 as { prepare: (s: string) => unknown }).prepare = (s: string) => { seen.add(s); return prepare(s) }
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
    const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'pc-01', ipAddress: '10.0.0.5' })
    const hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(KEY)))).map((b) => b.toString(16).padStart(2, '0')).join('')
    const [agent] = await t.db.insert(agents).values({ tenantId, name: 'pc-01', apiKeyHash: hash, hostAssetId: assetId }).returning()
    for (const value of ['http://1.2.3.4:80/x', 'http://u@evil.example/x', 'https://5.6.7.8', 'http://u@9.8.7.6/y']) {
      await t.db.insert(ctiIndicators).values({ source: 'ThreatFox', indicatorType: 'url', value, confidenceScore: '0.90', lastSeen: new Date() })
    }
    const get = async (path: string) => {
      const r = await callApi(env, 'GET', `/api/v1/cti${path}`, { headers })
      const body = (await r.json()) as any
      assert.equal(r.status, 200, `${path}: ${JSON.stringify(body)}`)
      return body
    }
    const list = await get('/indicators?limit=500')
    assert.deepEqual(Object.fromEntries(list.items.map((i: any) => [i.value, i.used_for])), {
      'http://1.2.3.4:80/x': 'agents', 'http://u@evil.example/x': 'assets', 'https://5.6.7.8': 'agents', 'http://u@9.8.7.6/y': 'agents',
    })
    assert.equal((await get('/indicators?use=agents')).total, 3)
    assert.equal((await get('/indicators?use=reference')).total, 0)
    assert.equal((await get('/indicators?use=in_use')).total, 4)
    await get('/lookup?value=http://1.2.3.4:80/x')
    const res = await callApi(env, 'POST', '/api/v1/sightings', {
      headers: { Authorization: `Bearer ${KEY}`, 'X-Agent-ID': agent!.agentId },
      body: { hits: [{ type: 'ip', value: '9.8.7.6', via: 'connection', count: 1 }] },
    })
    assert.equal(res.status, 200)
    assert.equal(((await res.json()) as any).accepted, 1, 'the URL on the IPv4 host 9.8.7.6 (after user@) matches')
    const sizes = [...seen].map((s) => [ops(t, s), s.replace(/\s+/g, ' ').slice(0, 120)] as const).sort((a, b) => b[0] - a[0])
    assert.ok(sizes.length > 5)
    assert.ok(sizes[0]![0] < CAP, `largest program ${sizes[0]![0]} opcodes: ${sizes[0]![1]}`)
  } finally { t.close() }
})
