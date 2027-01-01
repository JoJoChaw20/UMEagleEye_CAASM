// research_official's runner: the tenant's own device names are removed before NVD is asked, and the question is noted once.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { kbGaps } from '../db/schema.d1'
import type { Env } from '../types'
import { chatGapNoter } from './gaps'
import { researchRunner } from './research'

test('researchRunner drops the tenant\'s host names (whole or first label) before asking NVD, and notes the gap with the link', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    await seedAsset(t.db, { tenantId, hostname: 'finance-pc.corp.local' })
    const urls: string[] = []
    const fetcher = (async (url: string) => { urls.push(String(url)); return new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 }) }) as unknown as typeof fetch
    const kv = new Map<string, string>()
    const env = { KV_CACHE: { get: async (k: string) => kv.get(k) ?? null, put: async (k: string, v: string) => { kv.set(k, v) } } } as unknown as Env
    const pending: Promise<unknown>[] = []
    const run = researchRunner(env, t.db, tenantId, chatGapNoter(t.db, tenantId, (p) => { pending.push(p) }), fetcher)
    const r = await run('finance-pc process injection')
    await Promise.all(pending)
    assert.equal(urls.length, 1)
    assert.doesNotMatch(urls[0]!, /finance/)
    assert.match(urls[0]!, /keywordSearch=process\+injection/)
    assert.equal(r.techniques[0]?.id, 'T1055')
    const [gap] = await t.db.select().from(kbGaps)
    assert.equal(gap!.phrase, 'process injection')
    assert.equal(gap!.sourceUrl, 'https://attack.mitre.org/techniques/T1055/')
  } finally { t.close() }
})
