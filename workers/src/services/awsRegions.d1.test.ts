// services/awsRegions.ts on D1. Expected values come from the Postgres code of 3583cf4 (`settings || $patch::jsonb`, `enabled = true`).
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedTenant } from '../db/testing/seed'
import { integrations } from '../db/schema.d1'
import { describeInstancesEmpty, describeInstancesPage1, ec2ErrorCode } from '../lib/integrations/fixtures/aws'
import { awsCredentials, refreshAwsRegions, searchOneStaleAwsConnection } from './awsRegions'

before(() => { mock.method(console, 'log', () => {}); mock.method(console, 'warn', () => {}) })
after(() => { mock.restoreAll() })

const ROLE = 'arn:aws:iam::123456789012:role/umeagleeye-reader'
const CREDS = { accessKeyId: 'ASIAFAKE', secretAccessKey: 'fake-secret', sessionToken: 'fake-token' }
const regionsXml = (names: string[]) => `<DescribeRegionsResponse><regionInfo>${names.map((n) => `<item><regionName>${n}</regionName></item>`).join('')}</regionInfo></DescribeRegionsResponse>`

/** A fake EC2: DescribeRegions lists `all`; DescribeInstances answers per region from `answer`. */
function fakeAws(all: string[], answer: (region: string) => Response, onFirst?: () => void) {
  let first = true
  return mock.method(globalThis, 'fetch', async (input: unknown) => {
    const u = new URL(String(input))
    if (first) { first = false; onFirst?.() }
    if (u.searchParams.get('Action') === 'DescribeRegions') return new Response(regionsXml(all))
    return answer(u.host.split('.')[1]!)
  })
}

async function world(settings: Record<string, unknown> = { role_arn: ROLE }) {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const row = (await t.db.insert(integrations).values({ tenantId, kind: 'aws', name: 'AWS prod', settings }).returning())[0]!
  const reload = async () => (await t.db.select().from(integrations).where(eq(integrations.integrationId, row.integrationId)))[0]!
  return { t, env, tenantId, row, reload }
}

test('AWS region search stores regions as a JSON array', async () => {
  const w = await world({ role_arn: ROLE, found_regions: ['r-c-1'], regions_checked_at: '2026-12-01T00:00:00.000Z' })
  const f = fakeAws(['r-a-1', 'r-b-1', 'r-c-1'], (r) => (r === 'r-a-1' ? new Response(describeInstancesPage1) : r === 'r-b-1' ? new Response(describeInstancesEmpty)
    : new Response(ec2ErrorCode('UnauthorizedOperation'), { status: 403 })))
  try {
    const before = new Date()
    const res = await refreshAwsRegions(w.env, w.t.db, w.row, CREDS)
    assert.deepEqual(res, { ok: true, regions: ['r-a-1'], skipped: ['r-c-1'] })
    const row = await w.reload()
    const s = row.settings as Record<string, unknown>
    // a blocked region that held instances before stays; the role and nothing else is untouched
    assert.deepEqual(s.found_regions, ['r-a-1', 'r-c-1'])
    assert.equal(s.role_arn, ROLE)
    assert.match(String(s.regions_checked_at), /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/)
    assert.ok(Date.parse(String(s.regions_checked_at)) >= before.getTime() - 1000)
    assert.ok(row.updatedAt.getTime() >= before.getTime() - 1000)
    const kinds = w.t.raw.prepare(`SELECT json_type(settings, '$.found_regions') AS a, json_type(settings, '$.regions_checked_at') AS b FROM integrations`).get() as { a: string; b: string }
    assert.deepEqual([kinds.a, kinds.b], ['array', 'text'], 'a real JSON array in the column, not a string of one')
    // nothing found: an empty array, not a missing key
    f.mock.restore()
    const g = fakeAws(['r-a-1'], () => new Response(describeInstancesEmpty))
    const again = await refreshAwsRegions(w.env, w.t.db, row, CREDS)
    assert.deepEqual(again, { ok: true, regions: [], skipped: [] })
    assert.deepEqual(((await w.reload()).settings as any).found_regions, [])
    assert.equal((w.t.raw.prepare(`SELECT json_type(settings, '$.found_regions') AS a FROM integrations`).get() as any).a, 'array')
    g.mock.restore()
  } finally { try { f.mock.restore() } catch { /* restored */ } w.t.close() }
})

test('a search stores the most regions AWS has (35) in one update; a failed search only stamps the time', async () => {
  const w = await world({ role_arn: ROLE })
  const names = Array.from({ length: 35 }, (_, i) => `r-x-${i + 1}`)
  const f = fakeAws(names, () => new Response(describeInstancesPage1))
  try {
    const from = w.t.stats.statements
    const res = await refreshAwsRegions(w.env, w.t.db, w.row, CREDS)
    assert.equal(res.ok, true)
    assert.equal(w.t.stats.statements - from, 1, 'one update')
    const row = await w.reload()
    assert.deepEqual((row.settings as any).found_regions.slice().sort(), names.slice().sort())
    f.mock.restore()
    // the next search fails: found_regions stays, the time moves
    const stamp = (row.settings as any).regions_checked_at
    const bad = fakeAws(names, () => new Response(ec2ErrorCode('Throttling'), { status: 503 }))
    await new Promise((r) => setTimeout(r, 5))
    const failed = await refreshAwsRegions(w.env, w.t.db, row, CREDS)
    assert.equal(failed.ok, false)
    const after2 = (await w.reload()).settings as any
    assert.equal(after2.found_regions.length, 35)
    assert.ok(after2.regions_checked_at > stamp)
    bad.mock.restore()
  } finally { try { f.mock.restore() } catch { /* restored */ } w.t.close() }
})

test('a search saves only while the role is still the one searched', async () => {
  const w = await world({ role_arn: ROLE })
  const f = fakeAws(['r-a-1'], () => new Response(describeInstancesPage1),
    () => { w.t.raw.prepare(`UPDATE integrations SET settings = json_set(settings, '$.role_arn', 'arn:aws:iam::999999999999:role/other')`).run() })
  try {
    const res = await refreshAwsRegions(w.env, w.t.db, w.row, CREDS)
    assert.equal(res.ok, true)
    const s = (await w.reload()).settings as any
    assert.equal(s.role_arn, 'arn:aws:iam::999999999999:role/other')
    assert.equal(s.found_regions, undefined, 'the result of the old role is dropped')
  } finally { f.mock.restore(); w.t.close() }
})

test('without a token issuer the credentials fail and the failure stamps the search time', async () => {
  const w = await world({ role_arn: ROLE })
  try {
    const a = await awsCredentials(w.env, w.row)
    assert.deepEqual(a, { ok: false, error: 'AWS integrations are not set up on this server (token issuer missing)' })
    const res = await refreshAwsRegions(w.env, w.t.db, w.row)
    assert.equal(res.ok, false)
    const s = (await w.reload()).settings as any
    assert.deepEqual(Object.keys(s).sort(), ['regions_checked_at', 'role_arn'])
  } finally { w.t.close() }
})

test('the nightly step searches one due connection: never-searched first, enabled AWS only', async () => {
  const w = await world({ role_arn: ROLE, found_regions: [], regions_checked_at: new Date(Date.now() - 30 * 86400_000).toISOString() })
  try {
    const t = w.tenantId
    const never = (await w.t.db.insert(integrations).values({ tenantId: t, kind: 'aws', name: 'never', settings: { role_arn: ROLE } }).returning())[0]!
    await w.t.db.insert(integrations).values({ tenantId: t, kind: 'aws', name: 'disabled', enabled: false, settings: { role_arn: ROLE } })
    await w.t.db.insert(integrations).values({ tenantId: t, kind: 'azure', name: 'azure', settings: { role_arn: ROLE } })
    await w.t.db.insert(integrations).values({ tenantId: t, kind: 'aws', name: 'chosen', settings: { role_arn: ROLE, regions: ['us-east-1'] } })
    // no issuer: the search fails at sign-in, says which connection, and stamps only it
    const msg = await searchOneStaleAwsConnection(w.env, w.t.db)
    assert.match(msg, /^Region search for never failed: AWS integrations are not set up/)
    const stamped = (await w.t.db.select().from(integrations).where(eq(integrations.integrationId, never.integrationId)))[0]!.settings as any
    assert.ok(stamped.regions_checked_at)
    // next night: the old one (never-searched is now stamped yesterday-ish, so only the 30-day-old one and... due ones)
    const msg2 = await searchOneStaleAwsConnection(w.env, w.t.db, new Date(Date.now() + 3 * 86400_000))
    assert.match(msg2, /^Region search for (AWS prod|never) failed/)
    // nothing due
    const quiet = await world({ role_arn: ROLE, regions: ['us-east-1'] })
    assert.equal(await searchOneStaleAwsConnection(quiet.env, quiet.t.db), 'No AWS connection needs a region search')
    quiet.t.close()
  } finally { w.t.close() }
})
