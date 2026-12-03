import { test } from 'node:test'
import assert from 'node:assert/strict'
import { assumeRole, readInstances, searchRegions, SYNC_MAX_CALLS } from './awsClient'
import {
  describeInstancesEmpty, describeInstancesPage1, describeInstancesPage2, describeRegions, ec2ErrorCode, stsErrorJson, stsJson,
} from './fixtures/aws'

const TOO_MANY_TEXT = "Too many regions or pages for one run: list the regions to read in the connection's settings"
const CREDS = { accessKeyId: 'ASIAX', secretAccessKey: 'secret', sessionToken: 'tok' }
const ARN = 'arn:aws:iam::123456789012:role/umeagleeye-reader'
const xml = (body: string, status = 200) => new Response(body, { status })

function fake(handler: (url: URL, init: RequestInit) => Response | Promise<Response>) {
  const calls: { url: URL; init: RequestInit }[] = []
  const f = (async (input: any, init: RequestInit = {}) => {
    const url = new URL(String(input))
    calls.push({ url, init })
    return handler(url, init)
  }) as typeof fetch
  return { f, calls }
}
const regionOf = (u: URL) => u.host.split('.')[1]!
const hdr = (init: RequestInit, k: string) => (init.headers as Record<string, string>)[k]

test('assumeRole: unsigned form POST, returns creds', async () => {
  const { f, calls } = fake(() => xml(stsJson))
  const r = await assumeRole(ARN, 'a.b.c', 'abcdef123456', f)
  assert.ok(r.ok)
  assert.equal(r.creds.sessionToken, 'exampleSessionToken')
  const { url, init } = calls[0]!
  assert.equal(url.href, 'https://sts.us-east-1.amazonaws.com/')
  assert.equal(init.method, 'POST')
  const h = init.headers as Record<string, string>
  assert.ok(!Object.keys(h).some((k) => k.toLowerCase() === 'authorization'))
  assert.equal(h['accept'], 'application/json')
  const body = new URLSearchParams(String(init.body))
  assert.equal(body.get('Action'), 'AssumeRoleWithWebIdentity')
  assert.equal(body.get('DurationSeconds'), '900')
  assert.equal(body.get('WebIdentityToken'), 'a.b.c')
  assert.equal(body.get('RoleSessionName'), 'umeagleeye-abcdef12')
})

test('assumeRole: STS AccessDenied maps to text', async () => {
  const { f } = fake(() => xml(stsErrorJson('AccessDenied'), 403))
  const r = await assumeRole(ARN, 'x', 'tenant00', f)
  assert.ok(!r.ok)
  assert.match(r.error, /trust policy/)
})

test("assumeRole: STS error keeps AWS's own reason, capped", async () => {
  const { f } = fake(() => xml(stsErrorJson('InvalidIdentityToken'), 400))
  const r = await assumeRole(ARN, 'x', 'tenant00', f)
  assert.ok(!r.ok)
  assert.equal(r.error, 'AWS could not verify UMEagleEye: check the identity provider URL and audience (AWS: InvalidIdentityToken example)')
  const long = JSON.stringify({ Error: { Code: 'InvalidIdentityToken', Message: 'y'.repeat(500) } })
  const r2 = await assumeRole(ARN, 'x', 'tenant00', fake(() => xml(long, 400)).f)
  assert.ok(!r2.ok)
  assert.ok(r2.error.length < 400)
})

const regionsXml = `<DescribeRegionsResponse><regionInfo>${['r-a-1', 'r-b-1', 'r-c-1'].map((n) => `<item><regionName>${n}</regionName></item>`).join('')}</regionInfo></DescribeRegionsResponse>`

test('searchRegions: found, empty, denied; 1 + 3 calls', async () => {
  const { f, calls } = fake((u) => {
    if (u.searchParams.get('Action') === 'DescribeRegions') return xml(regionsXml)
    const r = regionOf(u)
    if (r === 'r-a-1') return xml(describeInstancesPage1)
    if (r === 'r-b-1') return xml(describeInstancesEmpty)
    return xml(ec2ErrorCode('UnauthorizedOperation'), 403)
  })
  const r = await searchRegions(CREDS, f)
  assert.deepEqual(r, { ok: true, regions: ['r-a-1'], skipped: ['r-c-1'] })
  assert.equal(calls.length, 4)
  assert.equal(calls[1]!.url.searchParams.get('MaxResults'), '5')
})

test('searchRegions: HTTP 500 names the region', async () => {
  const { f } = fake((u) => u.searchParams.get('Action') === 'DescribeRegions' ? xml(regionsXml) : xml('boom', 500))
  const r = await searchRegions(CREDS, f)
  assert.ok(!r.ok)
  assert.match(r.error, /r-[abc]-1/)
})

test('searchRegions: DescribeRegions fixture parses', async () => {
  const { f } = fake((u) => u.searchParams.get('Action') === 'DescribeRegions' ? xml(describeRegions) : xml(describeInstancesEmpty))
  const r = await searchRegions(CREDS, f)
  assert.deepEqual(r, { ok: true, regions: [], skipped: [] })
})

test('readInstances: follows nextToken, signs with session token, 3 calls', async () => {
  const { f, calls } = fake((u) => {
    if (regionOf(u) === 'r-a-1') return xml(u.searchParams.has('NextToken') ? describeInstancesPage2 : describeInstancesPage1)
    return xml(describeInstancesPage2)
  })
  const r = await readInstances(CREDS, '123456789012', ['r-a-1', 'r-b-1'], 50, f)
  assert.ok(r.ok)
  assert.equal(r.records.length, 4)   // page1: running + stopped (terminated dropped), page2: 1, r-b-1: 1
  assert.equal(calls.length, 3)
  for (const c of calls) assert.equal(hdr(c.init, 'x-amz-security-token'), 'tok')
  assert.equal(calls[1]!.url.searchParams.get('NextToken'), 'token-page-2-example')
})

test('readInstances: NextToken with + / = is percent-encoded', async () => {
  const tok = 'a+b/c=='
  const { f, calls } = fake((u) => u.searchParams.has('NextToken')
    ? xml(describeInstancesPage2)
    : xml(describeInstancesPage1.replace('token-page-2-example', tok)))
  const r = await readInstances(CREDS, '1', ['r-a-1'], 50, f)
  assert.ok(r.ok)
  assert.ok(calls[1]!.url.search.includes('NextToken=a%2Bb%2Fc%3D%3D'))
})

test('readInstances: limit caps records and stops paging', async () => {
  const { f, calls } = fake(() => xml(describeInstancesPage1))
  const r = await readInstances(CREDS, '1', ['r-a-1', 'r-b-1'], 1, f)
  assert.ok(r.ok)
  assert.equal(r.records.length, 1)
  assert.equal(calls.length, 1)
})

test('readInstances: UnauthorizedOperation region is skipped', async () => {
  const { f } = fake((u) => regionOf(u) === 'r-a-1' ? xml(ec2ErrorCode('UnauthorizedOperation'), 403) : xml(describeInstancesPage2))
  const r = await readInstances(CREDS, '1', ['r-a-1', 'r-b-1'], 50, f)
  assert.ok(r.ok)
  assert.deepEqual(r.skipped, ['r-a-1'])
  assert.equal(r.records.length, 1)
})

test('readInstances: HTTP 500 names the region', async () => {
  const { f } = fake(() => xml('oops', 500))
  const r = await readInstances(CREDS, '1', ['r-a-1'], 50, f)
  assert.ok(!r.ok)
  assert.match(r.error, /r-a-1/)
})

test('readInstances: 200 with HTML body fails, not zero records', async () => {
  const { f } = fake(() => xml('<html><body>Proxy login</body></html>'))
  const r = await readInstances(CREDS, '1', ['r-a-1'], 50, f)
  assert.ok(!r.ok)
  assert.match(r.error, /r-a-1/)
})

test('readInstances: 13 regions stops at SYNC_MAX_CALLS', async () => {
  const regions = Array.from({ length: 13 }, (_, i) => `r-x-${i + 1}`)
  const { f, calls } = fake(() => xml(describeInstancesEmpty))
  const r = await readInstances(CREDS, '1', regions, 50, f)
  assert.ok(!r.ok)
  assert.equal(r.error, TOO_MANY_TEXT)
  assert.equal(calls.length, SYNC_MAX_CALLS)
})

test('readInstances: AuthFailure and DNS failure mean region not enabled', async () => {
  const a = fake(() => xml(ec2ErrorCode('AuthFailure'), 401))
  const r1 = await readInstances(CREDS, '1', ['zz-nope-1'], 50, a.f)
  assert.ok(!r1.ok)
  assert.equal(r1.error, 'Region zz-nope-1 is not enabled for this account')
  const b = fake(() => { throw new TypeError('fetch failed') })
  const r2 = await readInstances(CREDS, '1', ['zz-nope-1'], 50, b.f)
  assert.ok(!r2.ok)
  assert.equal(r2.error, 'Region zz-nope-1 is not enabled for this account')
})

test('searchRegions: too many regions fails with the cap text, within 36 calls', async () => {
  const names = Array.from({ length: 36 }, (_, i) => `r-x-${i + 1}`)
  const big = `<DescribeRegionsResponse><regionInfo>${names.map((n) => `<item><regionName>${n}</regionName></item>`).join('')}</regionInfo></DescribeRegionsResponse>`
  const { f, calls } = fake((u) => u.searchParams.get('Action') === 'DescribeRegions' ? xml(big) : xml(describeInstancesEmpty))
  const r = await searchRegions(CREDS, f)
  assert.ok(!r.ok)
  assert.equal(r.error, TOO_MANY_TEXT)
  assert.ok(calls.length <= 36)
})

test('searchRegions: follows NextToken past an empty first page', async () => {
  const emptyWithToken = describeInstancesEmpty.replace('<reservationSet/>', '<reservationSet/><nextToken>t2</nextToken>')
  const { f } = fake((u) => {
    if (u.searchParams.get('Action') === 'DescribeRegions') return xml(regionsXml)
    if (regionOf(u) !== 'r-b-1') return xml(describeInstancesEmpty)
    return xml(u.searchParams.get('NextToken') === 't2' ? describeInstancesPage2 : emptyWithToken)
  })
  const r = await searchRegions(CREDS, f)
  assert.deepEqual(r, { ok: true, regions: ['r-b-1'], skipped: [] })
})

test('readInstances: maxCalls caps the calls (Test route passes 6)', async () => {
  const { f, calls } = fake(() => xml(describeInstancesEmpty))
  const regions = ['r-a-1', 'r-b-1', 'r-c-1']
  const r = await readInstances(CREDS, '1', regions, 50, f, { maxCalls: 2 })
  assert.deepEqual(r, { ok: false, error: TOO_MANY_TEXT })
  assert.equal(calls.length, 2)
})

test('readInstances: partial stops quietly at maxCalls with what was read', async () => {
  const { f, calls } = fake(() => xml(describeInstancesPage2))
  const r = await readInstances(CREDS, '1', ['r-a-1', 'r-b-1', 'r-c-1'], 50, f, { maxCalls: 2, partial: true })
  assert.ok(r.ok)
  assert.equal(calls.length, 2)
  assert.equal(r.records.length, 2)
  assert.equal(r.truncated, true)
})

test('readInstances: a non-network failure shows its own message, not region-not-enabled', async () => {
  const a = fake(() => { throw new Error('signer broke') })
  const r1 = await readInstances(CREDS, '1', ['r-a-1'], 50, a.f)
  assert.ok(!r1.ok)
  assert.match(r1.error, /signer broke/)
  assert.doesNotMatch(r1.error, /not enabled/)
  const big = fake(() => new Response('x'.repeat(8 * 1024 * 1024 + 1), { status: 200 }))
  const r2 = await readInstances(CREDS, '1', ['r-a-1'], 50, big.f)
  assert.ok(!r2.ok)
  assert.match(r2.error, /too large/)
  assert.doesNotMatch(r2.error, /not enabled/)
})

test('searchRegions: a non-network failure shows its own message', async () => {
  const { f } = fake((u) => { if (u.searchParams.get('Action') === 'DescribeRegions') return xml(regionsXml); throw new Error('signer broke') })
  const r = await searchRegions(CREDS, f)
  assert.ok(!r.ok)
  assert.match(r.error, /signer broke/)
})

test('ec2 calls do not pass the host header to fetch', async () => {
  const { f, calls } = fake(() => xml(describeInstancesEmpty))
  await readInstances(CREDS, '1', ['r-a-1'], 50, f)
  const h = calls[0]!.init.headers as Record<string, string>
  assert.equal(h['host'], undefined)
  assert.match(h['authorization']!, /SignedHeaders=host;/)
})
