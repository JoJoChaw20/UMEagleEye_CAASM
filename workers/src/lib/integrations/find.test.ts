// Targeted live lookups (one resource, read now): findSnipe, findInstances, findAzure. Fake fetch only.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { findAzure } from './azure'
import { findInstances } from './awsClient'
import { findSnipe } from './snipeit'
import { describeInstancesEmpty, describeInstancesPage1, ec2ErrorCode } from './fixtures/aws'
import type { LiveQuery } from './liveQuery'

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

async function withFetch<T>(handler: (url: string, init: RequestInit) => Response, run: () => Promise<T>): Promise<T> {
  const real = globalThis.fetch
  globalThis.fetch = (async (input: any, init: RequestInit = {}) => handler(String(input), init)) as typeof fetch
  try { return await run() } finally { globalThis.fetch = real }
}

test('findSnipe makes one call with the search encoded', async () => {
  const asked: { url: string; init: RequestInit }[] = []
  const r = await withFetch((url, init) => {
    asked.push({ url, init })
    return json({ total: 1, rows: [{ id: 7, name: 'aa:bb:cc' }] })
  }, () => findSnipe({ url: 'https://assets.example.com/api/v1/' }, 'token', { kind: 'name', value: 'aa:bb:cc' }))
  assert.equal(asked.length, 1)
  assert.equal(asked[0]!.url, 'https://assets.example.com/api/v1/hardware?search=aa%3Abb%3Acc&limit=5')
  assert.equal((asked[0]!.init.headers as Record<string, string>)['Authorization'], 'Bearer token')
  assert.equal(asked[0]!.init.redirect, 'manual')
  assert.ok(r.ok)
  if (!r.ok) return
  assert.deepEqual(r.records.map((x) => [x.external_id, x.name]), [['7', 'aa:bb:cc']])
})

test('findSnipe refuses a bad URL without a call, and says when the token is refused', async () => {
  let calls = 0
  const bad = await withFetch(() => { calls++; return json({}) }, () => findSnipe({ url: 'http://assets.example.com' }, 't', { kind: 'name', value: 'x' }))
  assert.equal(calls, 0)
  assert.ok(!bad.ok)
  const refused = await withFetch(() => json({}, 401), () => findSnipe({ url: 'https://assets.example.com' }, 't', { kind: 'name', value: 'x' }))
  assert.ok(!refused.ok)
  if (!refused.ok) assert.match(refused.error, /refused the API token/)
})

const CREDS = { accessKeyId: 'ASIAX', secretAccessKey: 'secret', sessionToken: 'tok' }

test('findInstances sends the right filter per kind and stops at the given regions', async () => {
  const cases: [LiveQuery, string][] = [
    [{ kind: 'name', value: 'web-01' }, 'tag:Name'],
    [{ kind: 'id', value: 'i-0aaaaaaaaaaaaaaa1' }, 'instance-id'],
    [{ kind: 'ip', value: '10.0.1.5' }, 'private-ip-address'],
  ]
  for (const [q, filter] of cases) {
    const urls: URL[] = []
    const fetcher = (async (input: any) => {
      const u = new URL(String(input))
      urls.push(u)
      return new Response(u.host.startsWith('ec2.ap-southeast-5.') ? describeInstancesPage1 : describeInstancesEmpty, { status: 200 })
    }) as typeof fetch
    const r = await findInstances(CREDS, '123456789012', ['ap-southeast-5', 'us-east-1'], q, fetcher)
    assert.deepEqual(urls.map((u) => u.host), ['ec2.ap-southeast-5.amazonaws.com', 'ec2.us-east-1.amazonaws.com'])
    for (const u of urls) {
      const p = u.searchParams
      assert.equal(p.get('Action'), 'DescribeInstances')
      assert.equal(p.get('Filter.1.Name'), filter)
      assert.equal(p.get('Filter.1.Value.1'), q.value)
      assert.equal(p.get('Filter.1.Value.2'), null)
      assert.equal(p.get('Filter.2.Name'), 'instance-state-name')
      assert.deepEqual([1, 2, 3, 4].map((i) => p.get(`Filter.2.Value.${i}`)), ['pending', 'running', 'stopping', 'stopped'])
      assert.equal(p.get('NextToken'), null)
    }
    assert.ok(r.ok)
    if (!r.ok) continue
    assert.deepEqual(r.unchecked, [])
    assert.ok(r.records.length >= 1)
    assert.ok(r.records.every((x) => x.cloud?.provider === 'aws' && x.cloud.region === 'ap-southeast-5' && x.cloud.account === '123456789012'))
  }
})

test('findInstances lists a region it could not read as unchecked', async () => {
  const fetcher = (async (input: any) => {
    const u = new URL(String(input))
    return u.host.startsWith('ec2.eu-west-1.') ? new Response(ec2ErrorCode('UnauthorizedOperation'), { status: 403 }) : new Response(describeInstancesEmpty, { status: 200 })
  }) as typeof fetch
  const r = await findInstances(CREDS, '123456789012', ['us-east-1', 'eu-west-1'], { kind: 'name', value: 'x' }, fetcher)
  assert.ok(r.ok)
  if (!r.ok) return
  assert.deepEqual(r.records, [])
  assert.deepEqual(r.unchecked, ['eu-west-1'])
})

// EC2 can filter after paging: a short or empty page with a NextToken was not a full read of the region.
const emptyWithToken = describeInstancesEmpty.replace('<reservationSet/>', '<reservationSet/><nextToken>more</nextToken>')

test('findInstances lists a region with more pages and no match as unchecked, not as not found', async () => {
  const urls: URL[] = []
  const fetcher = (async (input: any) => { urls.push(new URL(String(input))); return new Response(emptyWithToken, { status: 200 }) }) as typeof fetch
  const r = await findInstances(CREDS, '123456789012', ['us-east-1'], { kind: 'name', value: 'web-01' }, fetcher)
  assert.equal(urls.length, 1)
  assert.equal(urls[0]!.searchParams.get('MaxResults'), '1000')
  assert.ok(r.ok)
  if (!r.ok) return
  assert.deepEqual(r.records, [])
  assert.deepEqual(r.unchecked, ['us-east-1'])
})

test('findInstances returns a match from a page with more pages, and the region is not unchecked', async () => {
  assert.match(describeInstancesPage1, /<nextToken>/)
  const fetcher = (async () => new Response(describeInstancesPage1, { status: 200 })) as typeof fetch
  const r = await findInstances(CREDS, '123456789012', ['ap-southeast-5'], { kind: 'name', value: 'web-01' }, fetcher)
  assert.ok(r.ok)
  if (!r.ok) return
  assert.ok(r.records.length >= 1)
  assert.deepEqual(r.unchecked, [])
})

const AZ = { directory_id: '11111111-1111-1111-1111-111111111111', client_id: '22222222-2222-2222-2222-222222222222', subscription_id: '33333333-3333-3333-3333-333333333333' }
const VM_ID = '/subscriptions/33333333-3333-3333-3333-333333333333/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/web-01'
const VM_ROW = { id: VM_ID, name: 'web-01', location: 'southeastasia', resourceGroup: 'rg', subscriptionId: AZ.subscription_id, vmId: 'abc', computerName: 'web-01', power: 'PowerState/running' }
const NIC_ROW = { vm: VM_ID.toLowerCase(), mac: '00-0D-3A-11-22-33', ips: [{ properties: { privateIPAddress: '10.0.0.4' } }] }

function azureFake() {
  const calls: { url: string; body: any }[] = []
  const handler = (url: string, init: RequestInit) => {
    if (url.startsWith('https://login.microsoftonline.com/')) { calls.push({ url, body: null }); return json({ access_token: 'tok' }) }
    const body = JSON.parse(String(init.body))
    calls.push({ url, body })
    const nic = String(body.query).includes('networkinterfaces')
    // a skip token proves a lookup reads the first page only
    return json({ data: [nic ? NIC_ROW : VM_ROW], $skipToken: 'more' })
  }
  return { calls, handler }
}

test('findAzure makes at most 3 calls and puts the name in the KQL where clause', async () => {
  const { calls, handler } = azureFake()
  const r = await withFetch(handler, () => findAzure(AZ, 'assertion', { kind: 'name', value: 'web-01' }))
  assert.ok(calls.length <= 3, `calls: ${calls.length}`)
  assert.equal(calls.length, 3)
  const [vmCall, nicCall] = [calls[1]!, calls[2]!]
  assert.match(vmCall.body.query, /virtualmachines/)
  assert.match(vmCall.body.query, /\| where name =~ 'web-01' or computerName =~ 'web-01'/)
  assert.equal(vmCall.body.options.$top, 20)
  assert.equal(vmCall.body.options.$skipToken, undefined)
  assert.deepEqual(vmCall.body.subscriptions, [AZ.subscription_id])
  assert.match(nicCall.body.query, /networkinterfaces/)
  assert.ok(nicCall.body.query.includes(`'${VM_ID.toLowerCase()}'`))
  assert.ok(r.ok)
  if (!r.ok) return
  assert.equal(r.records.length, 1)
  assert.equal(r.records[0]!.name, 'web-01')
  assert.deepEqual(r.records[0]!.ips, ['10.0.0.4'])
})

test('findAzure matches an id on vmId or id', async () => {
  const { calls, handler } = azureFake()
  const id = '3f2504e0-4f89-11d3-9a0c-0305e82c3301'
  await withFetch(handler, () => findAzure(AZ, 'assertion', { kind: 'id', value: id }))
  assert.match(calls[1]!.body.query, new RegExp(`\\| where vmId =~ '${id}' or id =~ '${id}'`))
})

test('findAzure looks an IP up on the network interfaces first, then their VMs', async () => {
  const { calls, handler } = azureFake()
  const r = await withFetch(handler, () => findAzure(AZ, 'assertion', { kind: 'ip', value: '10.0.0.4' }))
  assert.equal(calls.length, 3)
  assert.match(calls[1]!.body.query, /networkinterfaces/)
  assert.match(calls[1]!.body.query, /privateIPAddress\) == '10\.0\.0\.4'/)
  assert.match(calls[2]!.body.query, /virtualmachines/)
  assert.ok(calls[2]!.body.query.includes(`'${VM_ID.toLowerCase()}'`))
  assert.ok(r.ok)
  if (r.ok) assert.equal(r.records.length, 1)
})

test('findAzure stops after one query when nothing matches', async () => {
  const calls: string[] = []
  const r = await withFetch((url) => { calls.push(url); return url.includes('login.') ? json({ access_token: 'tok' }) : json({ data: [] }) },
    () => findAzure(AZ, 'assertion', { kind: 'name', value: 'nothing' }))
  assert.equal(calls.length, 2)
  assert.ok(r.ok)
  if (r.ok) assert.deepEqual(r.records, [])
})
