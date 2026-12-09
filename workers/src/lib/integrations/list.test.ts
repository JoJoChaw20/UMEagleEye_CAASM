// First-page live listing (one page per source, read now): listInstances, listAzure, listSnipe. Fake fetch only.
// An incomplete list must say so (unchecked / truncated / complete / total): never read as "none".
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { listAzure } from './azure'
import { parsePublicIps } from './aws'
import { listInstances } from './awsClient'
import { listSnipe } from './snipeit'
import { LIST_TOP, type ListFilter } from './types'
import { describeInstancesEmpty, describeInstancesPage1, ec2ErrorCode } from './fixtures/aws'

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

async function withFetch<T>(handler: (url: string, init: RequestInit) => Response, run: () => Promise<T>): Promise<T> {
  const real = globalThis.fetch
  globalThis.fetch = (async (input: any, init: RequestInit = {}) => handler(String(input), init)) as typeof fetch
  try { return await run() } finally { globalThis.fetch = real }
}

const TWO_INSTANCES = `<?xml version="1.0" encoding="UTF-8"?>
<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
  <requestId>example</requestId>
  <reservationSet>
    <item>
      <reservationId>r-0123456789abcdef0</reservationId>
      <instancesSet>
        <item>
          <instanceId>i-0aaa1111bbbb2222c</instanceId>
          <instanceState><code>16</code><name>running</name></instanceState>
          <privateIpAddress>10.0.0.5</privateIpAddress>
          <ipAddress>54.1.2.3</ipAddress>
        </item>
        <item>
          <instanceId>i-0ddd3333eeee4444f</instanceId>
          <instanceState><code>16</code><name>running</name></instanceState>
          <privateIpAddress>10.0.0.6</privateIpAddress>
        </item>
      </instancesSet>
    </item>
  </reservationSet>
</DescribeInstancesResponse>`

test('parsePublicIps reads the public address of each instance', () => {
  assert.equal(LIST_TOP, 25)
  assert.deepEqual(parsePublicIps(TWO_INSTANCES), { 'i-0aaa1111bbbb2222c': '54.1.2.3' })
  assert.deepEqual(parsePublicIps(describeInstancesEmpty), {})
})

const CREDS = { accessKeyId: 'ASIAX', secretAccessKey: 'secret', sessionToken: 'tok' }
const ACCOUNT = '123456789012'

function ec2Fake(answer: (region: string) => Response = () => new Response(describeInstancesEmpty, { status: 200 })) {
  const urls: URL[] = []
  const fetcher = (async (input: any) => {
    const u = new URL(String(input))
    urls.push(u)
    return answer(u.host.split('.')[1]!)
  }) as typeof fetch
  return { urls, fetcher }
}

test('listInstances: one call per region, state filter, 25 a page', async () => {
  const expected: Record<ListFilter, string[]> = {
    running: ['running'],
    stopped: ['stopped', 'stopping'],
    all: ['pending', 'running', 'stopping', 'stopped'],
    public: ['pending', 'running', 'stopping', 'stopped'],
  }
  for (const filter of Object.keys(expected) as ListFilter[]) {
    const { urls, fetcher } = ec2Fake()
    const r = await listInstances(CREDS, ACCOUNT, ['ap-southeast-5', 'us-east-1'], filter, fetcher)
    assert.equal(urls.length, 2, filter)
    assert.deepEqual(urls.map((u) => u.host), ['ec2.ap-southeast-5.amazonaws.com', 'ec2.us-east-1.amazonaws.com'])
    for (const u of urls) {
      const p = u.searchParams
      assert.equal(p.get('Action'), 'DescribeInstances')
      assert.equal(p.get('MaxResults'), '25')
      assert.equal(p.get('Filter.1.Name'), 'instance-state-name')
      const values = [1, 2, 3, 4, 5].map((i) => p.get(`Filter.1.Value.${i}`)).filter((v) => v !== null)
      assert.deepEqual(values, expected[filter], filter)
      assert.equal(p.get('Filter.2.Name'), null)
      assert.equal(p.get('NextToken'), null)
    }
    assert.ok(r.ok)
    if (!r.ok) continue
    assert.deepEqual(r.records, [])
    assert.deepEqual(r.unchecked, [])
    assert.deepEqual(r.truncated, [])
  }
})

test('listInstances: regions past 4 and paged regions make the list incomplete', async () => {
  const withToken = describeInstancesEmpty.replace('<reservationSet/>', '<reservationSet/><nextToken>more</nextToken>')
  const { urls, fetcher } = ec2Fake((region) =>
    region === 'eu-west-1' ? new Response(ec2ErrorCode('UnauthorizedOperation'), { status: 403 })
      : region === 'ap-southeast-1' ? new Response(withToken, { status: 200 })
        : new Response(describeInstancesEmpty, { status: 200 }))
  const r = await listInstances(CREDS, ACCOUNT, ['us-east-1', 'eu-west-1', 'ap-southeast-1', 'us-west-2'], 'all', fetcher)
  assert.equal(urls.length, 4)
  assert.ok(r.ok)
  if (!r.ok) return
  assert.deepEqual(r.unchecked, ['eu-west-1'])
  assert.deepEqual(r.truncated, ['ap-southeast-1'])

  // 6 regions: only 4 are read, the other 2 are unchecked (never "no instances there")
  const six = ec2Fake()
  const r6 = await listInstances(CREDS, ACCOUNT, ['us-east-1', 'us-east-2', 'us-west-1', 'us-west-2', 'eu-west-1', 'eu-west-2'], 'all', six.fetcher)
  assert.equal(six.urls.length, 4)
  assert.ok(r6.ok)
  if (r6.ok) assert.deepEqual(r6.unchecked, ['eu-west-1', 'eu-west-2'])

  // an unreadable 2xx, an invalid region name and a network failure are unchecked too; the invalid one is not called
  const odd = ec2Fake((region) => {
    if (region === 'us-east-2') throw new TypeError('network')
    return new Response(region === 'us-east-1' ? '<html>proxy</html>' : describeInstancesEmpty, { status: 200 })
  })
  const ro = await listInstances(CREDS, ACCOUNT, ['us-east-1', 'not a region', 'us-east-2'], 'all', odd.fetcher)
  assert.equal(odd.urls.length, 2)
  assert.ok(ro.ok)
  if (ro.ok) assert.deepEqual(ro.unchecked, ['us-east-1', 'not a region', 'us-east-2'])
})

test('listInstances public keeps only instances with a public IP', async () => {
  const { fetcher } = ec2Fake(() => new Response(describeInstancesPage1, { status: 200 }))
  const r = await listInstances(CREDS, ACCOUNT, ['ap-southeast-5'], 'public', fetcher)
  assert.ok(r.ok)
  if (!r.ok) return
  assert.deepEqual(r.records.map((x) => x.external_id), ['i-0aaaaaaaaaaaaaaa1'])
  assert.deepEqual(r.publicIps, { 'i-0aaaaaaaaaaaaaaa1': '203.0.113.25' })
  assert.equal(r.records[0]!.cloud?.provider, 'aws')
  // the fixture page has a nextToken: more instances may be public
  assert.deepEqual(r.truncated, ['ap-southeast-5'])

  const all = await listInstances(CREDS, ACCOUNT, ['ap-southeast-5'], 'all', fetcher)
  assert.ok(all.ok)
  if (all.ok) assert.deepEqual(all.records.map((x) => x.external_id), ['i-0aaaaaaaaaaaaaaa1', 'i-0bbbbbbbbbbbbbbb2'])
})

test('listInstances refuses a filter outside the enum before any fetch', async () => {
  const { urls, fetcher } = ec2Fake()
  const r = await listInstances(CREDS, ACCOUNT, ['us-east-1'], 'everything' as ListFilter, fetcher)
  assert.equal(urls.length, 0)
  assert.ok(!r.ok)
})

const AZ = { directory_id: '11111111-1111-1111-1111-111111111111', client_id: '22222222-2222-2222-2222-222222222222', subscription_id: '33333333-3333-3333-3333-333333333333' }
const VM_ID = '/subscriptions/33333333-3333-3333-3333-333333333333/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/web-01'
const VM_ROW = { id: VM_ID, name: 'web-01', location: 'southeastasia', resourceGroup: 'rg', subscriptionId: AZ.subscription_id, vmId: 'abc', computerName: 'web-01', power: 'PowerState/running' }
const NIC_ROW = { vm: VM_ID.toLowerCase(), mac: '00-0D-3A-11-22-33', ips: [{ properties: { privateIPAddress: '10.0.0.4' } }] }
const PIP_ROW = { vm: VM_ID.toLowerCase(), ip: '20.1.2.3' }

function azureFake(more: (query: string) => boolean = () => false) {
  const calls: { url: string; body: any }[] = []
  const handler = (url: string, init: RequestInit) => {
    if (url.startsWith('https://login.microsoftonline.com/')) { calls.push({ url, body: null }); return json({ access_token: 'tok' }) }
    const body = JSON.parse(String(init.body))
    calls.push({ url, body })
    const q = String(body.query)
    const row = q.includes('publicipaddresses') ? PIP_ROW : q.includes('networkinterfaces') ? NIC_ROW : VM_ROW
    return json({ data: [row], ...(more(q) ? { $skipToken: 'more' } : {}) })
  }
  return { calls, handler }
}

test('listAzure: at most 3 graph calls after the token, $top 25, power filter for running', async () => {
  const { calls, handler } = azureFake()
  const r = await withFetch(handler, () => listAzure(AZ, 'assertion', 'running'))
  assert.ok(calls.length <= 4, `calls: ${calls.length}`)
  const graph = calls.slice(1)
  assert.ok(graph.every((c) => c.body.options.$top === 25 && c.body.options.$skipToken === undefined))
  assert.ok(graph.every((c) => JSON.stringify(c.body.subscriptions) === JSON.stringify([AZ.subscription_id])))
  assert.match(graph[0]!.body.query, /virtualmachines/)
  assert.match(graph[0]!.body.query, /PowerState\/running/)
  assert.ok(r.ok)
  if (!r.ok) return
  assert.equal(r.complete, true)
  assert.equal(r.records.length, 1)
  assert.deepEqual(r.records[0]!.ips, ['10.0.0.4'])
  assert.deepEqual(r.publicIps, { [VM_ID.toLowerCase()]: ['20.1.2.3'] })

  const stopped = azureFake()
  await withFetch(stopped.handler, () => listAzure(AZ, 'assertion', 'stopped'))
  assert.match(stopped.calls[1]!.body.query, /PowerState\/deallocated/)
  assert.doesNotMatch(stopped.calls[1]!.body.query, /PowerState\/running/)

  const all = azureFake()
  await withFetch(all.handler, () => listAzure(AZ, 'assertion', 'all'))
  assert.doesNotMatch(all.calls[1]!.body.query, /PowerState/)
})

test('listAzure public: the public-NIC query first, then those VMs', async () => {
  const { calls, handler } = azureFake()
  const r = await withFetch(handler, () => listAzure(AZ, 'assertion', 'public'))
  assert.ok(calls.length <= 4, `calls: ${calls.length}`)
  assert.match(calls[1]!.body.query, /publicipaddresses/)
  assert.match(calls[1]!.body.query, /join kind=inner/)
  assert.match(calls[2]!.body.query, /virtualmachines/)
  assert.ok(calls[2]!.body.query.includes(`| where tolower(id) in ('${VM_ID.toLowerCase()}')`))
  assert.ok(r.ok)
  if (!r.ok) return
  assert.equal(r.complete, true)
  assert.deepEqual(r.records.map((x) => x.external_id), [VM_ID.toLowerCase()])
  assert.deepEqual(r.publicIps, { [VM_ID.toLowerCase()]: ['20.1.2.3'] })

  // no VM has a public IP: one graph call, a complete empty list
  const none: string[] = []
  const empty = await withFetch((url) => { none.push(url); return url.includes('login.') ? json({ access_token: 'tok' }) : json({ data: [] }) },
    () => listAzure(AZ, 'assertion', 'public'))
  assert.equal(none.length, 2)
  assert.ok(empty.ok)
  if (empty.ok) { assert.deepEqual(empty.records, []); assert.equal(empty.complete, true) }
})

test('listAzure: more pages make it incomplete', async () => {
  for (const [filter, page] of [['all', 'virtualmachines'], ['all', 'networkinterfaces'], ['public', 'publicipaddresses']] as const) {
    const { handler } = azureFake((q) => q.includes(page))
    const r = await withFetch(handler, () => listAzure(AZ, 'assertion', filter))
    assert.ok(r.ok)
    if (r.ok) assert.equal(r.complete, false, `${filter} ${page}`)
  }
  for (const extra of [{ resultTruncated: 'true' }, { totalRecords: 30 }]) {
    const r = await withFetch((url) => url.includes('login.') ? json({ access_token: 'tok' }) : json({ data: [VM_ROW], ...extra }),
      () => listAzure(AZ, 'assertion', 'all'))
    assert.ok(r.ok)
    if (r.ok) assert.equal(r.complete, false, JSON.stringify(extra))
  }
})

test('listAzure refuses a filter outside the enum before any fetch', async () => {
  const calls: string[] = []
  const r = await withFetch((url) => { calls.push(url); return json({}) }, () => listAzure(AZ, 'assertion', 'x' as ListFilter))
  assert.equal(calls.length, 0)
  assert.ok(!r.ok)
})

test('listSnipe: one call, limit 25, returns total', async () => {
  const asked: { url: string; init: RequestInit }[] = []
  const r = await withFetch((url, init) => {
    asked.push({ url, init })
    return json({ total: 40, rows: [{ id: 1, name: 'lap-01' }, { id: 2, name: 'lap-02' }] })
  }, () => listSnipe({ url: 'https://assets.example.com/api/v1/' }, 'token'))
  assert.equal(asked.length, 1)
  assert.match(asked[0]!.url, /limit=25/)
  assert.equal(asked[0]!.url, 'https://assets.example.com/api/v1/hardware?limit=25&offset=0&sort=id&order=asc')
  assert.equal((asked[0]!.init.headers as Record<string, string>)['Authorization'], 'Bearer token')
  assert.equal(asked[0]!.init.redirect, 'manual')
  assert.ok(r.ok)
  if (!r.ok) return
  assert.equal(r.total, 40)
  assert.deepEqual(r.records.map((x) => x.name), ['lap-01', 'lap-02'])

  const noTotal = await withFetch(() => json({ rows: [] }), () => listSnipe({ url: 'https://assets.example.com' }, 'token'))
  assert.ok(noTotal.ok)
  if (noTotal.ok) assert.equal(noTotal.total, null)
})

test('listSnipe refuses a bad URL without a call', async () => {
  let calls = 0
  const r = await withFetch(() => { calls++; return json({}) }, () => listSnipe({ url: 'http://assets.example.com' }, 't'))
  assert.equal(calls, 0)
  assert.ok(!r.ok)
})

// Fix round 1: a detail query that comes back short is not a complete list.
test('listAzure public: a public NIC whose VM cannot be read makes the list incomplete', async () => {
  const r = await withFetch((url, init) => {
    if (url.includes('login.')) return json({ access_token: 'tok' })
    const q = String(JSON.parse(String(init.body)).query)
    return json({ data: q.includes('publicipaddresses') ? [PIP_ROW] : [] })   // the VM itself is not readable
  }, () => listAzure(AZ, 'assertion', 'public'))
  assert.ok(r.ok)
  if (!r.ok) return
  assert.deepEqual(r.records, [])
  assert.equal(r.complete, false)
})

test('listAzure: a listed VM with no network interface row makes the list incomplete', async () => {
  for (const filter of ['all', 'public'] as const) {
    const r = await withFetch((url, init) => {
      if (url.includes('login.')) return json({ access_token: 'tok' })
      const q = String(JSON.parse(String(init.body)).query)
      if (q.includes('publicipaddresses')) return json({ data: [PIP_ROW] })
      return json({ data: q.includes('networkinterfaces') ? [] : [VM_ROW] })   // the NIC is not readable
    }, () => listAzure(AZ, 'assertion', filter))
    assert.ok(r.ok)
    if (!r.ok) continue
    assert.equal(r.records.length, 1, filter)
    assert.equal(r.complete, false, filter)
  }
})

test('listAzure answers ok: false, not a throw, when the token call fails on the network', async () => {
  const r = await withFetch(() => { throw new TypeError('network') }, () => listAzure(AZ, 'assertion', 'all'))
  assert.ok(!r.ok)
})

test('listSnipe answers ok: false, not a throw, on rows that are not a list or an oversized answer', async () => {
  const bad = await withFetch(() => json({ total: 3, rows: { a: 1 } }), () => listSnipe({ url: 'https://assets.example.com' }, 't'))
  assert.ok(!bad.ok)
  const big = await withFetch(() => new Response('x', { status: 200, headers: { 'content-length': String(9e9) } }),
    () => listSnipe({ url: 'https://assets.example.com' }, 't'))
  assert.ok(!big.ok)
})
