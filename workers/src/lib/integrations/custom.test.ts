import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  cleanConnection, cleanCustomSettings, fetchCustom, findRecordsPath, keysOf, nextUrl, pageUrl, previewCustom,
  suggestMapping, suggestPaging, texts, toCustomRecord, valueAt, MAX_PAGES, type CustomSettings,
} from './custom'

// A NetBox-like device: nested objects, an IP with its prefix, interfaces with MACs
const NETBOX = {
  id: 17, name: 'core-sw-01', serial: 'fdo1234x', asset_tag: 'UM-0017',
  device_type: { manufacturer: { name: 'Cisco' }, model: 'C9300-48P', display: 'C9300-48P' },
  role: { name: 'Access switch' }, site: { name: 'KL HQ' }, status: { value: 'active', label: 'Active' },
  primary_ip4: { address: '10.0.0.17/24' }, platform: { name: 'IOS-XE' },
  interfaces: [{ name: 'Gi1/0/1', mac_address: '00:1A:2B:3C:4D:5E' }, { name: 'Gi1/0/2', mac_address: '00-1a-2b-3c-4d-5f' }],
  tags: [{ name: 'core' }, { name: 'pci' }], last_updated: '2026-12-20T10:00:00Z',
}

const settings = (over: Partial<CustomSettings> = {}): CustomSettings => ({
  url: 'https://assets.example.com/api/dcim/devices/', auth: 'header', header_name: 'Authorization',
  records_path: 'results', id_path: 'id', paging: { type: 'next', path: 'next' }, category: 'register',
  mapping: { name: 'name', serial: 'serial', asset_tag: 'asset_tag', ip: 'primary_ip4.address', mac: 'interfaces.mac_address',
    location: 'site', status: 'status', manufacturer: 'device_type.manufacturer', model: 'device_type.model', tags: 'tags', last_seen: 'last_updated' },
  ...over,
})

/** A fake tool: answers by URL; records the requests. */
function fakeTool(pages: Record<string, { status?: number; body?: unknown; headers?: Record<string, string> }>) {
  const calls: { url: string; headers: Record<string, string> }[] = []
  const fetchFn = (async (url: string, init?: RequestInit) => {
    calls.push({ url, headers: (init?.headers ?? {}) as Record<string, string> })
    const p = pages[url]
    if (!p) return new Response('not found', { status: 404 })
    return new Response(typeof p.body === 'string' ? p.body : JSON.stringify(p.body), { status: p.status ?? 200, headers: p.headers })
  }) as unknown as typeof fetch
  return { fetchFn, calls }
}

test('a NetBox device becomes a record: nested names, IP without its prefix, every interface MAC, status, tags', () => {
  const r = toCustomRecord(NETBOX, settings())!
  assert.equal(r.external_id, '17')
  assert.deepEqual([r.name, r.serial, r.asset_tag, r.location, r.manufacturer, r.model], ['core-sw-01', 'FDO1234X', 'UM-0017', 'KL HQ', 'Cisco', 'C9300-48P'])
  assert.deepEqual(r.ips, ['10.0.0.17'])
  assert.deepEqual(r.macs, ['00:1a:2b:3c:4d:5e', '00:1a:2b:3c:4d:5f'])
  assert.deepEqual([r.status, r.status_label], ['active', 'Active'], 'the label as the tool shows it')
  assert.deepEqual(r.tags, ['core', 'pci'])
  assert.equal(r.last_seen_external, '2026-12-20T10:00:00.000Z')
  assert.equal(toCustomRecord({ name: 'no id' }, settings()), null)
})

test('values at paths: arrays looked through, objects read by their name, numbers as text', () => {
  assert.deepEqual(valueAt(NETBOX, 'interfaces.mac_address'), ['00:1A:2B:3C:4D:5E', '00-1a-2b-3c-4d-5f'])
  assert.equal(valueAt(NETBOX, 'interfaces.0.name'), 'Gi1/0/1')
  assert.equal(valueAt(NETBOX, 'nope.deeper'), undefined)
  assert.deepEqual(texts({ label: 'Deployed' }), ['Deployed'])
  assert.deepEqual(texts(42), ['42'])
  assert.deepEqual(texts([{ name: 'a' }, 'b', null]), ['a', 'b'])
})

test('the list is found: the answer itself, the usual names, or the first array of objects', () => {
  assert.equal(findRecordsPath([{ id: 1 }]), '')
  assert.equal(findRecordsPath({ count: 2, next: null, results: [NETBOX] }), 'results')
  assert.equal(findRecordsPath({ meta: {}, payload: { list: { devices: [{ id: 1 }] } } }), 'payload.list.devices')
  assert.equal(findRecordsPath({ total: 3, names: ['a', 'b'] }), null)
})

test('a mapping is suggested from the key names, and the ID key', () => {
  const keys = keysOf([NETBOX])
  assert.ok(keys.some((k) => k.path === 'interfaces.mac_address' && k.sample.includes('00:1A')))
  const s = suggestMapping(keys)
  assert.equal(s.id_path, 'id')
  assert.equal(s.mapping.name, 'name')
  assert.equal(s.mapping.serial, 'serial')
  assert.equal(s.mapping.asset_tag, 'asset_tag')
  assert.equal(s.mapping.location, 'site')
  assert.equal(s.mapping.status, 'status')
  assert.equal(s.mapping.mac, 'interfaces.mac_address')
  assert.equal(s.mapping.last_seen, 'last_updated')
  // no id key: the asset tag, then the serial, identifies the device
  assert.equal(suggestMapping(keysOf([{ asset_tag: 'A1', hostname: 'x' }])).id_path, 'asset_tag')
  // a key with a space is not a key path (it cannot be written as one): left for the person to pick otherwise
  assert.equal(suggestMapping(keysOf([{ 'Asset Tag': 'A1', hostname: 'x' }])).id_path, null)
})

test('paging is suggested from the first answer', () => {
  assert.deepEqual(suggestPaging({ next: 'https://x/api?page=2', results: [] }, null), { type: 'next', path: 'next' })
  assert.deepEqual(suggestPaging({ links: { next: null } }, null), { type: 'next', path: 'links.next' })
  assert.deepEqual(suggestPaging([], '<https://x/api?page=2>; rel="next"'), { type: 'link' })
  assert.deepEqual(suggestPaging({ data: [] }, null), { type: 'none' })
})

test('settings: https on a public host, a safe header, a key path for the ID, at least one field', () => {
  const base = { url: 'https://assets.example.com/api/devices', auth: 'bearer' }
  assert.equal(cleanConnection(base).ok, true)
  for (const url of ['http://assets.example.com/x', 'https://10.0.0.5/x', 'https://localhost/x', 'https://nas.local/x', 'https://u:p@assets.example.com/x']) {
    assert.equal(cleanConnection({ ...base, url }).ok, false, url)
  }
  assert.equal(cleanConnection({ ...base, auth: 'oauth' }).ok, false)
  assert.equal(cleanConnection({ ...base, auth: 'header', header_name: 'X-API-Key' }).ok, true)
  assert.equal(cleanConnection({ ...base, auth: 'header', header_name: 'Authorization' }).ok, true, 'Authorization: Token <key>')
  for (const h of ['Host', 'Cookie', 'X-Forwarded-For', 'CF-Connecting-IP', 'bad header', 'Content-Type']) {
    assert.equal(cleanConnection({ ...base, auth: 'header', header_name: h }).ok, false, h)
  }
  assert.equal(cleanConnection({ ...base, auth: 'basic', username: 'a:b' }).ok, false)
  const full = { ...base, id_path: 'id', mapping: { name: 'name' }, paging: { type: 'page', param: 'page', size: 50 } }
  const c = cleanCustomSettings(full)
  assert.ok(c.ok)
  if (c.ok) {
    assert.deepEqual(c.value.paging, { type: 'page', param: 'page', size: 50, start: 1 })
    assert.equal(c.value.category, 'register')
    assert.equal(JSON.stringify(c.value).includes('secret'), false)
  }
  assert.equal(cleanCustomSettings({ ...full, id_path: '' }).ok, false)
  assert.equal(cleanCustomSettings({ ...full, mapping: {} }).ok, false)
  assert.equal(cleanCustomSettings({ ...full, mapping: { password: 'pw' } }).ok, false)
  assert.equal(cleanCustomSettings({ ...full, mapping: { name: 'a;drop' } }).ok, false)
  assert.equal(cleanCustomSettings({ ...full, paging: { type: 'page', size: 5000 } }).ok, false)
  assert.equal(cleanCustomSettings({ ...full, category: 'source' }).ok && (cleanCustomSettings({ ...full, category: 'source' }) as any).value.category, 'source')
})

test('next links: relative ones resolved, another site refused', () => {
  const s = settings()
  assert.deepEqual(nextUrl(s, s.url, { next: '/api/dcim/devices/?offset=50' }, null), { url: 'https://assets.example.com/api/dcim/devices/?offset=50' })
  assert.deepEqual(nextUrl(s, s.url, { next: null }, null), { url: null })
  assert.ok('error' in nextUrl(s, s.url, { next: 'https://evil.example.net/steal' }, null))
  const link = settings({ paging: { type: 'link' } })
  assert.deepEqual(nextUrl(link, link.url, [], '<https://assets.example.com/api/dcim/devices/?page=2>; rel="next", <https://assets.example.com/x>; rel="last"'),
    { url: 'https://assets.example.com/api/dcim/devices/?page=2' })
  assert.equal(pageUrl(settings({ paging: { type: 'offset', offset_param: 'offset', limit_param: 'limit', size: 50 } }), 2),
    'https://assets.example.com/api/dcim/devices/?offset=100&limit=50')
  assert.equal(pageUrl(settings({ url: 'https://a.example.com/x?active=1', paging: { type: 'page', param: 'page', size_param: 'per_page', size: 25, start: 1 } }), 0),
    'https://a.example.com/x?active=1&page=1&per_page=25')
})

test('a sync reads every page by next link, sends the key as set, and skips devices without an ID', async () => {
  const u = 'https://assets.example.com/api/dcim/devices/'
  const { fetchFn, calls } = fakeTool({
    [u]: { body: { next: `${u}?offset=2`, results: [NETBOX, { ...NETBOX, id: 18, name: 'core-sw-02' }] } },
    [`${u}?offset=2`]: { body: { next: null, results: [{ ...NETBOX, id: 19 }, { name: 'orphan' }] } },
  })
  const r = await fetchCustom(settings(), 'Token abc123', 20_000, fetchFn)
  assert.ok(r.ok)
  if (!r.ok) return
  assert.deepEqual(r.records.map((x) => x.external_id), ['17', '18', '19'])
  assert.equal(r.partial, undefined)
  assert.deepEqual(r.notes, ['1 item had no value at the ID key (id) and were skipped'])
  assert.equal(calls.length, 2)
  assert.equal(calls[0]!.headers['Authorization'], 'Token abc123')
})

test('page and offset paging stop at a short page; Basic and Bearer sign-ins', async () => {
  const u = 'https://api.example.com/assets'
  const rows = (from: number, n: number) => Array.from({ length: n }, (_, i) => ({ id: from + i, hostname: `pc-${from + i}` }))
  const { fetchFn, calls } = fakeTool({
    [`${u}?page=1&per_page=2`]: { body: { data: rows(1, 2) } },
    [`${u}?page=2&per_page=2`]: { body: { data: rows(3, 1) } },
  })
  const s = settings({ url: u, auth: 'basic', username: 'svc', header_name: undefined, records_path: 'data', mapping: { name: 'hostname' },
    paging: { type: 'page', param: 'page', size_param: 'per_page', size: 2, start: 1 } })
  const r = await fetchCustom(s, 'pässword', 20_000, fetchFn)
  assert.ok(r.ok && r.records.length === 3)
  assert.equal(calls.length, 2)
  assert.equal(calls[0]!.headers['Authorization'], `Basic ${Buffer.from('svc:pässword').toString('base64')}`)
  const b = fakeTool({ [u]: { body: [{ id: 1, name: 'a' }] } })
  await fetchCustom(settings({ url: u, auth: 'bearer', records_path: '', paging: { type: 'none' } }), 'tok', 20_000, b.fetchFn)
  assert.equal(b.calls[0]!.headers['Authorization'], 'Bearer tok')
})

test('caps: stopped after MAX_PAGES is partial and says so (no device marked removed); a loop is not followed', async () => {
  const u = 'https://api.example.com/assets'
  const pages: Record<string, { body: unknown }> = {}
  for (let i = 0; i <= MAX_PAGES + 2; i++) pages[i ? `${u}?p=${i}` : u] = { body: { next: `${u}?p=${i + 1}`, items: [{ id: i }] } }
  const { fetchFn, calls } = fakeTool(pages)
  const r = await fetchCustom(settings({ url: u, records_path: 'items', mapping: { name: 'id' } }), 'k', 20_000, fetchFn)
  assert.ok(r.ok)
  if (!r.ok) return
  assert.equal(calls.length, MAX_PAGES)
  assert.equal(r.partial, true)
  assert.match(r.notes!.join(' '), /Stopped after 40 pages/)
  const loop = fakeTool({ [u]: { body: { next: u, items: [{ id: 1 }] } } })
  const l = await fetchCustom(settings({ url: u, records_path: 'items', mapping: { name: 'id' } }), 'k', 20_000, loop.fetchFn)
  assert.ok(l.ok && loop.calls.length === 1)
  const capped = await fetchCustom(settings({ url: u, records_path: 'items', mapping: { name: 'id' } }), 'k', 3, fakeTool(pages).fetchFn)
  assert.ok(capped.ok && capped.records.length === 3 && capped.partial)
})

test('errors a person can act on: refused key, redirect, not JSON, no list at the path, a next link to another site', async () => {
  const u = 'https://api.example.com/assets'
  const run = async (page: { status?: number; body?: unknown; headers?: Record<string, string> }, over: Partial<CustomSettings> = {}) => {
    const r = await fetchCustom(settings({ url: u, records_path: 'items', mapping: { name: 'id' }, ...over }), 'k', 20_000, fakeTool({ [u]: page }).fetchFn)
    return r.ok ? 'ok' : r.error
  }
  assert.match(await run({ status: 401, body: {} }), /refused the sign-in \(401\)/)
  assert.match(await run({ status: 302, body: '', headers: { location: 'https://elsewhere.example.com' } }), /redirect/)
  assert.match(await run({ body: '<html>login</html>' }), /did not answer with JSON/)
  assert.match(await run({ body: { data: [] } }), /no list at items/)
  assert.match(await run({ body: { next: 'https://evil.example.net/x', items: [{ id: 1 }] } }), /another site/)
  assert.match(await run({ body: {} }, { url: 'http://api.example.com/assets' }), /https/)
})

test('preview: finds the list and suggests the mapping and paging, 5 devices as they will be stored', async () => {
  const u = 'https://assets.example.com/api/dcim/devices/'
  const results = Array.from({ length: 7 }, (_, i) => ({ ...NETBOX, id: 100 + i, name: `sw-${i}` }))
  const { fetchFn } = fakeTool({ [u]: { body: { count: 7, next: null, results } } })
  const p = await previewCustom({ url: u, auth: 'header', header_name: 'Authorization' }, 'Token x', {}, fetchFn)
  assert.ok(p.ok)
  if (!p.ok) return
  assert.equal(p.records_path, 'results')
  assert.equal(p.count, 7)
  assert.deepEqual(p.suggested.paging, { type: 'next', path: 'next' })
  assert.equal(p.suggested.id_path, 'id')
  assert.equal(p.sample.length, 5)
  assert.equal(p.sample[0]!.name, 'sw-0')
  assert.deepEqual(p.sample[0]!.ips, ['10.0.0.17'])
  // a chosen mapping is used for the sample; the paging suggestion comes from the answer even when the form sent "none"
  const q = await previewCustom({ url: u, auth: 'bearer' }, 'x', { id_path: 'asset_tag', mapping: { name: 'serial' }, paging: { type: 'none' } }, fetchFn)
  assert.ok(q.ok && q.sample[0]!.external_id === 'UM-0017' && q.sample[0]!.name === 'fdo1234x')
  assert.ok(q.ok && q.suggested.paging.type === 'next')
  const none = await previewCustom({ url: u, auth: 'bearer' }, 'x', {}, fakeTool({ [u]: { body: { total: 0 } } }).fetchFn)
  assert.ok(!none.ok && /No list of devices/.test(none.error))
})
