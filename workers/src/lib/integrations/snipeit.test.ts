import { test } from 'node:test'
import assert from 'node:assert/strict'
import { categoryType, fetchSnipe, snipeBase, snipeStatus, snipeUrlError, toRecord } from './snipeit'

test('archived assets are fetched too (Snipe-IT leaves them out of the default list)', async () => {
  const asked: string[] = []
  const real = globalThis.fetch
  globalThis.fetch = (async (url: string) => {
    asked.push(url)
    const archived = url.includes('status=Archived')
    const rows = archived ? [{ id: 5, name: 'Old router', status_label: { name: 'Archived', status_meta: 'archived' } }]
      : [{ id: 1, name: 'LAB-WIN11' }, { id: 5, name: 'Old router' }]      // a duplicate id is kept once
    return new Response(JSON.stringify({ total: rows.length, rows }), { status: 200 })
  }) as typeof fetch
  try {
    const r = await fetchSnipe({ url: 'https://assets.example.com' }, 'token')
    assert.equal(r.ok, true)
    if (!r.ok) return
    assert.deepEqual(r.records.map((x) => x.external_id).sort(), ['1', '5'])
    assert.equal(asked.length, 2)
    assert.ok(asked[1]!.endsWith('&status=Archived'))
  } finally {
    globalThis.fetch = real
  }
})

test('only an https host name reachable from the internet is accepted', () => {
  assert.equal(snipeUrlError('https://assets.example.com'), null)
  assert.equal(snipeUrlError('https://abc-def.trycloudflare.com/'), null)
  assert.match(snipeUrlError('http://assets.example.com')!, /https/)
  assert.match(snipeUrlError('https://10.0.0.5')!, /IP address/)
  assert.match(snipeUrlError('https://[::1]')!, /IP address/)
  assert.match(snipeUrlError('https://localhost')!, /internet/)
  assert.match(snipeUrlError('https://snipe.corp')!, /internet/)
  assert.match(snipeUrlError('https://snipe')!, /internet/)
  assert.match(snipeUrlError('https://u:p@assets.example.com')!, /password/)
  assert.match(snipeUrlError('not a url')!, /valid/)
})

test('the base URL drops a trailing slash or /api/v1', () => {
  assert.equal(snipeBase('https://assets.example.com/'), 'https://assets.example.com')
  assert.equal(snipeBase('https://example.com/snipe/api/v1/'), 'https://example.com/snipe')
})

test('status: lost/stolen, archived/retired, undeployable, otherwise active', () => {
  assert.equal(snipeStatus({ name: 'Lost/Stolen', status_meta: 'archived' }), 'lost')
  assert.equal(snipeStatus({ name: 'Archived', status_meta: 'archived' }), 'retired')
  assert.equal(snipeStatus({ name: 'Disposed', status_type: 'undeployable' }), 'retired')
  assert.equal(snipeStatus({ name: 'Out for Repair', status_meta: 'undeployable' }), 'inactive')
  assert.equal(snipeStatus({ name: 'Ready to Deploy', status_meta: 'deployed' }), 'active')
  assert.equal(snipeStatus({}), null)
})

test('category names give a device type', () => {
  assert.equal(categoryType('Laptops'), 'workstation')
  assert.equal(categoryType('Desktops'), 'workstation')
  assert.equal(categoryType('Mobile Phones'), 'mobile')
  assert.equal(categoryType('Tablets'), 'mobile')
  assert.equal(categoryType('Servers'), 'server')
  assert.equal(categoryType('Network Switches'), 'network')
  assert.equal(categoryType('Displays'), 'iot')
  assert.equal(categoryType('Furniture'), 'unknown')
  assert.equal(categoryType(null), null)
})

test('a hardware row from /api/v1/hardware becomes a record', () => {
  const row = {
    id: 17, name: 'LAB-WIN11', asset_tag: 'UMEE-0017', serial: 'VMware-56 4d d6 98',
    model: { id: 2, name: 'Virtual Machine' }, manufacturer: { id: 1, name: 'VMware' }, category: { id: 1, name: 'Laptops' },
    status_label: { id: 3, name: 'Lost/Stolen', status_type: 'archived', status_meta: 'archived' },
    assigned_to: { id: 5, username: 'jo', name: 'Jo Chaw', type: 'user' },
    location: { id: 1, name: 'FSKTM Lab' },
    custom_fields: { 'MAC Address': { field: '_snipeit_mac_address_1', value: '00:50:56:AA:BB:CC' }, Notes: { field: 'x', value: '00:11:22:33:44:55' } },
    updated_at: { datetime: '2026-11-28 10:00:00', formatted: '28 Nov' },
  }
  const r = toRecord(row, 'https://assets.example.com')
  assert.equal(r.external_id, '17')
  assert.equal(r.name, 'LAB-WIN11')
  assert.equal(r.serial, 'VMware-56 4d d6 98')
  assert.equal(r.asset_tag, 'UMEE-0017')
  assert.equal(r.manufacturer, 'VMware')
  assert.equal(r.model, 'Virtual Machine')
  assert.equal(r.device_type, 'workstation')
  assert.equal(r.status, 'lost')
  assert.equal(r.status_label, 'Lost/Stolen')
  assert.equal(r.owner, 'Jo Chaw')
  assert.equal(r.location, 'FSKTM Lab')
  assert.deepEqual(r.macs, ['00:50:56:aa:bb:cc'])             // only fields named MAC
  assert.equal(r.last_seen_external, '2026-11-28 10:00:00')
  assert.equal(r.url, 'https://assets.example.com/hardware/17')
})

test('Snipe-IT\'s HTML-escaped text is stored as plain text', () => {
  const r = toRecord({ id: 3, model: { name: 'Macbook Pro 13&quot;' }, manufacturer: { name: 'Dell &amp; Co' }, location: { name: 'O&#039;Brien&#x27;s lab' },
    status_label: { name: 'Lost&#47;Stolen', status_meta: 'archived' } }, 'https://a.example.com')
  assert.equal(r.model, 'Macbook Pro 13"')
  assert.equal(r.manufacturer, 'Dell & Co')
  assert.equal(r.location, "O'Brien's lab")
  assert.equal(r.status_label, 'Lost/Stolen')
  assert.equal(r.status, 'lost')
})

test('an unassigned asset has no owner; an asset assigned to a location is not a person', () => {
  assert.equal(toRecord({ id: 1, assigned_to: null }, 'https://a.example.com').owner, null)
  assert.equal(toRecord({ id: 2, assigned_to: { id: 3, name: 'Store room', type: 'location' } }, 'https://a.example.com').owner, null)
})
