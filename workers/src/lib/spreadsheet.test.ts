import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseCsv, parseSpreadsheet, SPREADSHEET_TEMPLATE } from './spreadsheet'
import { listedAsset } from './listedAssets'

test('CSV: quoted commas, doubled quotes, line breaks inside a cell, CRLF and a byte-order mark', () => {
  const rows = parseCsv('﻿Name,Notes\r\n"FIN, LT-07","said ""hello""\nsecond line"\r\n\r\nX,y\n')
  assert.deepEqual(rows, [['Name', 'Notes'], ['FIN, LT-07', 'said "hello"\nsecond line'], ['X', 'y']])
})

test('a semicolon file (Excel in some locales) and column names as people write them', () => {
  const s = parseSpreadsheet('Computer Name;Serial No.;Assigned to;IP Address;Dept\nPC-01;5cg1234xyz;Aina;10.0.0.5;Finance\n')
  assert.deepEqual(s.columns, { name: 'Computer Name', serial: 'Serial No.', owner: 'Assigned to', ip: 'IP Address', department: 'Dept' })
  const r = s.records[0]!
  assert.equal(r.name, 'PC-01')
  assert.equal(r.serial, '5CG1234XYZ')
  assert.equal(r.owner, 'Aina')
  assert.deepEqual(r.ips, ['10.0.0.5'])
  assert.equal(r.department, 'Finance')
  assert.equal(r.external_id, 'serial:5CG1234XYZ')   // the row's identity across uploads
})

test('the IP is optional; each row needs something to recognise the device by', () => {
  const s = parseSpreadsheet('Name,Asset tag,IP address\nSpare laptop,UM-0099,\n,,\nPrinter,,10.0.0.9\n')
  assert.equal(s.records.length, 2)
  assert.equal(s.records[0]!.external_id, 'tag:um-0099')
  assert.deepEqual(s.records[0]!.ips, [])
  assert.equal(s.records[1]!.external_id, 'name:printer')
})

test('a row with nothing to go by, or the same asset tag twice, is skipped and said so', () => {
  const s = parseSpreadsheet('Name,Asset tag,Owner\n,,Aina\nA,T1,\nB,t1,\n')
  assert.equal(s.records.length, 1)
  assert.match(s.errors[0]!, /Row 2: no asset tag, serial number, name, MAC or IP/)
  assert.match(s.errors[1]!, /Row 4: the same asset tag as row 3/)
})

test('status and device type words become what the inventory uses; unknown words are reported', () => {
  const s = parseSpreadsheet('Name,Status,Type\nA,In use,Laptop\nB,Lost/Stolen,Router\nC,Archived,Server\nD,In stock,Printer\nE,Borrowed,Toaster\n')
  assert.deepEqual(s.records.map((r) => [r.status, r.device_type]), [
    ['active', 'workstation'], ['lost', 'network'], ['retired', 'server'], ['inactive', 'iot'], [null, 'unknown'],
  ])
  assert.match(s.errors[0]!, /Row 6: status "Borrowed"/)
})

test('a bad MAC or IP is reported but the rest of the row is read', () => {
  const s = parseSpreadsheet('Name,MAC address,IP address\nA,not-a-mac,10.0.0.300\n')
  assert.equal(s.records.length, 1)
  assert.deepEqual(s.records[0]!.macs, [])
  assert.deepEqual(s.records[0]!.ips, [])
  assert.equal(s.errors.length, 2)
})

test('a file without a header the parser knows is refused, not read as devices', () => {
  const s = parseSpreadsheet('foo,bar\n1,2\n')
  assert.equal(s.records.length, 0)
  assert.match(s.errors[0]!, /No column was recognised/)
})

test('the template reads back as one complete device, marked as from the spreadsheet', () => {
  const s = parseSpreadsheet(SPREADSHEET_TEMPLATE)
  assert.equal(s.errors.length, 0)
  assert.equal(s.ignored.length, 0)
  const r = s.records[0]!
  assert.deepEqual(r.tags, ['payroll', 'staff'])
  const p = listedAsset(r, 'spreadsheet', new Date('2026-12-01T00:00:00Z'))
  assert.equal(p.values.department, 'Finance')
  assert.equal(p.values.lifecycle, 'in_use')
  assert.equal((p.values.fieldOrigin as Record<string, { from: string }>).location?.from, 'spreadsheet')
})
