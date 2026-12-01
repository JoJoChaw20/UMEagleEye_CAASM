/**
 * The organisation's own asset list, uploaded as a CSV saved from Excel (decision D2, plan Part 1.2). PURE:
 * the file becomes the same records a connected register gives (lib/integrations/types.ts SourceRecord),
 * so a spreadsheet is a connector whose records arrive by upload (lib/integrations/registry.ts): matched,
 * added to the inventory, cross-checked and compared with the previous upload like Snipe-IT's.
 *
 * - Proper CSV: quoted cells with commas, quotes ("") and line breaks; a semicolon file (Excel in some
 *   locales) is read too; a byte-order mark is skipped.
 * - Column names as people write them ("Serial No.", "Assigned to", "IP Address"...), any case.
 * - No column is required, but each row needs something to recognise the device by: an asset tag, a
 *   serial number, a name, a MAC or an IP. That value is also the row's identity across uploads, so a row
 *   whose asset tag (or serial...) is the same in the next file is the same device, changed or not.
 * Tested by spreadsheet.test.ts.
 */
import { normalizeMac } from './mac'
import { normalizeSerial } from './identityEvidence'
import { emptyRecord, MAX_RECORDS, type RecordDeviceType, type RecordStatus, type SourceRecord } from './integrations/types'

export const MAX_FILE_BYTES = 8 * 1024 * 1024

/** Splits CSV text into rows of cells (RFC 4180, with the delimiter given). */
export function parseCsv(text: string, delimiter = ','): string[][] {
  const rows: string[][] = []
  let row: string[] = []
  let cell = ''
  let quoted = false
  const s = text.replace(/^﻿/, '')
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]!
    if (quoted) {
      if (ch === '"') {
        if (s[i + 1] === '"') { cell += '"'; i++ } else quoted = false
      } else cell += ch
    } else if (ch === '"' && cell === '') quoted = true
    else if (ch === delimiter) { row.push(cell); cell = '' }
    else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && s[i + 1] === '\n') i++
      row.push(cell); cell = ''
      if (row.some((c) => c.trim() !== '')) rows.push(row)
      row = []
    } else cell += ch
  }
  row.push(cell)
  if (row.some((c) => c.trim() !== '')) rows.push(row)
  return rows
}

/** The column names people use, by field. Matched without case, spaces, dots or underscores. */
const ALIASES: Record<string, string[]> = {
  name: ['name', 'hostname', 'host', 'devicename', 'computername', 'assetname', 'computer', 'device'],
  ip: ['ip', 'ipaddress', 'ipv4'],
  mac: ['mac', 'macaddress', 'physicaladdress'],
  serial: ['serial', 'serialnumber', 'serialno', 'sn', 'servicetag'],
  asset_tag: ['assettag', 'tag', 'tagnumber', 'assetid', 'assetno', 'assetnumber', 'inventorynumber'],
  model: ['model', 'modelname'],
  manufacturer: ['manufacturer', 'vendor', 'make', 'brand', 'hardwarevendor'],
  owner: ['owner', 'assignedto', 'user', 'assigneduser', 'custodian', 'employee'],
  location: ['location', 'site', 'office', 'room', 'building'],
  department: ['department', 'dept', 'division', 'unit', 'costcentre', 'costcenter'],
  status: ['status', 'state', 'lifecycle', 'condition'],
  device_type: ['devicetype', 'type', 'category', 'assettype', 'class'],
  os: ['os', 'osname', 'operatingsystem'],
  os_version: ['osversion', 'version'],
  tags: ['tags', 'labels', 'tag list'],
}
const key = (h: string) => h.toLowerCase().replace(/[\s._\-/#]/g, '')
const FIELD_OF = new Map<string, string>()
for (const [field, names] of Object.entries(ALIASES)) for (const n of names) FIELD_OF.set(key(n), field)

const STATUS: [RegExp, RecordStatus][] = [
  [/^(lost|stolen|lost ?(or|\/|&) ?stolen|missing)$/, 'lost'],
  [/^(retired|archived|decommissioned|disposed|written ?off|scrapped|end of life|eol)$/, 'retired'],
  [/^(in ?stock|stock|spare|storage|inactive|available|pending|ready to deploy|unassigned|not in use)$/, 'inactive'],
  [/^(in ?use|active|deployed|assigned|in ?service|in ?repair|repair|maintenance|operational)$/, 'active'],
]
const TYPES: [RegExp, RecordDeviceType][] = [
  [/server|vm|virtual machine/, 'server'],
  [/laptop|notebook|desktop|workstation|pc\b|computer|thin client|macbook|imac/, 'workstation'],
  [/phone|mobile|tablet|ipad|android/, 'mobile'],
  [/router|switch|firewall|access point|\bap\b|gateway|network/, 'network'],
  [/printer|camera|cctv|iot|sensor|scanner|projector|tv|ups/, 'iot'],
]
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const IPV6 = /^[0-9a-f:]+$/i

export interface ParsedSheet {
  records: SourceRecord[]
  /** row-level problems a person can fix ("Row 7: no asset tag, serial number, name, MAC or IP") */
  errors: string[]
  rows: number
  /** the columns understood, by field, and the ones ignored */
  columns: Record<string, string>
  ignored: string[]
}

export function parseSpreadsheet(text: string): ParsedSheet {
  const firstLine = text.replace(/^﻿/, '').split(/\r?\n/, 1)[0] ?? ''
  const delimiter = (firstLine.match(/;/g)?.length ?? 0) > (firstLine.match(/,/g)?.length ?? 0) ? ';' : ','
  const table = parseCsv(text, delimiter)
  const out: ParsedSheet = { records: [], errors: [], rows: 0, columns: {}, ignored: [] }
  if (table.length === 0) { out.errors.push('The file is empty'); return out }
  const header = table[0]!.map((h) => h.trim())
  const colOf: Record<string, number> = {}
  header.forEach((h, i) => {
    const f = FIELD_OF.get(key(h))
    if (f && colOf[f] === undefined) { colOf[f] = i; out.columns[f] = h } else if (h) out.ignored.push(h)
  })
  if (!Object.keys(colOf).length) {
    out.errors.push('No column was recognised: the first row must name the columns (for example Name, Serial number, Asset tag, IP address)')
    return out
  }
  const seen = new Map<string, number>()
  for (let r = 1; r < table.length; r++) {
    if (out.records.length >= MAX_RECORDS) { out.errors.push(`Only the first ${MAX_RECORDS.toLocaleString()} rows are read`); break }
    const rowNo = r + 1
    out.rows++
    const cell = (f: string, max = 255) => {
      const i = colOf[f]
      const v = i === undefined ? '' : (table[r]![i] ?? '').trim()
      return v ? v.slice(0, max) : null
    }
    const rawMac = cell('mac')
    const mac = rawMac ? normalizeMac(rawMac) : null
    if (rawMac && !mac) out.errors.push(`Row ${rowNo}: "${rawMac}" is not a MAC address; the rest of the row was read`)
    const rawIp = cell('ip', 45)
    const ip = rawIp && (IPV4.test(rawIp) || (rawIp.includes(':') && IPV6.test(rawIp))) ? rawIp : null
    if (rawIp && !ip) out.errors.push(`Row ${rowNo}: "${rawIp}" is not an IP address; the rest of the row was read`)
    const serial = normalizeSerial(cell('serial', 64))
    const tag = cell('asset_tag', 64)
    const name = cell('name')
    // the row's identity across uploads: the most stable value it has
    const id = tag ? `tag:${tag.toLowerCase()}` : serial ? `serial:${serial}` : mac ? `mac:${mac}` : name ? `name:${name.toLowerCase()}` : ip ? `ip:${ip}` : null
    if (!id) { out.errors.push(`Row ${rowNo}: no asset tag, serial number, name, MAC or IP address, so it was skipped`); continue }
    if (seen.has(id)) { out.errors.push(`Row ${rowNo}: the same ${id.split(':')[0] === 'tag' ? 'asset tag' : id.split(':')[0]} as row ${seen.get(id)}, so it was skipped`); continue }
    seen.set(id, rowNo)
    const statusText = cell('status')
    const status = statusText ? STATUS.find(([re]) => re.test(statusText.toLowerCase()))?.[1] ?? null : null
    if (statusText && !status) out.errors.push(`Row ${rowNo}: status "${statusText}" is not one UMEagleEye knows (In use, In stock, In repair, Retired, Lost); it was left empty`)
    const typeText = cell('device_type')?.toLowerCase() ?? ''
    const tags = (cell('tags', 1000) ?? '').split(/[;,|]/).map((t) => t.trim().slice(0, 40)).filter(Boolean).slice(0, 20)
    out.records.push({
      ...emptyRecord(id),
      name, serial, asset_tag: tag, model: cell('model', 128), manufacturer: cell('manufacturer'),
      owner: cell('owner'), location: cell('location', 128), department: cell('department', 128),
      macs: mac ? [mac] : [], ips: ip ? [ip] : [], os: cell('os'), os_version: cell('os_version', 64),
      status, status_label: statusText,
      device_type: typeText ? (TYPES.find(([re]) => re.test(typeText))?.[1] ?? 'unknown') : null,
      tags,
    })
  }
  return out
}

/** The template the page offers: every column UMEagleEye reads, with one example row. */
export const SPREADSHEET_TEMPLATE = [
  'Name,Asset tag,Serial number,IP address,MAC address,Device type,Manufacturer,Model,Owner,Department,Location,Status,Tags,OS,OS version',
  'FIN-LT-07,UM-0042,5CG1234XYZ,,00:0d:3a:12:34:56,Laptop,HP,EliteBook 840 G8,aina@example.com,Finance,KL office level 3,In use,"payroll, staff",Windows 11,23H2',
].join('\r\n')
