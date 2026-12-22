/**
 * How a tool's own names and values become UMEagleEye's record fields (types.ts SourceRecord): shared by the
 * spreadsheet upload (lib/spreadsheet.ts, its column headers) and the custom API connector (custom.ts, the keys
 * of its JSON). PURE. Tested through spreadsheet.test.ts and custom.test.ts.
 */
import type { RecordDeviceType, RecordStatus } from './types'

/** The fields a tool's data can fill, beyond the record's ID. */
export const MAPPED_FIELDS = [
  'name', 'ip', 'mac', 'serial', 'asset_tag', 'model', 'manufacturer', 'owner', 'location', 'department',
  'status', 'device_type', 'os', 'os_version', 'tags', 'last_seen',
] as const
export type MappedField = typeof MAPPED_FIELDS[number]

/** The names people and tools use, by field. Matched without case, spaces, dots, dashes or underscores. */
const ALIASES: Record<MappedField, string[]> = {
  name: ['name', 'hostname', 'host', 'devicename', 'computername', 'assetname', 'computer', 'device'],
  ip: ['ip', 'ipaddress', 'ipv4', 'primaryip', 'primaryip4', 'primaryip6', 'ipaddresses'],
  mac: ['mac', 'macaddress', 'physicaladdress', 'macaddresses'],
  serial: ['serial', 'serialnumber', 'serialno', 'sn', 'servicetag'],
  asset_tag: ['assettag', 'tag', 'tagnumber', 'assetid', 'assetno', 'assetnumber', 'inventorynumber'],
  model: ['model', 'modelname'],
  manufacturer: ['manufacturer', 'vendor', 'make', 'brand', 'hardwarevendor'],
  owner: ['owner', 'assignedto', 'user', 'assigneduser', 'custodian', 'employee', 'usedby'],
  location: ['location', 'site', 'office', 'room', 'building'],
  department: ['department', 'dept', 'division', 'unit', 'costcentre', 'costcenter'],
  status: ['status', 'state', 'lifecycle', 'condition'],
  device_type: ['devicetype', 'type', 'category', 'assettype', 'class'],
  os: ['os', 'osname', 'operatingsystem'],
  os_version: ['osversion', 'version'],
  tags: ['tags', 'labels', 'taglist'],
  last_seen: ['lastseen', 'lastcontact', 'lastcheckin', 'lastupdated', 'updatedat', 'lastupdate', 'modified', 'lastmodified'],
}
export const aliasKey = (h: string) => h.toLowerCase().replace(/[\s._\-/#]/g, '')
const FIELD_OF = new Map<string, MappedField>()
for (const [field, names] of Object.entries(ALIASES) as [MappedField, string[]][]) for (const n of names) FIELD_OF.set(aliasKey(n), field)

/** The field a header or key name means, or null ("Serial No." → serial, "assigned_to" → owner). */
export const fieldOfName = (name: string): MappedField | null => FIELD_OF.get(aliasKey(name)) ?? null

const STATUS: [RegExp, RecordStatus][] = [
  [/^(lost|stolen|lost ?(or|\/|&) ?stolen|missing)$/, 'lost'],
  [/^(retired|archived|decommissioned|disposed|written ?off|scrapped|end of life|eol)$/, 'retired'],
  [/^(in ?stock|stock|spare|storage|inactive|available|pending|ready to deploy|unassigned|not in use|offline|planned|staged)$/, 'inactive'],
  [/^(in ?use|active|deployed|assigned|in ?service|in ?repair|repair|maintenance|operational|online)$/, 'active'],
]
/** A status as people write it ("In use", "Lost/Stolen", "Deployed") → the record's status, or null. */
export const statusOf = (text: string): RecordStatus | null =>
  STATUS.find(([re]) => re.test(text.trim().toLowerCase()))?.[1] ?? null

const TYPES: [RegExp, RecordDeviceType][] = [
  [/server|vm|virtual machine/, 'server'],
  [/laptop|notebook|desktop|workstation|pc\b|computer|thin client|macbook|imac/, 'workstation'],
  [/phone|mobile|tablet|ipad|android/, 'mobile'],
  [/router|switch|firewall|access point|\bap\b|gateway|network/, 'network'],
  [/printer|camera|cctv|iot|sensor|scanner|projector|tv|ups/, 'iot'],
]
/** A device type as people write it ("Laptop", "Access point") → the record's type ('unknown' when not known). */
export const deviceTypeOf = (text: string): RecordDeviceType =>
  TYPES.find(([re]) => re.test(text.toLowerCase()))?.[1] ?? 'unknown'

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const IPV6 = /^[0-9a-f:]+$/i
/** An IP address, or null ("10.0.0.5/24" keeps the address: NetBox and others give it with its prefix). */
export function ipOf(raw: string): string | null {
  const s = raw.trim().replace(/\/\d{1,3}$/, '')
  return IPV4.test(s) || (s.includes(':') && IPV6.test(s)) ? s.slice(0, 45) : null
}
