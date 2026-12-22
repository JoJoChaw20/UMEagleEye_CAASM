// The one shape every connector turns its tool's records into (stored as source_records.data).
// Values a tool does not have are null / empty, never guessed.

// 'spreadsheet': the organisation's own list, uploaded as a file (lib/spreadsheet.ts) instead of read from an API
// 'custom': any other tool with a REST API answering JSON (custom.ts)
export type IntegrationKind = 'azure' | 'aws' | 'snipeit' | 'spreadsheet' | 'custom'
/** The kinds a person connects on the Integrations page (a spreadsheet is created by uploading one). */
export const INTEGRATION_KINDS = ['azure', 'aws', 'snipeit', 'custom'] as const satisfies readonly IntegrationKind[]

export type RecordStatus = 'active' | 'inactive' | 'retired' | 'lost'
export type RecordDeviceType = 'server' | 'workstation' | 'mobile' | 'network' | 'iot' | 'unknown'

export type AzureCloud = { provider: 'azure'; subscription: string; resource_group: string; region: string; size: string | null }
export type AwsCloud = { provider: 'aws'; account: string; region: string; availability_zone: string | null; vpc: string | null; size: string | null }

export interface SourceRecord {
  external_id: string
  name: string | null
  serial: string | null
  manufacturer: string | null
  model: string | null
  /** SMBIOS UUID, or the Azure VM id (the same value seen from inside the VM) */
  hardware_uuid: string | null
  macs: string[]
  ips: string[]
  os: string | null
  os_version: string | null
  device_type: RecordDeviceType | null
  /** Assigned user: name and / or email, as the tool gives it */
  owner: string | null
  status: RecordStatus | null
  /** The tool's own wording of the status ("Deployed", "Lost/Stolen", "PowerState/deallocated") */
  status_label: string | null
  asset_tag: string | null
  location: string | null
  /** Only a spreadsheet has these so far */
  department?: string | null
  tags?: string[]
  cloud: AzureCloud | AwsCloud | null
  /** When the tool last heard from or changed the device, ISO 8601 */
  last_seen_external: string | null
  /** Link to the record in the tool */
  url: string | null
}

export const emptyRecord = (external_id: string): SourceRecord => ({
  external_id, name: null, serial: null, manufacturer: null, model: null, hardware_uuid: null, macs: [], ips: [],
  os: null, os_version: null, device_type: null, owner: null, status: null, status_label: null, asset_tag: null,
  location: null, cloud: null, last_seen_external: null, url: null,
})

/** A connector's fetch: every record the tool lists now, or an error a person can act on. `partial`: the read
 *  stopped before the end of the list (a page or size cap), so a record not read is not "removed"; `notes`: what
 *  the sync summary should tell the person (why it stopped, rows skipped). */
export type FetchResult = { ok: true; records: SourceRecord[]; skippedRegions?: string[]; partial?: boolean; notes?: string[] } | { ok: false; error: string }

/** A live list (first page only, read now): which of the tool's resources to list. */
export type ListFilter = 'all' | 'running' | 'stopped' | 'public'
export const LIST_FILTERS = ['all', 'running', 'stopped', 'public'] as const satisfies readonly ListFilter[]
/** Rows a live list asks for per page (one page per source / region). */
export const LIST_TOP = 25

/** Longest answer read from a tool (each page), so a wrong URL cannot fill the Worker's memory. */
export const MAX_RESPONSE_BYTES = 8 * 1024 * 1024
export const MAX_RECORDS = 20_000

export async function readCapped(res: Response): Promise<string> {
  const len = Number(res.headers.get('content-length') ?? 0)
  if (len > MAX_RESPONSE_BYTES) throw new Error(`The answer is too large (${len} bytes)`)
  const text = await res.text()
  if (text.length > MAX_RESPONSE_BYTES) throw new Error('The answer is too large')
  return text
}

export const str = (v: unknown, max = 255): string | null => {
  if (v == null) return null
  const s = String(v).trim()
  return s ? s.slice(0, max) : null
}
