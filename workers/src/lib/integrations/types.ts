// The one shape every connector turns its tool's records into (stored as source_records.data).
// Values a tool does not have are null / empty, never guessed.

export type IntegrationKind = 'azure' | 'snipeit'
export const INTEGRATION_KINDS: readonly IntegrationKind[] = ['azure', 'snipeit']

export type RecordStatus = 'active' | 'inactive' | 'retired' | 'lost'
export type RecordDeviceType = 'server' | 'workstation' | 'mobile' | 'network' | 'iot' | 'unknown'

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
  cloud: { provider: 'azure'; subscription: string; resource_group: string; region: string; size: string | null } | null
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

/** A connector's fetch: every record the tool lists now, or an error a person can act on. */
export type FetchResult = { ok: true; records: SourceRecord[] } | { ok: false; error: string }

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
