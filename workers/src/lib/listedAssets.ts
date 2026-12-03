/**
 * Devices from connected tools in the inventory (plan Part 1.3, decision D1). PURE: what a tool's record
 * makes of a new asset, and what it may change on the asset it matched. services/integrationSync.ts writes.
 *
 * A record no asset matches becomes an asset in My Assets, "listed, not seen yet":
 *  - no IP address: the tool's addresses are what it believes, not what we saw, and an address would make
 *    Discovery and scan routing treat it as a device on a network (UMEagleEye never scans an address only
 *    because a tool listed it);
 *  - its strong keys (hardware UUID, serial) and maker-assigned MACs are kept as identifiers with source
 *    'integration', so the agent or a scan that later finds the device joins this asset instead of making
 *    a second one (lib/identityEvidence.ts);
 *  - retired or lost records make no asset: they only matter if the device is still seen, and then the
 *    record links to the asset our sensors made (Retired but active).
 * On an asset it matched, a record fills what the organisation knows (owner, location, asset tag, and on a
 * register the status) through the trust order of lib/fieldTrust.ts: never over a person's value.
 */
import { normalizeHardwareUuid } from './machineIdentity'
import { normalizeSerial } from './identityEvidence'
import { localMacs, recordMacs } from './sourceMatch'
import { connectorOf, fieldSourceOf, lifecycleOfStatus } from './integrations/registry'
import { originPatch, trustedUpdate, type FieldOrigin, type TrackedField } from './fieldTrust'
import type { SourceRecord } from './integrations/types'

const text = (v: string | null | undefined, max: number) => (v?.trim() ? v.trim().slice(0, max) : null)

/** Whether a record makes an asset when nothing matches it. */
export function makesAsset(record: SourceRecord): boolean {
  return record.status !== 'retired' && record.status !== 'lost'
}

export interface ListedAssetPlan {
  values: {
    hostname: string | null; macAddress: string | null; hardwareVendor: string | null
    deviceType: 'server' | 'workstation' | 'network' | 'iot' | 'mobile' | 'unknown'
    owner: string | null; serialNumber: string | null; model: string | null; assetTag: string | null; location: string | null
    department: string | null; tags: string[]
    lifecycle: 'in_use' | 'in_stock' | 'in_repair' | 'retired' | 'lost' | 'disposed'
    fieldOrigin: FieldOrigin
  }
  identifiers: { kind: 'hardware_uuid' | 'serial' | 'mac' | 'cloud_mac'; value: string }[]
}

/** The new asset a record makes (the caller adds ids, tenant, inMyAssets, source and times). */
export function listedAsset(record: SourceRecord, kind: string, now: Date): ListedAssetPlan {
  const macs = recordMacs(record.macs)
  const serial = normalizeSerial(record.serial)
  const hw = normalizeHardwareUuid(record.hardware_uuid)
  const values: ListedAssetPlan['values'] = {
    hostname: text(record.name, 255),
    macAddress: macs[0] ?? null,
    hardwareVendor: text(record.manufacturer, 255),
    deviceType: record.device_type ?? 'unknown',
    owner: text(record.owner, 255),
    serialNumber: serial,
    model: text(record.model, 128),
    assetTag: text(record.asset_tag, 64),
    location: text(record.location, 128),
    department: text(record.department, 128),
    tags: [...new Set(record.tags ?? [])],
    lifecycle: lifecycleOfStatus(kind, record.status) ?? 'in_use',
    fieldOrigin: {},
  }
  const set: TrackedField[] = []
  for (const [f, v] of [['hostname', values.hostname], ['owner', values.owner], ['serial_number', values.serialNumber],
    ['model', values.model], ['asset_tag', values.assetTag], ['location', values.location], ['department', values.department]] as const) if (v) set.push(f)
  if (values.tags.length) set.push('tags')
  if (lifecycleOfStatus(kind, record.status)) set.push('lifecycle')
  values.fieldOrigin = originPatch(set, fieldSourceOf(kind), now)
  return {
    values,
    identifiers: [
      ...(hw ? [{ kind: 'hardware_uuid' as const, value: hw }] : []),
      ...(serial ? [{ kind: 'serial' as const, value: serial }] : []),
      ...macs.map((m) => ({ kind: 'mac' as const, value: m })),
      // a cloud instance's MACs are locally administered: kept so its agent joins this asset later
      ...(connectorOf(kind)?.category === 'cloud' ? localMacs(record.macs).map((m) => ({ kind: 'cloud_mac' as const, value: m })) : []),
    ],
  }
}

export interface AssetKnown {
  owner: string | null; location: string | null; assetTag: string | null; serialNumber: string | null; model: string | null
  department?: string | null; tags?: string[] | null
  lifecycle: string; fieldOrigin: unknown
}

/** What a record may change on the asset it matched: the organisation's fields, by the trust order.
 *  The hostname and device type are left to the machine's agent and our scans (a name change would be
 *  drift, and a register's category is coarser than what they see). */
export function recordUpdate(record: SourceRecord, kind: string, asset: AssetKnown, now: Date) {
  const lifecycle = lifecycleOfStatus(kind, record.status)
  const tags = [...new Set(record.tags ?? [])]
  const r = trustedUpdate(
    { owner: asset.owner, location: asset.location, asset_tag: asset.assetTag, serial_number: asset.serialNumber, model: asset.model,
      department: asset.department ?? null, tags: asset.tags ?? [], lifecycle: asset.lifecycle },
    asset.fieldOrigin,
    {
      owner: text(record.owner, 255), location: text(record.location, 128), asset_tag: text(record.asset_tag, 64),
      serial_number: normalizeSerial(record.serial), model: text(record.model, 128),
      department: text(record.department, 128), tags: tags.length ? tags : null, lifecycle,
    },
    fieldSourceOf(kind), now,
  )
  const set: Record<string, unknown> = {}
  const col: Partial<Record<TrackedField, string>> = { owner: 'owner', location: 'location', asset_tag: 'assetTag', serial_number: 'serialNumber',
    model: 'model', department: 'department', tags: 'tags', lifecycle: 'lifecycle' }
  for (const [f, v] of Object.entries(r.set)) set[col[f as TrackedField]!] = v
  if ('lifecycle' in r.set) set.lifecycleAt = now
  return { set, origin: r.origin }
}
