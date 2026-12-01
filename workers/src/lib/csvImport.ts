/**
 * CSV import (POST /assets/import): what a row may change on an asset it matched.
 *
 * A cell left empty never overwrites. Before 1 Dec 2026 a matched row always wrote its
 * device type and internet-facing flag, so a row without device_type turned an
 * agent-confirmed server into "unknown" locked as manual, and a blank
 * is_internet_facing cleared the asset's exposure. Criticality is not written here: the
 * route recomputes it from the asset's own facts afterwards (rescoreAssets).
 */

export type CsvDeviceType = 'server' | 'workstation' | 'network' | 'iot' | 'mobile' | 'unknown'

export interface CsvMatchedRow {
  hostname?: string
  macAddress?: string
  owner?: string
  deviceType: CsvDeviceType
  /** The row named a valid device type other than "unknown". */
  deviceTypeGiven: boolean
  hardwareVendor?: string
  osInfo: Record<string, unknown>
  isInternetFacing: boolean
  /** The is_internet_facing cell was filled in. */
  internetFacingGiven: boolean
}

export function matchedRowFields(r: CsvMatchedRow) {
  return {
    ...(r.hostname ? { hostname: r.hostname } : {}),
    ...(r.macAddress ? { macAddress: r.macAddress } : {}),
    ...(r.owner ? { owner: r.owner } : {}),
    ...(r.deviceTypeGiven ? { deviceType: r.deviceType, deviceTypeSource: 'manual' as const } : {}),
    ...(r.hardwareVendor ? { hardwareVendor: r.hardwareVendor } : {}),
    ...(Object.keys(r.osInfo).length > 0 ? { osInfo: r.osInfo } : {}),
    ...(r.internetFacingGiven ? { isInternetFacing: r.isInternetFacing } : {}),
  }
}
