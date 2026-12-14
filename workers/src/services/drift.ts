import { ALWAYS_EXPOSED_PORTS } from '../lib/exposureRules'
import type { DB } from '../db/client'
import { assetDrift, assets, assetIdentifiers, events } from '../db/schema.d1'
import { isNotNull, and, eq, sql } from 'drizzle-orm'
import { csLike, inJson, isoShift, jsonChunks, jx, rawStatement } from '../db/d1Sql'
import { insertEvents, refreshEvents, resolveEvents, runStatements, type EventRefresh, type NewEvent } from './eventWrites'
import { OPEN_STATUSES } from '../lib/eventStatus'
import { compareVersions, newPortSeverity } from '../lib/exposure'
import { normalizeMac } from '../lib/mac'
import { isGenericHostname } from '../lib/hostnames'
import { NEW_DEVICE_UNSEEN_DAYS, UNSEEN_NOTE } from './alertHygiene'
import { agentListeningPorts, agentPortAlerts, driftField, driftValues, localAdminsOf } from '../lib/driftFacts'

// ── Baseline shape stored in assets.baseline_state ────────────────
export interface AssetBaseline {
  ports?:             number[]             // integer port numbers, e.g. [22, 80, 443]
  os_version?:        string | null
  packages?:          Record<string, string> // pkg → version (from SBOM)
  hostname?:          string | null
  mac_address?:       string | null
  is_internet_facing?: boolean
  device_type?:       string
  snmp_sysdescr?:     string | null        // network-device firmware/model string
  captured_at?:       string
  auto_set?:          boolean              // true when set automatically on first scan
  ports_known?:       boolean              // false when captured by a passive scan (no port visibility)
  // false until a real SBOM has been ingested. A baseline captured before any SBOM
  // (manual/CSV, passive, or active — active scans don't collect installed packages)
  // has no package visibility, so the drift audit must NOT treat the first SBOM's
  // packages as "new". Mirrors ports_known. See buildBaseline / detectDrift.
  packages_known?:    boolean
  captured_from?:     string               // 'manual' when seeded at hand/CSV creation
  // From the agent on this computer (lib/driftFacts.ts). Absent until its first inventory after the
  // release, which fills them without alerts ("learned first"); then a new one is drift.
  agent_ports?:       number[]             // TCP ports it listens on from the network
  local_admins?:      string[]             // administrator names (only when the agent may send them)
  local_admin_count?: number               // how many administrators (names or not)
  // Version of the detection rule each attribute was captured under (see RULE_VERSIONS).
  // Absent = version 1.
  rule_versions?:     Record<string, number>
}

// ── Detection-rule versions ───────────────────────────────────────
// When the rule that computes an attribute changes, bump its version here. The next
// drift audit then moves every baseline captured under an older rule to the asset's
// current value (no alert: the device did not change, the rule did) and resolves the
// alerts the old rule raised. Attributes not listed are never refreshed this way.
//   internet_facing 2: exposure comes from the scanning agent's default gateway
//     (lib/exposure.ts resolveInternetFacing), Oct 2026. Baselines from the older rule
//     raised "internet-facing true -> false" on routers that never changed.
export const RULE_VERSIONS: Record<string, number> = { internet_facing: 2 }

/** The attributes of a baseline captured under an older detection rule. Pure. */
export function outdatedRuleAttributes(baseline: AssetBaseline): string[] {
  return Object.entries(RULE_VERSIONS)
    .filter(([attr, version]) => (baseline.rule_versions?.[attr] ?? 1) < version)
    .map(([attr]) => attr)
}

/** When an asset was last observed by a scan or its agent's inventory, or null. */
export function lastObservedAt(asset: { lastScanned?: Date | string | null; inventoryCollectedAt?: Date | string | null }): Date | null {
  const times = [asset.lastScanned, asset.inventoryCollectedAt]
    .filter((t): t is Date | string => !!t).map(t => new Date(t).getTime()).filter(n => !Number.isNaN(n))
  return times.length ? new Date(Math.max(...times)) : null
}

// A Discovered asset not observed for this long is gone (a visitor, a lab VM, a network
// the agent left): its open drift alerts are closed unreviewed and no new ones are raised
// for it. My Assets are exempt (runDriftAudit): their alerts stay open while they are away.
// Same period as unreviewed new-device alerts (services/alertHygiene.ts).
export const DRIFT_UNSEEN_DAYS = NEW_DEVICE_UNSEEN_DAYS
export { UNSEEN_NOTE }
const RULE_CHANGE_NOTE = 'Auto-resolved: the detection rule changed and the baseline was refreshed to the current value'

type DriftSeverity = 'low' | 'medium' | 'high' | 'critical'
type EventType     = typeof events.$inferInsert['eventType']

interface DriftEvent {
  type:     EventType
  severity: DriftSeverity
  details:  Record<string, unknown>
}

// ── Port helpers ──────────────────────────────────────────────────
// Accepts both integer (22) and string ("22/tcp") port representations.
function parsePort(p: unknown): number {
  if (typeof p === 'number') return p
  if (typeof p === 'string') return parseInt(p.split('/')[0] ?? '', 10)
  return NaN
}

export function extractPorts(osInfo: Record<string, unknown> | null | undefined): number[] {
  const raw = (osInfo as Record<string, unknown> | null)?.ports
  return (Array.isArray(raw) ? raw : []).map(parsePort).filter(n => !isNaN(n))
}

export function extractOsVersion(osInfo: Record<string, unknown> | null | undefined): string | null {
  if (!osInfo) return null
  const v = (osInfo as Record<string, unknown>).os_version
         ?? (osInfo as Record<string, unknown>).version
         ?? (osInfo as Record<string, unknown>).osVersion
  return typeof v === 'string' && v ? v : null
}

function extractSnmpDescr(osInfo: Record<string, unknown> | null | undefined): string | null {
  const v = osInfo?.snmp_sysdescr
  return typeof v === 'string' && v ? v : null
}

function extractPackages(osInfo: Record<string, unknown> | null | undefined): Record<string, string> {
  if (!osInfo) return {}
  const pkgs = (osInfo as Record<string, unknown>).packages
  if (typeof pkgs === 'object' && pkgs !== null && !Array.isArray(pkgs)) {
    return pkgs as Record<string, string>
  }
  return {}
}

// ── Package-baseline "known" test (mirrors ports_known) ───────────
// A baseline's packages are UNKNOWN when the `packages` key is absent, or the
// map is empty and packages_known is not explicitly true. Legacy scan-created
// baselines that carry an empty `packages:{}` and no flag therefore count as
// unknown and get completed by their next first SBOM. Pure.
export function baselinePackagesKnown(baseline: AssetBaseline | null | undefined): boolean {
  if (!baseline) return false
  if (baseline.packages_known === true) return true
  return Object.keys(baseline.packages ?? {}).length > 0
}

// ── CycloneDX components → canonical package map (name → version) ──
// Same shape the drift audit compares (extractPackages). Last version wins on a
// duplicate name; components missing name or version are dropped. Pure.
export function buildPackageMap(components: unknown): Record<string, string> {
  const map: Record<string, string> = {}
  if (!Array.isArray(components)) return map
  for (const c of components) {
    const comp = c as Record<string, unknown>
    if (comp?.name == null || comp?.version == null) continue
    map[String(comp.name)] = String(comp.version)
  }
  return map
}

// ── Plan the first-SBOM baseline completion (pure) ────────────────
// Returns the PARTIAL patch to jsonb-merge into baseline_state when a real SBOM
// (≥1 package) is ingested for an asset whose baseline packages are still unknown,
// or null when nothing should change: no baseline row (null-baseline assets are
// skipped by the audit), an already-known baseline, or an empty SBOM result.
// The caller merges this with `baseline_state || patch` so ports/hostname/etc. are
// left untouched, and runs it in the SAME batch as the SBOM write.
export function planPackageBaselineCompletion(
  baseline: AssetBaseline | null | undefined,
  pkgMap: Record<string, string>,
): { packages: Record<string, string>; packages_known: true } | null {
  if (!baseline) return null
  if (baselinePackagesKnown(baseline)) return null
  if (Object.keys(pkgMap).length === 0) return null
  return { packages: pkgMap, packages_known: true }
}

/** Whether an asset's port list is real for the "Set baseline" button: an active scan has
 *  checked its ports (ports_seen_at), or its baseline already said so. Otherwise the list is
 *  empty because nothing looked, and storing it as known made the first active scan raise
 *  one alert per open port. Unknown ports are filled in by that scan instead (no alerts). */
export function portsKnownFor(asset: { portsSeenAt?: Date | string | null; baselineState?: unknown }): boolean {
  if (asset.portsSeenAt) return true
  const b = asset.baselineState as { ports_known?: unknown; ports?: unknown } | null | undefined
  return b?.ports_known === true && Array.isArray(b.ports)
}

// ── Build a canonical baseline snapshot from asset state ──────────
// Used both by the manual POST /assets/:id/baseline endpoint and by
// auto-baselining on first scan ingest.
export function buildBaseline(params: {
  ports:            number[]
  osInfo:           Record<string, unknown> | null
  hostname?:        string | null
  macAddress?:      string | null
  isInternetFacing: boolean
  deviceType:       string
  autoSet?:         boolean
  portsKnown?:      boolean
  /** the agent's inventory (assets.endpoint_inventory): its listening ports and administrators */
  inventory?:       unknown
}): AssetBaseline {
  // Only treat packages as known when the asset actually has package data (an SBOM
  // has landed in os_info). Active/passive scans don't collect packages, so this is
  // normally false and the `packages` key is omitted — never an empty `{}` — so the
  // first SBOM completes it without a flood of false new_package drift.
  const pkgs = extractPackages(params.osInfo)
  const hasPkgs = Object.keys(pkgs).length > 0
  const b: AssetBaseline = {
    ports:             params.ports,
    os_version:        extractOsVersion(params.osInfo),
    hostname:          params.hostname ?? null,
    mac_address:       params.macAddress ?? null,
    is_internet_facing: params.isInternetFacing,
    device_type:       params.deviceType,
    snmp_sysdescr:     extractSnmpDescr(params.osInfo),
    captured_at:       new Date().toISOString(),
    rule_versions:     { ...RULE_VERSIONS },
    auto_set:          params.autoSet ?? false,
    ports_known:       params.portsKnown ?? true,
    packages_known:    hasPkgs,
  }
  if (hasPkgs) b.packages = pkgs
  Object.assign(b, agentBaseline(params.inventory))
  return b
}

/** The baseline keys the agent's inventory gives (none without one). */
export function agentBaseline(inventory: unknown): Pick<AssetBaseline, 'agent_ports' | 'local_admins' | 'local_admin_count'> {
  const out: Pick<AssetBaseline, 'agent_ports' | 'local_admins' | 'local_admin_count'> = {}
  const ports = agentListeningPorts(inventory)
  if (ports) out.agent_ports = ports
  const admins = localAdminsOf(inventory)
  if (admins?.names) out.local_admins = admins.names
  if (admins?.count != null) out.local_admin_count = admins.count
  return out
}

// ── Manual-creation baseline (POST /assets + CSV import) ──────────
// Seeds a baseline from only the fields known at hand/CSV creation. Deliberately
// OMITS ports and packages keys (not empty arrays) and sets ports_known=false, so
// the first ACTIVE scan completes ports via the ingest "complete baseline" path
// without raising "port opened" drift, and hostname/MAC/exposure are already
// baselined so they don't flag either. Pure.
export function buildManualBaseline(params: {
  hostname?: string | null
  macAddress?: string | null
  deviceType: string
  isInternetFacing: boolean
  osVersion?: string | null
}): AssetBaseline {
  const b: AssetBaseline = {
    hostname:           params.hostname ?? null,
    mac_address:        params.macAddress ?? null,
    device_type:        params.deviceType,
    is_internet_facing: params.isInternetFacing,
    captured_at:        new Date().toISOString(),
    rule_versions:      { ...RULE_VERSIONS },
    auto_set:           true,
    ports_known:        false,
    packages_known:     false,
    captured_from:      'manual',
  }
  if (params.osVersion) b.os_version = params.osVersion
  return b
}

// ── What "Set drift baseline" accepts ─────────────────────────────
// Each compared field where the new snapshot differs from the current baseline, in words for the
// confirmation and the drift history (field names as asset_drift.field). Pure.
export function baselineDiff(old: AssetBaseline | null | undefined, next: AssetBaseline): RecordedChange[] {
  const b = old ?? {}
  const out: RecordedChange[] = []
  const str = (v: unknown) => (v == null || v === '' ? null : String(v))
  const list = (field: string, a: number[] | string[] | undefined, n: number[] | string[] | undefined) => {
    if (!n) return
    const was = new Set((a ?? []).map(String)), now = new Set(n.map(String))
    const added = [...now].filter((x) => !was.has(x)), removed = [...was].filter((x) => !now.has(x))
    if (added.length || removed.length) out.push({ field, from: removed.join(', ') || null, to: added.join(', ') || null })
  }
  if (next.ports_known !== false) list('port', b.ports_known === false ? [] : b.ports, next.ports)
  list('agent_port', b.agent_ports, next.agent_ports)
  for (const [field, key] of [['os_version', 'os_version'], ['hostname', 'hostname'], ['mac_address', 'mac_address'],
    ['internet_facing', 'is_internet_facing'], ['device_type', 'device_type'], ['firmware', 'snmp_sysdescr']] as const) {
    const was = str(b[key]), now = str(next[key])
    if (was !== now && !(key === 'snmp_sysdescr' && now == null)) out.push({ field, from: was?.slice(0, 200) ?? null, to: now?.slice(0, 200) ?? null })
  }
  if (next.local_admins) list('local_admins', b.local_admins, next.local_admins)
  else if (next.local_admin_count != null && next.local_admin_count !== b.local_admin_count) {
    out.push({ field: 'local_admins', from: str(b.local_admin_count), to: str(next.local_admin_count) })
  }
  return out
}

// ── Partial baseline merge (used by PATCH update_baseline) ────────
// Merges ONLY the edited drift-tracked attributes into an existing baseline, using
// the same jsonb keys buildBaseline writes, leaving ports/packages/os_version/etc.
// untouched. Returns null when there is no baseline to update (null/absent) so the
// caller can skip the write — a null baseline is never created here. Pure.
export function mergeBaselineFields(
  baseline: AssetBaseline | null | undefined,
  edited: { hostname?: string | null; device_type?: string; is_internet_facing?: boolean; mac_address?: string | null },
): AssetBaseline | null {
  if (!baseline || Object.keys(baseline).length === 0) return null
  const next: AssetBaseline = { ...baseline }
  if ('hostname' in edited)           next.hostname = edited.hostname ?? null
  if ('device_type' in edited)        next.device_type = edited.device_type
  if ('is_internet_facing' in edited) next.is_internet_facing = edited.is_internet_facing
  if ('mac_address' in edited)        next.mac_address = edited.mac_address ?? null
  next.captured_at = new Date().toISOString()
  return next
}

// ── Core drift comparison ─────────────────────────────────────────
// Exported for the packages-known demo; still pure.
export interface DriftOptions {
  // MACs the asset's own agent reported for this machine's adapters (asset_identifiers
  // kind 'mac'). A scan seeing another adapter of the same machine is not a MAC change.
  agentMacs?: Set<string>
}

/** The last active scan saw the host but no open port at all while the baseline has some:
 *  almost always a missed scan (host asleep, firewall, timeout), not every service stopping.
 *  Port drift is not judged on such a scan, and its open port alerts are left as they are. */
export function portsUnreliable(baseline: AssetBaseline, osInfo: Record<string, unknown> | null): boolean {
  return Array.isArray(osInfo?.ports) && extractPorts(osInfo).length === 0 && (baseline.ports ?? []).length > 0
}

/** Which open alerts a scan with unreliable ports leaves as they are: port_opened only.
 *  port_closed is no longer raised, so its old alerts must still resolve; frozen, they
 *  stayed open for good on a host whose last scan saw no port. */
export function frozenOnUnreliablePorts(type: EventType): boolean {
  return type === 'port_opened'
}

export function detectDrift(
  baseline: AssetBaseline,
  asset:    typeof assets.$inferSelect,
  opts:     DriftOptions = {},
): DriftEvent[] {
  const drifts: DriftEvent[] = []
  const osInfo = asset.osInfo as Record<string, unknown> | null

  // ── Open ports ─────────────────────────────────────────────────
  // Skipped until an active scan has seen the host (ports_known === false), when the
  // asset has no port data at all, and on a scan that found no open port (see above).
  // Only a NEW port alerts: a port that closed lowers risk, and simply resolves its
  // port_opened alert (runDriftAudit), so there is no port_closed alert.
  if (baseline.ports_known !== false && Array.isArray(osInfo?.ports) && !portsUnreliable(baseline, osInfo)) {
    const basePorts = new Set(baseline.ports ?? [])
    for (const p of new Set(extractPorts(osInfo))) {
      // Telnet, FTP, VNC: the exposure alert says it already (lib/exposureRules.ts), not twice
      if (!basePorts.has(p) && !ALWAYS_EXPOSED_PORTS.has(p)) {
        drifts.push({
          type:     'port_opened',
          severity: newPortSeverity(p, asset.isInternetFacing),
          details:  { port: p, protocol: 'tcp' },
        })
      }
    }
  }

  // ── Ports the agent's own computer listens on ──────────────────
  // Same alert as a scanned port (one per port: a port both see is one alert), marked as reported by
  // the agent. Compared only once learned (baseline.agent_ports, filled by the first inventory).
  const agentPorts = agentListeningPorts(asset.endpointInventory)
  if (baseline.agent_ports && agentPorts) {
    const known = new Set(baseline.agent_ports)
    for (const p of agentPorts) {
      // an app's random port is recorded only (baselineMoves), not alerted
      if (!known.has(p) && !ALWAYS_EXPOSED_PORTS.has(p) && agentPortAlerts(p)) {
        drifts.push({ type: 'port_opened', severity: newPortSeverity(p, asset.isInternetFacing), details: { port: p, protocol: 'tcp', source: 'agent' } })
      }
    }
  }

  // ── New local administrators (the agent) ───────────────────────
  // By name when the agent may send names, else by number. A removed one is not drift (the baseline
  // follows it down, baselineMoves), so adding it back alerts again.
  const admins = localAdminsOf(asset.endpointInventory)
  if (admins) {
    const added = baseline.local_admins && admins.names ? admins.names.filter((n) => !baseline.local_admins!.includes(n)) : []
    if (added.length) {
      drifts.push({ type: 'config_change', severity: 'medium', details: {
        changed_attribute: 'local_admins', added, from: baseline.local_admins, to: admins.names, count: admins.count } })
    } else if (!(baseline.local_admins && admins.names) && baseline.local_admin_count != null && admins.count != null
               && admins.count > baseline.local_admin_count) {
      drifts.push({ type: 'config_change', severity: 'medium', details: {
        changed_attribute: 'local_admins', from: baseline.local_admin_count, to: admins.count } })
    }
  }

  // ── OS version ─────────────────────────────────────────────────
  // A downgrade alerts (rollback to an unpatched build). An upgrade is returned as
  // version_upgrade too, but runDriftAudit moves the baseline instead of alerting.
  const baseVer = baseline.os_version ?? null
  const curVer  = extractOsVersion(osInfo)
  if (baseVer && curVer && baseVer !== curVer) {
    const isDowngrade = compareVersions(curVer, baseVer) < 0
    drifts.push({
      type:     isDowngrade ? 'version_downgrade' : 'version_upgrade',
      severity: isDowngrade ? 'high' : 'low',
      details:  { changed_attribute: 'os_version', from: baseVer, to: curVer },
    })
  }

  // Packages are not compared: installed packages change with every update, and the
  // ones that matter are covered by CVE alerts from the SBOM (routes/sbom.ts).

  // ── Hostname change ────────────────────────────────────────────
  // A platform default or a random id (Android, iPhone, a UUID) on either side is not a
  // name anybody chose, so replacing it, or seeing one, is not a rename. runDriftAudit
  // moves a baseline that holds such a name to the real one.
  if (baseline.hostname && asset.hostname && baseline.hostname !== asset.hostname
      && !isGenericHostname(baseline.hostname) && !isGenericHostname(asset.hostname)) {
    drifts.push({
      type:     'config_change',
      severity: 'medium',
      details:  { changed_attribute: 'hostname', from: baseline.hostname, to: asset.hostname },
    })
  }

  // ── MAC address change (potential spoofing / hardware swap) ────
  // Compare normalized forms so legacy mixed-case / dash-format baselines don't
  // raise false drift against a now-normalized current value. The stored
  // baseline_state is left untouched; from/to show the actual stored values.
  const baselineMac = normalizeMac(baseline.mac_address)
  const currentMac  = normalizeMac(asset.macAddress)
  // One private (locally administered) MAC replacing another is a phone or tablet
  // rotating its random Wi-Fi address, not a hardware swap or spoofing: no alert.
  const isPrivate = (m: string) => (parseInt(m.slice(0, 2), 16) & 0x02) !== 0
  const rotation = !!baselineMac && !!currentMac && isPrivate(baselineMac) && isPrivate(currentMac)
  if (baselineMac && currentMac && baselineMac !== currentMac && !rotation && !opts.agentMacs?.has(currentMac)) {
    drifts.push({
      type:     'config_change',
      severity: 'high',
      details:  { changed_attribute: 'mac_address', from: baseline.mac_address, to: asset.macAddress },
    })
  }

  // ── Internet-facing exposure change ────────────────────────────
  if (
    baseline.is_internet_facing !== undefined &&
    baseline.is_internet_facing !== null &&
    baseline.is_internet_facing !== asset.isInternetFacing &&
    !outdatedRuleAttributes(baseline).includes('internet_facing')
  ) {
    drifts.push({
      type:     'config_change',
      severity: asset.isInternetFacing ? 'critical' : 'medium',
      details:  {
        changed_attribute: 'internet_facing',
        from: baseline.is_internet_facing,
        to:   asset.isInternetFacing,
      },
    })
  }

  // ── Device type change ─────────────────────────────────────────
  if (
    baseline.device_type &&
    baseline.device_type !== 'unknown' &&
    asset.deviceType !== 'unknown' &&
    baseline.device_type !== asset.deviceType
  ) {
    drifts.push({
      type:     'config_change',
      severity: 'medium',
      details:  { changed_attribute: 'device_type', from: baseline.device_type, to: asset.deviceType },
    })
  }

  // ── Network-device firmware / model change (SNMP sysDescr) ─────
  const baseSnmp = baseline.snmp_sysdescr ?? null
  const curSnmp  = extractSnmpDescr(osInfo)
  if (baseSnmp && curSnmp && baseSnmp !== curSnmp) {
    drifts.push({
      type:     'config_change',
      severity: 'medium',
      details:  { changed_attribute: 'firmware', from: baseSnmp.slice(0, 200), to: curSnmp.slice(0, 200) },
    })
  }

  return drifts
}

// ── Deduplication key ─────────────────────────────────────────────
// Used to build the WHERE clause that checks for a recent duplicate.
type DedupFilter =
  | { kind: 'port';   eventType: EventType; port: number }
  | { kind: 'config'; attribute: string }
  | { kind: 'pkg';    eventType: EventType; pkg: string }
  | { kind: 'simple'; eventType: EventType }

function dedupFilter(drift: DriftEvent): DedupFilter {
  if (drift.type === 'port_opened' || drift.type === 'port_closed') {
    return { kind: 'port', eventType: drift.type, port: Number(drift.details.port) }
  }
  if (drift.type === 'config_change') {
    return { kind: 'config', attribute: String(drift.details.changed_attribute) }
  }
  if (drift.type === 'new_package' || drift.type === 'removed_package') {
    return { kind: 'pkg', eventType: drift.type, pkg: String(drift.details.package) }
  }
  return { kind: 'simple', eventType: drift.type }
}

// Stable identity of a drift finding on an asset, so the same condition maps
// to one alert. Works for a candidate drift and a stored event alike.
function driftKey(assetId: string, type: EventType, details: Record<string, unknown>): string {
  const f = dedupFilter({ type, severity: 'low', details })
  if (f.kind === 'port')   return `${assetId}|${type}::port:${f.port}` // d1-lint-ok: a key separator, not a cast
  if (f.kind === 'config') return `${assetId}|${type}::attr:${f.attribute}` // d1-lint-ok: a key separator, not a cast
  if (f.kind === 'pkg')    return `${assetId}|${type}::pkg:${f.pkg}` // d1-lint-ok: a key separator, not a cast
  // OS and each package version change are separate conditions
  return `${assetId}|${type}::${String(details.package ?? 'os')}`
}

// Types the audit owns. port_closed, version_upgrade and the package types are no longer
// raised, but stay listed so alerts raised before are auto-resolved by the next audit.
const DRIFT_TYPES: EventType[] = [
  'port_opened', 'port_closed', 'version_downgrade', 'version_upgrade',
  'config_change', 'new_package', 'removed_package',
]

// An alert auto-resolved this recently is reopened when its condition returns, rather
// than raising a new one, so a condition that flaps between scans stays one alert.
const REOPEN_WITHIN_DAYS = 14
// A change closed as a false positive stays quiet this long; if it is still there after, it alerts again.
export const FALSE_POSITIVE_DAYS = 180

// ── Audit decisions (pure) ────────────────────────────────────────
/** Not observed for DRIFT_UNSEEN_DAYS (never observed: counted from when it was created). */
export function isUnseen(observed: Date | null, createdAt: Date | string | null | undefined, now: Date): boolean {
  const since = observed ?? (createdAt ? new Date(createdAt) : null)
  return !!since && now.getTime() - since.getTime() >= DRIFT_UNSEEN_DAYS * 86_400_000
}

/** When the device was last seen in a way that says something about this alert. A port alert
 *  only by an active scan (ports_seen_at): a passive upload also moves last_scanned but sees no
 *  ports, so it must not refresh or reopen one; a port the agent reported, by its inventory.
 *  Anything else by any scan or the agent's inventory. */
export function sightingFor(
  type: string,
  asset: { lastScanned?: Date | string | null; inventoryCollectedAt?: Date | string | null; portsSeenAt?: Date | string | null },
  details?: Record<string, unknown>,
): Date | null {
  if ((type === 'port_opened' || type === 'port_closed') && details?.['source'] === 'agent') {
    const t = asset.inventoryCollectedAt ? new Date(asset.inventoryCollectedAt) : null
    return t && !Number.isNaN(t.getTime()) ? t : null
  }
  if (type === 'port_opened' || type === 'port_closed') {
    const t = asset.portsSeenAt ? new Date(asset.portsSeenAt) : null
    return t && !Number.isNaN(t.getTime()) ? t : null
  }
  return lastObservedAt(asset)
}

/** What the audit does with an open alert whose condition is still present. Re-checking
 *  stored data is not a sighting: occurrences and last_seen only move when a scan or the
 *  agent observed the device after the alert was last seen ('bump'); otherwise only a
 *  changed severity or detail is written ('update'), or nothing. */
export function openAlertAction(observed: Date | null, lastSeen: Date | string, changed: boolean): 'bump' | 'update' | 'none' {
  if (observed && observed.getTime() > new Date(lastSeen).getTime()) return 'bump'
  return changed ? 'update' : 'none'
}

/** A recently auto-resolved alert is reopened only when the device was observed after it
 *  was resolved: the same stored data must not resolve and reopen it on alternate audits. */
export function shouldReopen(observed: Date | null, resolvedAt: Date | string | null): boolean {
  return !!observed && !!resolvedAt && observed.getTime() > new Date(resolvedAt).getTime()
}

/** A change the drift history records without an alert. */
export interface RecordedChange { field: string; from: string | null; to: string | null }

/** Baseline moves that are not drift: an OS upgrade, a real name replacing a generic one, the agent's
 *  ports and administrators learned from its first inventory, an administrator removed, and attributes
 *  captured under an older detection rule. Returns the jsonb patch (or null), the attributes refreshed
 *  because their rule changed, and the changes to record in the drift history (learning is not a
 *  change, nor is a rule change). Pure. */
export function baselineMoves(baseline: AssetBaseline, asset: typeof assets.$inferSelect, osUpgradeTo: string | null):
    { patch: Partial<AssetBaseline> | null; ruleRefreshed: string[]; recorded: RecordedChange[] } {
  const patch: Partial<AssetBaseline> = {}
  const recorded: RecordedChange[] = []
  if (osUpgradeTo) {
    patch.os_version = osUpgradeTo
    recorded.push({ field: 'os_version', from: baseline.os_version ?? null, to: osUpgradeTo })
  }
  if (baseline.hostname && asset.hostname && baseline.hostname !== asset.hostname
      && isGenericHostname(baseline.hostname) && !isGenericHostname(asset.hostname)) {
    patch.hostname = asset.hostname
    recorded.push({ field: 'hostname', from: baseline.hostname, to: asset.hostname })
  }
  // The agent: learned first (no alert on the day this arrives), then followed down when one goes
  const agentPorts = agentListeningPorts(asset.endpointInventory)
  if (agentPorts && !baseline.agent_ports) patch.agent_ports = agentPorts
  else if (agentPorts && baseline.agent_ports) {
    // ports that do not alert (an app's random port) follow the computer: new ones recorded, gone ones
    // dropped, so the baseline does not grow with every restart; alerting ones stay until accepted
    const known = new Set(baseline.agent_ports)
    const opened = agentPorts.filter((p) => !known.has(p) && !agentPortAlerts(p))
    const next = [...new Set([...baseline.agent_ports.filter((p) => agentPortAlerts(p) || agentPorts.includes(p)), ...opened])].sort((a, b) => a - b)
    if (next.join(',') !== baseline.agent_ports.join(',')) patch.agent_ports = next
    if (opened.length) recorded.push({ field: 'agent_port', from: null, to: opened.join(', ') })
  }
  const admins = localAdminsOf(asset.endpointInventory)
  if (admins?.names) {
    if (!baseline.local_admins) patch.local_admins = admins.names
    else {
      const removed = baseline.local_admins.filter((n) => !admins.names!.includes(n))
      if (removed.length) {
        patch.local_admins = baseline.local_admins.filter((n) => admins.names!.includes(n))
        recorded.push({ field: 'local_admins', from: removed.join(', '), to: null })
      }
    }
  }
  if (admins?.count != null) {
    if (baseline.local_admin_count == null) patch.local_admin_count = admins.count
    else if (admins.count < baseline.local_admin_count) {
      patch.local_admin_count = admins.count
      if (!admins.names) recorded.push({ field: 'local_admins', from: String(baseline.local_admin_count), to: String(admins.count) })
    }
  }
  const ruleRefreshed = outdatedRuleAttributes(baseline)
  if (ruleRefreshed.length) {
    if (ruleRefreshed.includes('internet_facing')) patch.is_internet_facing = asset.isInternetFacing
    patch.rule_versions = { ...(baseline.rule_versions ?? {}), ...Object.fromEntries(ruleRefreshed.map(a => [a, RULE_VERSIONS[a]!])) }
  }
  return { patch: Object.keys(patch).length ? patch : null, ruleRefreshed, recorded }
}

/** Who saw a change: the agent for its own facts, else whichever looked last. */
export function changeSource(field: string, asset: { lastScanned?: Date | string | null; inventoryCollectedAt?: Date | string | null }): string {
  if (field === 'agent_port' || field === 'local_admins' || field === 'software') return 'agent'
  // an inventory upload also moves last_scanned (to the server's time), so within the hour is the agent
  const inv = asset.inventoryCollectedAt ? new Date(asset.inventoryCollectedAt).getTime() : -Infinity
  const scan = asset.lastScanned ? new Date(asset.lastScanned).getTime() : -Infinity
  return inv > -Infinity && inv >= scan - 3_600_000 ? 'agent' : 'scan'
}

// The drift alert an attribute refreshed by a rule change belongs to.
const RULE_ATTRIBUTE_KEY: Record<string, { type: EventType; details: Record<string, unknown> }> = {
  internet_facing: { type: 'config_change', details: { changed_attribute: 'internet_facing' } },
}

// ── Main audit runner ─────────────────────────────────────────────
// Called by the 6-hourly cron, after each scan and inventory, and by POST /scans/drift-audit.
// Optional tenantId scopes the audit to a single tenant.
//
// One alert per condition. A condition still present keeps its open alert; occurrences and
// last_seen move only when the device was observed again since (openAlertAction). An open
// drift alert whose condition is gone (port closed again, hostname reverted) is
// auto-resolved; one on a Discovered device not observed for DRIFT_UNSEEN_DAYS is closed
// unreviewed (UNSEEN_NOTE). A condition an analyst marked false positive stays quiet.
// All reads are bulk prefetches and all writes go through db.batch, so the
// subrequest count stays constant regardless of asset count.
export async function runDriftAudit(db: DB, tenantId?: string | null, assetIds?: string[]): Promise<number> {
  if (assetIds && assetIds.length === 0) return 0
  const assetRows = await db.select().from(assets).where(and(
    isNotNull(assets.baselineState),
    tenantId ? eq(assets.tenantId, tenantId) : undefined,
    assetIds ? inJson(assets.assetId, assetIds) : undefined,
  ))
  if (assetRows.length === 0) return 0
  const now = new Date()
  const ids = assetRows.map(a => a.assetId)

  // 1) Prefetch, in ONE query each: the MACs agents reported for these machines, and
  //    the drift alerts that still matter for these assets: open ones (to update or
  //    auto-resolve), false positives (to keep suppressed) and recently auto-resolved
  //    ones (to reopen if their condition returns).
  const [macRows, existing, exposureRows] = await Promise.all([
    db.select({ assetId: assetIdentifiers.assetId, value: assetIdentifiers.value })
      .from(assetIdentifiers)
      .where(and(inJson(assetIdentifiers.assetId, ids), eq(assetIdentifiers.kind, 'mac'))),
    db.select({ eventId: events.eventId, assetId: events.assetId, eventType: events.eventType, details: events.details,
                status: events.status, severity: events.severity, lastSeen: events.lastSeen, resolvedAt: events.resolvedAt })
      .from(events)
      .where(and(
        inJson(events.assetId, ids),
        inJson(events.eventType, DRIFT_TYPES),
        // a false positive keeps the change quiet for FALSE_POSITIVE_DAYS, then it may alert again
        sql`(${events.status} IN ('open', 'in_progress')
          OR (${events.status} = 'false_positive'
              AND COALESCE(${events.resolvedAt}, ${events.updatedAt}) > ${isoShift(`-${FALSE_POSITIVE_DAYS} days`)})
          OR (${events.status} = 'resolved' AND ${csLike(events.resolutionNote, 'Auto-resolved%')}
              AND ${events.resolvedAt} > ${isoShift(`-${REOPEN_WITHIN_DAYS} days`)}))`,
      )),
    // Ports with an exposure alert (lib/exposureRules.ts): a new port there says nothing more.
    db.select({ assetId: events.assetId, details: events.details }).from(events)
      .where(and(inJson(events.assetId, ids), eq(events.eventType, 'exposure'),
        inJson(events.status, ['open', 'in_progress', 'accepted_risk', 'false_positive']))),
  ])
  const exposedPorts = new Set(exposureRows.map((r) => `${r.assetId}:${(r.details as { port?: number } | null)?.port}`))
  const agentMacs = new Map<string, Set<string>>()
  for (const r of macRows) {
    const mac = normalizeMac(r.value)
    if (!mac) continue
    if (!agentMacs.has(r.assetId)) agentMacs.set(r.assetId, new Set())
    agentMacs.get(r.assetId)!.add(mac)
  }

  // 2) Detect all drifts in memory (detectDrift is pure). Baseline moves that are not
  //    drift are written instead of alerting; a scan that saw no open port freezes port
  //    alerts; a device not observed for DRIFT_UNSEEN_DAYS raises nothing.
  const candidates: { assetId: string; type: EventType; severity: DriftEvent['severity']; details: Record<string, unknown> }[] = []
  // Every write is set-based (services/eventWrites.ts): one statement per few hundred rows, not one per alert, so a 1,000 asset audit
  // stays under D1's 1000 queries per invocation. Collected here, run in db.batch chunks at the end.
  const patches = new Map<string, { keys: string[]; rows: Record<string, unknown>[] }>()   // baseline patches by key set
  const created: NewEvent[] = []
  const refreshed: EventRefresh[] = []
  const history: (typeof assetDrift.$inferInsert)[] = []   // the drift history (asset_drift), written last
  const historyOf = (assetId: string, type: EventType, details: Record<string, unknown>, outcome: string, eventId: string) => {
    const a = assetById.get(assetId)
    const field = driftField(type, details)
    const v = driftValues(type, details)
    history.push({ assetId, tenantId: a?.tenantId ?? null, field, fromValue: v.from, toValue: v.to,
      source: a ? changeSource(field, a) : 'scan', outcome, eventId, at: now })
  }
  const frozenPorts = new Set<string>()
  const unseenAssets = new Set<string>()
  const ruleRefreshedKeys = new Set<string>()
  const assetById = new Map<string, (typeof assetRows)[number]>()
  for (const asset of assetRows) {
    if (!asset.baselineState) continue
    const baseline = asset.baselineState as AssetBaseline
    const observed = lastObservedAt(asset)
    assetById.set(asset.assetId, asset)
    const drifts = detectDrift(baseline, asset, { agentMacs: agentMacs.get(asset.assetId) })
    const upgrade = drifts.find(d => d.type === 'version_upgrade' && d.details.changed_attribute === 'os_version')
    const { patch, ruleRefreshed, recorded } = baselineMoves(baseline, asset, upgrade ? String(upgrade.details.to) : null)
    for (const r of recorded) {
      history.push({ assetId: asset.assetId, tenantId: asset.tenantId, field: r.field, fromValue: r.from, toValue: r.to,
        source: changeSource(r.field, asset), outcome: 'recorded', at: now })
    }
    if (patch) {
      const keys = Object.keys(patch).filter((k) => (patch as Record<string, unknown>)[k] !== undefined).sort()
      const sig = keys.join('\u0000')
      const g = patches.get(sig) ?? { keys, rows: [] }
      g.rows.push({ id: asset.assetId, ...Object.fromEntries(keys.map((k, i) => [`p${i}`, JSON.stringify((patch as Record<string, unknown>)[k])])) })
      patches.set(sig, g)
    }
    for (const attr of ruleRefreshed) {
      const k = RULE_ATTRIBUTE_KEY[attr]
      if (k) ruleRefreshedKeys.add(driftKey(asset.assetId, k.type, k.details))
    }
    // My Assets are the devices someone said matter: an alert on one stays open while it is
    // away (it only stops counting); Discovered devices that went quiet are closed unreviewed.
    if (!asset.inMyAssets && isUnseen(observed, asset.createdAt, now)) { unseenAssets.add(asset.assetId); continue }
    if (portsUnreliable(baseline, asset.osInfo as Record<string, unknown> | null)) frozenPorts.add(asset.assetId)
    for (const d of drifts) {
      if (d === upgrade) continue
      if (d.type === 'port_opened' && exposedPorts.has(`${asset.assetId}:${d.details.port}`)) continue
      candidates.push({ assetId: asset.assetId, type: d.type, severity: d.severity, details: d.details })
    }
  }

  type Known = { id: string; assetId: string; type: EventType; status: string; severity: string; details: unknown; lastSeen: Date }
  const openByKey  = new Map<string, Known>()
  const recentlyResolved = new Map<string, { id: string; resolvedAt: Date | null }>()
  const suppressed = new Set<string>()
  const duplicates: string[] = []   // e.g. two copies after merging duplicate assets
  for (const e of existing) {
    const key = driftKey(e.assetId, e.eventType, (e.details ?? {}) as Record<string, unknown>)
    if (e.status === 'false_positive') suppressed.add(key)
    else if (e.status === 'resolved') recentlyResolved.set(key, { id: e.eventId, resolvedAt: e.resolvedAt })
    else if (openByKey.has(key)) duplicates.push(e.eventId)
    else openByKey.set(key, { id: e.eventId, assetId: e.assetId, type: e.eventType, status: e.status,
                              severity: e.severity, details: e.details, lastSeen: e.lastSeen })
  }

  // 3) Decide per candidate: refresh its open alert, reopen a recent one, skip, or insert new.
  const currentKeys = new Set<string>()
  let driftCount = 0
  for (const c of candidates) {
    const key = driftKey(c.assetId, c.type, c.details)
    if (currentKeys.has(key)) continue   // same condition twice in this run
    currentKeys.add(key)
    if (suppressed.has(key)) continue
    const row = assetById.get(c.assetId)
    const observed = row ? sightingFor(c.type, row, c.details) : null

    const open = openByKey.get(key)
    if (open) {
      const changed = open.severity !== c.severity || JSON.stringify(open.details) !== JSON.stringify(c.details)
      const action = openAlertAction(observed, open.lastSeen, changed)
      if (action === 'bump') refreshed.push({ eventId: open.id, severity: c.severity, details: c.details, lastSeen: observed!, bump: true })
      else if (action === 'update') refreshed.push({ eventId: open.id, severity: c.severity, details: c.details })
      continue
    }
    const recent = recentlyResolved.get(key)
    if (recent) {
      if (shouldReopen(observed, recent.resolvedAt)) {
        refreshed.push({ eventId: recent.id, severity: c.severity, details: c.details, lastSeen: observed!, bump: true,
          reopen: { note: 'Reopened: the change was detected again' } })
        historyOf(c.assetId, c.type, c.details, 'alerted', recent.id)
      }
      continue   // not observed since it was resolved: the same data must not reopen it
    }

    const eventId = crypto.randomUUID()
    created.push({ eventId, assetId: c.assetId, eventType: c.type, severity: c.severity, details: c.details, firstSeen: now, lastSeen: observed ?? now })
    historyOf(c.assetId, c.type, c.details, 'alerted', eventId)
    driftCount++
  }

  // 4) Collapse duplicates, close alerts on devices not seen for DRIFT_UNSEEN_DAYS (open
  //    ones only: someone working on an alert keeps it), and auto-resolve alerts whose
  //    condition is gone, saying when a rule change rather than the device made it go.
  const unseen: string[] = [], ruleChanged: string[] = [], gone: string[] = []
  for (const [key, e] of openByKey) {
    if (unseenAssets.has(e.assetId)) {
      if (e.status === 'open') unseen.push(e.id)
      continue
    }
    if (currentKeys.has(key)) continue
    if (frozenPorts.has(e.assetId) && frozenOnUnreliablePorts(e.type)) continue   // left as it is
    if (ruleRefreshedKeys.has(key)) ruleChanged.push(e.id)
    else {
      gone.push(e.id)
      historyOf(e.assetId, e.type, (e.details ?? {}) as Record<string, unknown>, 'reverted', e.id)   // it changed back
    }
  }
  const closes: [string[], string][] = [
    [unseen, UNSEEN_NOTE],
    [ruleChanged, RULE_CHANGE_NOTE],
    [gone, 'Auto-resolved: condition no longer detected by drift audit'],
  ]
  const closeStmts = [
    ...resolveEvents(db, duplicates, 'Merged into an identical open alert on the same asset', now),
    ...closes.flatMap(([closeIds, note]) => resolveEvents(db, closeIds, note, now)),
  ]

  // the drift history, after the alerts it points at
  const stamp = now.toISOString()
  const historyStmts = jsonChunks(history.map((h) => ({
    assetId: h.assetId, tenantId: h.tenantId ?? null, field: h.field, fromValue: h.fromValue ?? null, toValue: h.toValue ?? null,
    source: h.source, outcome: h.outcome, eventId: h.eventId ?? null,
  }))).map((chunk) => rawStatement(db, sql`
    INSERT INTO asset_drift (asset_id, tenant_id, field, from_value, to_value, source, outcome, event_id, at)
    SELECT ${jx('assetId')}, ${jx('tenantId')}, ${jx('field')}, ${jx('fromValue')}, ${jx('toValue')}, ${jx('source')}, ${jx('outcome')}, ${jx('eventId')}, ${stamp}
    FROM json_each(${chunk}) j`))

  // baseline patches, one UPDATE per set of keys and chunk of assets: the keys of the patch replace the same keys (jsonMerge's rule)
  const patchStmts = [...patches.values()].flatMap(({ keys, rows }) => {
    if (keys.some((k) => !/^[A-Za-z0-9_ .-]+$/.test(k))) throw new Error('drift: unsupported baseline key')
    const set = sql.join(keys.map((k, i) => sql`${sql.raw(`'$."${k}"'`)}, json(j.p${sql.raw(String(i))})`), sql`, `)
    const fields = sql.join(keys.map((_, i) => sql`${jx(`p${i}`)} AS p${sql.raw(String(i))}`), sql`, `)
    return jsonChunks(rows).map((chunk) => rawStatement(db, sql`
      WITH j AS MATERIALIZED (SELECT ${jx('id')} AS id, ${fields} FROM json_each(${chunk}) j)
      UPDATE assets SET baseline_state = json_set(COALESCE(baseline_state, '{}'), ${set}), updated_at = ${stamp}
      FROM j
      WHERE assets.asset_id = j.id`))
  })

  await runStatements(db, [
    ...patchStmts,
    ...insertEvents(db, created),
    ...refreshEvents(db, refreshed, now),
    ...closeStmts,
    ...historyStmts,
  ])
  return driftCount
}
