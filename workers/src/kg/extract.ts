/**
 * kg/extract.ts — turns one source row into graph nodes and edges. Pure functions.
 *
 * Each extractor reads only the fields named here, so a column added to a table later stays
 * out of the graph until someone adds it. Never read here: password hashes, TOTP secrets,
 * agent key hashes, enrolment tokens, raw scan output, audit logs. A row with no tenant
 * produces nothing, because a NULL tenant in kg_nodes means knowledge shared with everyone.
 */
import { containsSecret } from './redact'
import { LEVEL_LABEL, importanceLevel } from '../lib/importance'
import { priorityFacts, priorityLine } from './priorityFacts'
import { techniqueIds, techniquesFor } from '../lib/attack'
import { exposureAttackOf } from '../lib/exposureAttack'

export type Visibility = 'company' | 'all_staff' | 'platform'
export type RoleGroup = 'all' | 'analyst'

export interface KgNode {
  key: string
  tenantId: string | null
  visibility: Visibility
  roleGroup: RoleGroup
  type: string
  title: string
  body: string
  props: Record<string, unknown>
  sourceRef?: string
}
export interface KgEdge { from: string; to: string; relation: string; tenantId: string | null }
export interface GraphDelta { nodes: KgNode[]; edges: KgEdge[] }
export type Row = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any

const EMPTY: GraphDelta = { nodes: [], edges: [] }

/** Replaces a lone surrogate (half an emoji) with U+FFFD: Postgres rejects it in text and jsonb. */
export const wellFormed = (s: string): string =>
  s.replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, '\ufffd')

export const clip = (v: unknown, max = 200): string => {
  if (v == null) return ''
  const s = wellFormed(String(v).replace(/\s+/g, ' ').trim())
  // A secret is checked in the whole field, before the cut: a value cut mid-way no longer matches
  // a pattern. Kept whole, the text still matches, so safeDelta blocks the node and nothing is stored.
  if (containsSecret(s)) return s
  if (s.length <= max) return s
  // Cut between characters, never inside an astral pair.
  const cut = /[\ud800-\udbff]/.test(s[max - 1] ?? '') ? max - 1 : max
  return `${s.slice(0, cut)}...`
}
const iso = (v: unknown): string | null => (v == null ? null : new Date(v as string).toISOString())

function node(tenantId: string, key: string, type: string, title: string, body: string, props: Record<string, unknown>, roleGroup: RoleGroup = 'analyst'): KgNode {
  return { key, tenantId, visibility: 'company', roleGroup, type, title: clip(title, 300) || key, body, props }
}

/** Drops anything that contains a secret. Returns the delta and how many nodes were blocked. */
export function safeDelta(d: GraphDelta): GraphDelta & { blocked: number } {
  const nodes = d.nodes.filter(n => !containsSecret(`${n.title}\n${n.body}\n${JSON.stringify(n.props)}`))
  const kept = new Set(nodes.map(n => n.key))
  const dropped = new Set(d.nodes.filter(n => !kept.has(n.key)).map(n => n.key))
  return {
    nodes,
    edges: d.edges.filter(e => !dropped.has(e.from) && !dropped.has(e.to)),
    blocked: dropped.size,
  }
}

const label = (r: Row) => r.hostname || r.ip_address || 'unknown device'

function servicesOf(osInfo: unknown): Array<{ port: number; service: string; product: string }> {
  const list = ((osInfo ?? {}) as Row).services
  if (!Array.isArray(list)) return []
  return list.slice(0, 40).map((s: Row) => ({
    port: Number(s?.port), service: clip(s?.service, 40), product: clip(`${s?.product ?? ''} ${s?.version ?? ''}`, 80),
  })).filter(s => Number.isFinite(s.port))
}

function osName(r: Row): string {
  const inv = (r.inv_os ?? {}) as Row
  if (inv.name) return clip(`${inv.name} ${inv.display_version ?? inv.version ?? ''}`, 100)
  const o = (r.os_info ?? {}) as Row
  return clip(`${o.name ?? o.os_name ?? ''} ${o.os_version ?? o.version ?? ''}`, 100)
}

const LIFECYCLE_OUT = ['retired', 'lost', 'disposed']

/** Where the device plugs in (assets.network_location, lib/networkTopology.ts), or ''. */
function placeOf(loc: unknown): string {
  const l = (loc ?? {}) as Row
  if (!l.switch && l.vlan == null) return ''
  return `Connected to${l.switch ? ` switch ${clip(l.switch, 60)}` : ''}${l.port ? ` port ${clip(l.port, 30)}` : ''}${l.vlan != null ? `${l.switch ? ',' : ''} VLAN ${clip(l.vlan, 10)}` : ''}.`
}

export function extractAsset(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const services = servicesOf(r.os_info)
  // archived, as the asset lists count it (lib/assetLifecycle.ts isArchived): not seen since it was archived
  const seen = Math.max(...[r.last_scanned, r.inventory_collected_at].map((v) => (v ? new Date(v).getTime() : -Infinity)))
  const archived = Boolean(r.archived_at) && seen <= new Date(r.archived_at).getTime()
  const inService = !LIFECYCLE_OUT.includes(r.lifecycle ?? 'in_use') && !archived
  const tags = Array.isArray(r.tags) ? (r.tags as unknown[]).filter(scalar).slice(0, 10).map(t => clip(t, 40)) : []
  const internetFacing = r.internet_facing_override ?? r.is_internet_facing ?? false
  const os = osName(r)
  const body = [
    `Device ${label(r)}, ${r.ip_address ? `IP ${r.ip_address}` : 'no IP address recorded'}, type ${r.device_type}.`,
    r.mac_address ? `MAC ${r.mac_address}.` : '',
    os ? `Operating system: ${os}.` : 'Operating system unknown.',
    // Importance, the on-screen name of criticality (the number stays in the KG facts for its rules)
    `Importance: ${LEVEL_LABEL[importanceLevel(r.criticality_score)]}.`,
    // computers: the security baseline (checks aligned with BNM RMiT, settings from CIS); phones: their own four checks
    r.security_baseline_percent != null
      ? `Security baseline (aligned with BNM RMiT): ${Number(r.security_baseline_percent)}% of checks passed (target ${r.security_baseline_target ?? 95}%).`
      : r.device_type === 'mobile' && r.posture_score != null ? `Phone security checks score ${r.posture_score} out of 100.`
        : 'Security settings not assessed.',
    internetFacing ? 'Internet-facing.' : 'Not internet-facing.',
    r.in_my_assets ? 'Tracked in My Assets.' : 'Not in My Assets.',
    r.owner ? `Owner: ${clip(r.owner, 100)}.` : '',
    r.hardware_vendor ? `Vendor: ${clip(r.hardware_vendor, 100)}.` : '',
    r.serial_number ? `Serial ${clip(r.serial_number, 60)}.` : '',
    r.model ? `Model ${clip(r.model, 80)}.` : '',
    r.asset_tag ? `Asset tag ${clip(r.asset_tag, 40)}.` : '',
    r.location ? `Location: ${clip(r.location, 100)}.` : '',
    r.department ? `Department: ${clip(r.department, 80)}.` : '',
    tags.length ? `Tags: ${tags.join(', ')}.` : '',
    r.lifecycle ? `Lifecycle: ${String(r.lifecycle).replace(/_/g, ' ')}.` : '',
    archived ? 'Archived (not counted as an active asset).' : '',
    placeOf(r.network_location),
    `Last observed by: ${r.source}.`,
    r.last_scanned ? `Last scanned ${iso(r.last_scanned)}.` : 'Never scanned.',
    services.length ? `Open ports: ${services.map(s => `${s.port}${s.service ? ` (${s.service}${s.product ? `, ${s.product}` : ''})` : ''}`).join('; ')}.` : 'No open ports recorded.',
  ].filter(Boolean).join(' ')
  return {
    nodes: [node(r.tenant_id, `asset:${r.asset_id}`, 'asset', label(r), body, {
      assetId: r.asset_id, hostname: r.hostname ?? null, ip: r.ip_address, deviceType: r.device_type,
      os: os || null, criticality: r.criticality_score, postureScore: r.posture_score ?? null,
      internetFacing: Boolean(internetFacing), inMyAssets: Boolean(r.in_my_assets),
      ports: services.map(s => s.port), lastScanned: iso(r.last_scanned), inService,
      inventoryCollectedAt: iso(r.inventory_collected_at),
      observedAt: Number.isFinite(seen) ? new Date(seen).toISOString() : null, source: r.source ?? null,
    })],
    edges: [],
  }
}

export function extractAddress(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `address:${r.address_id}`, current = r.ended_at == null
  return {
    nodes: [node(r.tenant_id, key, 'address', `${r.ip_address}`, `Address ${r.ip_address}${r.mac_address ? `, MAC ${r.mac_address}` : ''}, ${current ? 'current' : 'no longer in use'}.`, {
      ip: r.ip_address, current, firstSeen: iso(r.first_seen), lastSeen: iso(r.last_seen),
    })],
    edges: [{ from: key, to: `asset:${r.asset_id}`, relation: 'ADDRESS_OF', tenantId: r.tenant_id }],
  }
}

export function extractSoftware(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `software:${r.software_id}`
  return {
    nodes: [node(r.tenant_id, key, 'software', `${clip(r.name, 120)} ${clip(r.version, 40)}`.trim(),
      `Installed program ${clip(r.name, 120)}, version ${clip(r.version, 40) || 'unknown'}${r.publisher ? `, from ${clip(r.publisher, 100)}` : ''}, on ${label(r)}.`, {
        name: r.name, version: r.version ?? null, assetKey: `asset:${r.asset_id}`,
      })],
    edges: [{ from: key, to: `asset:${r.asset_id}`, relation: 'INSTALLED_ON', tenantId: r.tenant_id }],
  }
}

export function extractIdentifier(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `identifier:${r.identifier_id}`
  return {
    nodes: [node(r.tenant_id, key, 'identifier', `${r.kind} ${r.value}`, `Machine identifier of kind ${r.kind}: ${r.value}.`, { kind: r.kind, value: r.value })],
    edges: [{ from: key, to: `asset:${r.asset_id}`, relation: 'IDENTIFIES', tenantId: r.tenant_id }],
  }
}

export function extractRelationship(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `relationship:${r.relationship_id}`
  // Both ends must belong to this company: a label from another company's device must not enter its node.
  if (r.target_tenant_id !== undefined && r.target_tenant_id !== r.tenant_id) return EMPTY
  const src = r.source_label || 'unknown device', dst = r.target_label || 'unknown device'
  return {
    nodes: [node(r.tenant_id, key, 'relationship', `${src} ${r.relationship_type} ${dst}`,
      `${src} ${String(r.relationship_type).replace(/_/g, ' ')} ${dst}${r.confidence != null ? ` (confidence ${r.confidence})` : ''}.`, { relationshipType: r.relationship_type })],
    edges: [
      { from: key, to: `asset:${r.source_asset_id}`, relation: 'FROM_ASSET', tenantId: r.tenant_id },
      { from: key, to: `asset:${r.target_asset_id}`, relation: 'TO_ASSET', tenantId: r.tenant_id },
    ],
  }
}

export function extractSbom(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `sbom:${r.sbom_id}`
  return {
    nodes: [node(r.tenant_id, key, 'sbom', `SBOM of ${label(r)}`, `Software bill of materials of ${label(r)}, format ${r.format}, made by ${r.tool_used} on ${iso(r.generated_at)}. This device is checked for CVEs.`, {
      assetKey: `asset:${r.asset_id}`, generatedAt: iso(r.generated_at), observedAt: iso(r.generated_at), source: 'sboms',
    })],
    edges: [{ from: key, to: `asset:${r.asset_id}`, relation: 'SBOM_OF', tenantId: r.tenant_id }],
  }
}

export function extractDependency(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `dependency:${r.dependency_id}`
  // The source query supplies only a same-asset SBOM. Keep the check here too, for callers
  // using the pure extractor directly: an unrelated SBOM must never become membership proof.
  const sbom = r.sbom_id && (r.sbom_asset_id === undefined || r.sbom_asset_id === r.asset_id) ? `sbom:${r.sbom_id}` : null
  const licenses = Array.isArray(r.licenses) ? r.licenses.filter((v: unknown) => typeof v === 'string').slice(0, 10).map((v: string) => clip(v, 100)) : []
  return {
    nodes: [node(r.tenant_id, key, 'dependency', `${clip(r.name, 120)} ${clip(r.version, 40)}`,
      `Package ${clip(r.name, 120)} version ${clip(r.version, 40)}${r.package_manager ? ` (${clip(r.package_manager, 30)})` : ''} on ${label(r)}.`, {
        name: r.name, version: r.version, assetKey: `asset:${r.asset_id}`, sbomKey: sbom,
        packageManager: r.package_manager ?? null, purl: r.purl ? clip(r.purl, 500) : null, licenses,
        createdAt: iso(r.created_at), observedAt: sbom ? iso(r.sbom_generated_at) : null, source: 'dependencies',
      })],
    edges: [
      { from: key, to: `asset:${r.asset_id}`, relation: 'PACKAGE_ON', tenantId: r.tenant_id },
      ...(sbom ? [{ from: key, to: sbom, relation: 'PACKAGE_IN_SBOM', tenantId: r.tenant_id }] : []),
    ],
  }
}

const OPEN_EVENT = ['open', 'in_progress']
// cve_count ... max_epss: an SBOM package alert (one per vulnerable package, its CVEs inside)
const FACT_KEYS = ['cve_id', 'package_name', 'package_version', 'fix_versions', 'cvss_base_score', 'epss_score', 'kev',
  'cve_count', 'kev_count', 'no_fix_count', 'fix_to', 'max_cvss', 'max_epss',
  'port', 'protocol', 'service', 'match_kind', 'indicator_type', 'indicator_value', 'matched_on', 'kb', 'patch_status',
  'exploited', 'product', 'changed_attribute',
  'from', 'to', 'package', 'old_value', 'new_value', 'description',
  // exposure rules (services/exposure.ts), security baseline (lib/baseline.ts), OS patches (services/windowsPatch.ts, lib/linuxUpdates.ts)
  'rule', 'title', 'fix', 'percent', 'target', 'build', 'latest_build', 'behind_since', 'critical', 'updates', 'packages', 'restart_pending']
// Free text kept longer than the 120 characters of a value
const LONG_FACTS = new Set(['description', 'fix'])
const scalar = (x: unknown) => ['string', 'number', 'boolean'].includes(typeof x)

function eventFacts(details: unknown): string {
  const d = (details ?? {}) as Row
  const parts: string[] = []
  for (const k of FACT_KEYS) {
    const v = d[k]
    if (v === undefined || v === null || v === '') continue
    // Only scalars (and lists of scalars, like fix versions): an object under an allowed key
    // would carry subkeys nobody allowlisted.
    if (typeof v === 'object' && !(Array.isArray(v) && v.every(scalar))) continue
    parts.push(`${k.replace(/_/g, ' ')}: ${clip(Array.isArray(v) ? v.join(', ') : v, LONG_FACTS.has(k) ? 300 : 120)}`)
  }
  // An exposure finding's evidence: its scalar values only (a nested object is never read)
  if (d.evidence && typeof d.evidence === 'object' && !Array.isArray(d.evidence)) {
    const ev = Object.entries(d.evidence as Row).filter(([, v]) => scalar(v)).slice(0, 8).map(([k, v]) => `${clip(k, 30)}=${clip(v, 60)}`)
    if (ev.length) parts.push(`evidence: ${ev.join(', ')}`)
  }
  // A security-baseline alert's failed checks, by their on-screen label
  if (Array.isArray(d.failed_checks)) {
    const checks = (d.failed_checks as Row[]).slice(0, 15).map(c => `${clip(c?.label ?? c?.id, 80)}${c?.found != null && scalar(c.found) ? ` (found ${clip(c.found, 40)})` : ''}`)
    if (checks.length) parts.push(`failed checks: ${checks.join('; ')}`)
  }
  // What the targeted scan of a new device found (services/autoInvestigate.ts)
  const inv = d.investigation as Row | undefined
  if (inv && typeof inv === 'object' && typeof inv.status === 'string') {
    const ports = (Array.isArray(inv.open_ports) ? inv.open_ports as Row[] : []).slice(0, 15)
      .map(p => `${Number(p?.port)}${p?.service ? ` (${clip(p.service, 30)})` : ''}`).filter(x => !x.startsWith('NaN'))
    parts.push(`investigation: ${[clip(inv.status, 20), inv.os ? `OS ${clip(inv.os, 60)}` : '', inv.hostname ? `hostname ${clip(inv.hostname, 60)}` : '',
      ports.length ? `open ports ${ports.join(', ')}` : ''].filter(Boolean).join('; ')}`)
  }
  return parts.join('; ')
}

export function extractEvent(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `event:${r.event_id}`, d = (r.details ?? {}) as Row
  const open = OPEN_EVENT.includes(r.status)
  const isCveId = (v: unknown): v is string => typeof v === 'string' && /^CVE-\d{4}-\d+$/i.test(v)
  // an SBOM package alert names its worst CVEs in top_cves (at most 10, KEV first)
  // a vulnerable-service alert (lib/serviceIdentity.ts) lists them in cves (at most 25); an OS patch alert's cves is a count
  const listed = (Array.isArray(d.top_cves) ? d.top_cves : Array.isArray(d.cves) ? d.cves : []) as Row[]
  const cves = isCveId(d.cve_id) ? [d.cve_id.toUpperCase()]
    : [...new Set(listed.map((c) => c?.id).filter(isCveId).map((id) => id.toUpperCase()))].slice(0, 25)
  const cve = cves[0] ?? null
  const facts = eventFacts(d)
  const prio = priorityFacts(r, open)
  // the public weakness and technique ids (knowledge/dataGaps.ts learns their official pages)
  const cwes = [...new Set((Array.isArray(d.cwe_ids) ? d.cwe_ids : []).filter((c: unknown): c is string => typeof c === 'string' && /^CWE-\d+$/.test(c)))].slice(0, 20)
  const strs = (v: unknown): string[] => (Array.isArray(v) ? v : [v]).filter((x): x is string => typeof x === 'string')
  const techSet = new Set(techniqueIds([...strs(d.attack_techniques), ...strs(d.attack_technique), ...strs(d.technique_id)]))
  for (const i of (Array.isArray(r.indicators) ? r.indicators : []) as Row[]) {
    for (const id of techniquesFor(typeof i.attack_software === 'string' ? i.attack_software : null, techniqueIds(strs(i.attack_techniques)))) techSet.add(id)
  }
  for (const m of exposureAttackOf(String(r.event_type), d, r.internet_facing === true)?.techniques ?? []) techSet.add(m.id)
  const techniques = [...techSet].slice(0, 10)
  const nodes: KgNode[] = [node(r.tenant_id, key, 'event',
    `${r.severity} ${r.event_type}${cve ? ` ${cve}` : ''} on ${label(r)}`,
    `Alert ${r.event_type}, severity ${r.severity}, status ${r.status}, on ${label(r)}${r.ip_address ? ` (${r.ip_address})` : ''}. Raised ${iso(r.timestamp)}, seen ${r.occurrences ?? 1} time(s).${r.composite_risk_score != null ? ` Risk score ${r.composite_risk_score}.` : ''} ${priorityLine(prio)}${cwes.length ? ` Weaknesses: ${cwes.join(', ')}.` : ''}${techniques.length ? ` ATT&CK techniques: ${techniques.join(', ')}.` : ''}${facts ? ` ${facts}.` : ''}`, {
      eventId: r.event_id, eventType: r.event_type, severity: r.severity, status: r.status, open,
      cve, cves, assetKey: `asset:${r.asset_id}`, timestamp: iso(r.timestamp),
      observedAt: iso(r.last_seen ?? r.timestamp), updatedAt: iso(r.updated_at), source: 'events',
      ...prio, cwes, techniques,
    })]
  const edges: KgEdge[] = [{ from: key, to: `asset:${r.asset_id}`, relation: 'ALERT_ON', tenantId: r.tenant_id }]
  const entryOf = (id: string) => listed.find((c) => String(c?.id).toUpperCase() === id)
  const cvssOf = (id: string) => (cves.length === 1 && d.cvss_base_score != null ? d.cvss_base_score : entryOf(id)?.cvss)
  for (const id of cves) {
    const cveKey = `cve:${r.tenant_id}:${id}`
    const cvss = cvssOf(id)
    const kev = entryOf(id)?.kev === true
    nodes.push(node(r.tenant_id, cveKey, 'cve', id, `Vulnerability ${id}, found in this company.${cvss != null ? ` CVSS ${cvss}.` : ''}${kev ? ' Known exploited (CISA KEV).' : ''}`, { cve: id }))
    edges.push({ from: key, to: cveKey, relation: 'ABOUT_CVE', tenantId: r.tenant_id })
  }
  for (const i of (Array.isArray(r.indicators) ? r.indicators : []) as Row[]) {
    const iKey = `indicator:${r.tenant_id}:${i.indicator_id}`
    nodes.push(node(r.tenant_id, iKey, 'indicator', `${i.indicator_type} ${clip(i.value, 120)}`,
      `Threat indicator ${clip(i.value, 200)} of type ${i.indicator_type}, from ${clip(i.source, 60)}${i.malware_family ? `, malware family ${clip(i.malware_family, 80)}` : ''}.`, {
        indicatorType: i.indicator_type, value: i.value,
      }))
    edges.push({ from: key, to: iKey, relation: 'MATCHED_INDICATOR', tenantId: r.tenant_id })
  }
  return { nodes, edges }
}

/**
 * The canonical package finding, rather than the alert's abbreviated top-CVE list. A CVE
 * reference alone never establishes that an asset is affected: the finding binds the exact
 * asset, event, package identity and version, and carries fixed/dismissed/current state.
 */
export function extractCveFinding(r: Row): GraphDelta {
  if (!r.tenant_id || !r.finding_id || !r.asset_id || !r.event_id || !r.package_name) return EMPTY
  if (r.event_asset_id !== undefined && r.event_asset_id !== r.asset_id) return EMPTY
  if (r.event_tenant_id !== undefined && r.event_tenant_id !== r.tenant_id) return EMPTY
  const cve = typeof r.cve_id === 'string' ? r.cve_id.toUpperCase() : ''
  if (!/^CVE-\d{4}-\d{4,}$/.test(cve)) return EMPTY
  const key = `finding:${r.finding_id}`, assetKey = `asset:${r.asset_id}`, eventKey = `event:${r.event_id}`
  const cveKey = `cve:${r.tenant_id}:${cve}`
  const fixed = r.fixed_at != null, dismissed = r.dismissed === true
  const active = !fixed && !dismissed && OPEN_EVENT.includes(r.event_status)
  const status = fixed ? 'fixed' : dismissed ? 'dismissed' : active ? 'active' : 'historical'
  const fixVersions = Array.isArray(r.fix_versions) ? r.fix_versions.filter((v: unknown) => typeof v === 'string').slice(0, 20).map((v: string) => clip(v, 100)) : []
  const cwes = Array.isArray(r.cwe_ids) ? r.cwe_ids.filter((v: unknown) => typeof v === 'string' && /^CWE-\d+$/.test(v)).slice(0, 20) : []
  const first = node(r.tenant_id, key, 'finding', `${cve} in ${clip(r.package_name, 120)} ${clip(r.package_version, 60)} on ${label(r)}`,
    [
      `Package vulnerability finding ${cve} for ${clip(r.package_name, 255)} version ${clip(r.package_version, 100) || 'unknown'}${r.package_type ? ` (${clip(r.package_type, 40)})` : ''} on ${label(r)}.`,
      `Finding state: ${status}; linked alert status ${clip(r.event_status, 30) || 'unknown'}.`,
      `Severity ${clip(r.severity, 20)}${r.cvss != null ? `, CVSS ${clip(r.cvss, 10)}` : ''}.`,
      r.last_seen ? `Last observed ${iso(r.last_seen)}.` : 'Observation time unknown.',
      fixed ? `No longer reported at ${iso(r.fixed_at)}.` : '',
      dismissed ? 'Dismissed as not applicable; do not treat this finding as an active affected-package claim.' : '',
      fixVersions.length ? `Recorded fix versions: ${fixVersions.join(', ')}.` : '',
      r.description ? clip(r.description, 500) : '',
    ].filter(Boolean).join(' '), {
      findingId: r.finding_id, assetKey, eventKey, cve, packageName: r.package_name,
      packageVersion: r.package_version ?? '', packageType: r.package_type ?? null,
      active, present: !fixed, dismissed, status, severity: r.severity, cvss: r.cvss ?? null,
      epss: r.epss ?? null, epssCheckedAt: iso(r.epss_checked_at), kev: r.kev === true,
      fixVersions, cweIds: cwes, firstSeen: iso(r.first_seen), lastSeen: iso(r.last_seen),
      fixedAt: iso(r.fixed_at), observedAt: iso(r.last_seen), source: 'cve_findings',
    })
  first.sourceRef = `cve_findings:${r.finding_id}`
  return {
    nodes: [first, node(r.tenant_id, cveKey, 'cve', cve,
      `Vulnerability reference ${cve}. Use the linked finding's asset, package, version and state to assess applicability.`, { cve })],
    edges: [
      { from: key, to: assetKey, relation: 'FINDING_ON', tenantId: r.tenant_id },
      { from: key, to: eventKey, relation: 'FINDING_FOR', tenantId: r.tenant_id },
      { from: key, to: cveKey, relation: 'ABOUT_CVE', tenantId: r.tenant_id },
    ],
  }
}

const ACTIVE_ADVISORY = ['open', 'acknowledged', 'in_progress']

export function extractAdvisory(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `advisory:${r.advisory_id}`, shortId = String(r.advisory_id).slice(0, 8)
  const active = ACTIVE_ADVISORY.includes(r.status)
  // the advisory's alert's priority; the deadline only while the advisory is active
  const prio = priorityFacts(r, active)
  return {
    nodes: [node(r.tenant_id, key, 'advisory', `Advisory ${shortId}: ${clip(r.summary, 120)}`,
      `Advisory ${shortId}, status ${r.status}, for a ${r.severity} ${r.event_type} on ${label(r)}${r.ip_address ? ` (${r.ip_address})` : ''}. Summary: ${clip(r.summary, 600)} Recommended action: ${clip(r.recommended_action, 1200)} ${priorityLine(prio)}`, {
        advisoryId: r.advisory_id, shortId, status: r.status, active,
        severity: r.severity, assetKey: `asset:${r.asset_id}`, createdAt: iso(r.created_at),
        ...prio,
      })],
    edges: [{ from: key, to: `event:${r.event_id}`, relation: 'ADVISES_ON', tenantId: r.tenant_id }],
  }
}

/** A fix check (verification playbook run, Plan A): the tenant's own fix history, so the chat can say what worked. */
const FIX_STATUS: Record<string, string> = {
  running: 'still running', waiting_approval: 'waiting for approval before closing', rejected: 'rejected by a person',
  cancelled: 'cancelled', failed: 'stopped with an error',
}
export function extractFixCheck(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `fix_check:${r.run_id}`, day = (v: unknown) => iso(v)?.slice(0, 10) ?? null
  const what = [r.cve_id, r.port != null ? `port ${r.port}` : null].filter(Boolean).join(', ')
  const ended = r.outcome === 'closed' ? `fixed: the problem was gone and the advisory was closed on ${day(r.completed_at)}`
    : r.outcome === 'still_detected' ? `the problem was still there: the fix didn't work (${day(r.completed_at)})`
      : r.outcome === 'nothing_to_close' ? `nothing was left to close (${day(r.completed_at)})`
        : FIX_STATUS[r.status] ?? r.status
  const body = `Fix check "${r.playbook_name}" on ${label(r)}${r.ip_address ? ` (${r.ip_address})` : ''} for a ${r.severity ?? ''} ${r.event_type ?? 'alert'}`
    + `${what ? ` (${clip(what, 120)})` : ''}, started ${day(r.started_at)}${Number(r.auto_started) === 1 ? ', started automatically after a scan no longer found the problem' : ''}: ${ended}.`
    + `${r.resurfaced_at ? ` The problem came back on ${day(r.resurfaced_at)}: it was found again after the fix.` : ''}`
  return {
    nodes: [node(r.tenant_id, key, 'fix_check', `Fix check: ${clip(r.playbook_name, 60)} on ${clip(label(r), 60)}`, body, {
      runId: r.run_id, playbookId: r.playbook_id, status: r.status, outcome: r.outcome ?? null, autoStarted: Number(r.auto_started) === 1,
      cameBack: !!r.resurfaced_at, startedAt: iso(r.started_at), completedAt: iso(r.completed_at), assetKey: r.asset_id ? `asset:${r.asset_id}` : null,
    })],
    edges: [
      { from: key, to: `advisory:${r.target_id}`, relation: 'CHECKS', tenantId: r.tenant_id },
      ...(r.asset_id ? [{ from: key, to: `asset:${r.asset_id}`, relation: 'ON_ASSET', tenantId: r.tenant_id }] : []),
    ],
  }
}

export function extractTiEvent(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  return {
    nodes: [node(r.tenant_id, `ti_event:${r.ti_event_id}`, 'ti_event', clip(r.title, 200),
      `Threat-intelligence event "${clip(r.title, 200)}", threat level ${r.threat_level}, status ${r.status}.${r.malware_family ? ` Malware family ${clip(r.malware_family, 80)}.` : ''} ${clip(r.description, 800)}`, {
        threatLevel: r.threat_level, status: r.status,
      })],
    edges: [],
  }
}

export function extractAgent(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `agent:${r.agent_id}`
  return {
    nodes: [node(r.tenant_id, key, 'agent', `Agent ${clip(r.name, 100)}`,
      `EagleEye ${r.kind} agent ${clip(r.name, 100)}, status ${r.retired_at ? 'retired' : r.status}, version ${r.version ?? 'unknown'}.${r.gateway_ip ? ` Gateway ${r.gateway_ip}.` : ''}`, {
        agentId: r.agent_id, name: r.name, kind: r.kind, status: r.status, retired: r.retired_at != null, version: r.version ?? null,
      })],
    edges: r.host_asset_id ? [{ from: key, to: `asset:${r.host_asset_id}`, relation: 'RUNS_ON', tenantId: r.tenant_id }] : [],
  }
}

export function extractTopology(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `topology:${r.node_id}`
  const edges: KgEdge[] = []
  if (r.asset_id) edges.push({ from: key, to: `asset:${r.asset_id}`, relation: 'TOPOLOGY_OF', tenantId: r.tenant_id })
  if (r.parent_node_id) edges.push({ from: key, to: `topology:${r.parent_node_id}`, relation: 'CHILD_OF', tenantId: r.tenant_id })
  return {
    nodes: [node(r.tenant_id, key, 'topology', clip(r.label, 100) || `${r.node_type} node`, `Network topology ${r.node_type} ${clip(r.label, 100)}, layer ${r.layer}.`, { nodeType: r.node_type })],
    edges,
  }
}

export function extractLink(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `link:${r.link_id}`
  const edges: KgEdge[] = []
  if (r.a_asset_id) edges.push({ from: key, to: `asset:${r.a_asset_id}`, relation: 'CABLE_END', tenantId: r.tenant_id })
  if (r.b_asset_id) edges.push({ from: key, to: `asset:${r.b_asset_id}`, relation: 'CABLE_END', tenantId: r.tenant_id })
  return {
    nodes: [node(r.tenant_id, key, 'link', `${clip(r.a_name, 80)} to ${clip(r.b_name, 80)}`, `Network cable from ${clip(r.a_name, 80)} port ${clip(r.a_port, 40)} to ${clip(r.b_name, 80)} port ${clip(r.b_port, 40)}.`, {})],
    edges,
  }
}

export function extractScan(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  const key = `scan:${r.scan_id}`
  return {
    nodes: [node(r.tenant_id, key, 'scan', `${r.scan_type} scan ${r.status}${r.subnet ? ` of ${r.subnet}` : ''}`,
      `A ${r.scan_type} scan${r.subnet ? ` of ${r.subnet}` : ''}, status ${r.status}, found ${r.hosts_discovered} host(s), started ${iso(r.started_at)}.${r.failure_reason ? ` Failure reason: ${clip(r.failure_reason, 400)}.` : ''}`, {
        scanType: r.scan_type, status: r.status, agentKey: r.agent_id ? `agent:${r.agent_id}` : null, startedAt: iso(r.started_at),
      })],
    edges: r.agent_id ? [{ from: key, to: `agent:${r.agent_id}`, relation: 'RUN_BY', tenantId: r.tenant_id }] : [],
  }
}

export function extractPosture(r: Row): GraphDelta {
  if (!r.tenant_id) return EMPTY
  return {
    nodes: [node(r.tenant_id, `posture:${r.tenant_id}`, 'posture', 'Security posture',
      `Security posture score ${r.overall_score} out of 100, measured ${iso(r.timestamp)}, across ${r.total_assets} assets, ${r.total_critical_assets} of them critical, with ${r.open_critical_events} open critical alerts.`, {
        score: r.overall_score, totalAssets: r.total_assets, criticalAssets: r.total_critical_assets, openCritical: r.open_critical_events, measuredAt: iso(r.timestamp),
      }, 'all')],
    edges: [],
  }
}
