// Shared alert vocabulary for the Dashboard and Alerts pages: labels, detail
// rendering, status badges and the junior-analyst playbook.
import { Crosshair, Radio, Fingerprint, Bug, MonitorSmartphone } from 'lucide-react'

// Theme tokens (src/index.css), so severity reads correctly in dark and light mode.
export const SEVERITY_COLORS = {
  critical: 'rgb(var(--sev-critical))',
  high:     'rgb(var(--sev-high))',
  medium:   'rgb(var(--sev-medium))',
  low:      'rgb(var(--sev-low))',
}
const SEV_VAR = { critical: 'sev-critical', high: 'sev-high', medium: 'sev-medium', low: 'sev-low' }
/** Severity colour with optional alpha, e.g. sevColor('high', 0.4). */
export const sevColor = (sev, alpha) => {
  const v = SEV_VAR[sev] ?? 'dark-400'
  return alpha == null ? `rgb(var(--${v}))` : `rgb(var(--${v}) / ${alpha})`
}
/** CVSS base score → severity colour (9+ critical, 7+ high, 4+ medium, else low). */
export const cvssColor = (score) => sevColor(score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low')

export const EVENT_TYPE_LABELS = {
  // one alert per vulnerable package, its CVEs inside (workers/src/lib/packageAlerts.ts)
  cve_detected:      'Vulnerable Package',
  cti_match:         'Threat Intel Match',
  // a filter only (workers/src/routes/events.ts): the cti_match alerts an agent saw its computer make (R7)
  cti_sighting:      'Threat Contacted',
  port_opened:       'Port Opened',
  port_closed:       'Port Closed',
  version_downgrade: 'Version Downgrade',
  version_upgrade:   'Version Upgrade',
  config_change:     'Config Change',
  new_package:       'New Package',
  removed_package:   'Removed Package',
  new_device:        'New Device',
  os_patch_missing:  'OS Updates Missing',
  exposure:          'Exposure',
  vulnerable_service: 'Vulnerable Service',
  security_baseline: 'Below Security Baseline',
  retired_active:    'Retired But Active',
}

// The Alerts page's type filter: the types the server raises today, by what they are about.
// What each one is (title of its option): workers/src/services and lib/exposureRules.ts.
export const TYPE_GROUPS = [
  { label: 'Vulnerabilities', types: {
    cve_detected:       'A package from the device\'s SBOM with known CVEs (one alert per package, its CVEs inside)',
    vulnerable_service: 'A service version with known CVEs, from its network banner (devices without an SBOM)',
    os_patch_missing:   'A computer behind on its operating system\'s security updates: Windows against the fixes Microsoft released, Linux against its distribution\'s security channel',
  } },
  { label: 'Threats', types: {
    cti_match:          'Every threat-intel match: the device\'s address or name is listed, it contacted a listed domain or IP, or watched software is installed',
    cti_sighting:       'The device\'s agent saw it look up or connect to a domain or IP threat intel lists',
  } },
  { label: 'Exposure', types: {
    exposure:           'A risky setup a scan saw now: Telnet, a database without a password, RDP from the internet…',
    port_opened:        'A port open that was not in the device\'s baseline',
    security_baseline:  'A computer passing fewer of the 30 security-baseline checks (aligned with BNM RMiT) than the organisation\'s target',
  } },
  { label: 'Changes', types: {
    config_change:      'Hostname, MAC, device type, internet exposure or firmware changed',
    version_downgrade:  'The operating system went back to an older version',
  } },
  { label: 'Devices', types: {
    new_device:         'A device seen for the first time',
    retired_active:     'A device a connected asset register lists as retired, disposed of, lost or stolen, still seen on the network',
  } },
]
// No longer raised (workers/src/services/drift.ts): only older alerts have them, so the filter
// offers them on the closed views.
export const RETIRED_TYPES = ['port_closed', 'version_upgrade', 'new_package', 'removed_package']

const CONFIG_CHANGE_LABELS = {
  hostname:        'Hostname Changed',
  mac_address:     'MAC Address Changed',
  internet_facing: 'Exposure Changed',
  device_type:     'Device Type Changed',
  availability:    'Asset Offline',
  os_version:      'OS Version Changed',
  package_version: 'Package Updated',
  firmware:        'Firmware Changed',
}

// Must match workers/src/lib/exposure.ts RISKY_PORTS
export const RISKY_PORTS = {
  21: 'FTP', 23: 'Telnet', 135: 'MS-RPC', 139: 'NetBIOS', 161: 'SNMP', 445: 'SMB',
  1433: 'MS SQL', 2375: 'Docker API', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
  5900: 'VNC', 6379: 'Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB',
}

export function alertLabel(e) {
  if (e.event_type === 'cti_match' && e.details?.match_kind === 'watchlist') return 'Watched Software Found'
  if (isMaliciousPackage(e)) return e.details?.match_scope === 'name' ? 'Package Named as Malware' : 'Malicious Package'
  if (isSighting(e)) return 'Threat Contacted'
  if (isPublicAddressListed(e)) return e.details?.address_status === 'ours' ? 'Public Address Listed' : 'Public Address Listed (to confirm)'
  if (e.event_type === 'config_change') return CONFIG_CHANGE_LABELS[e.details?.changed_attribute] ?? 'Config Change'
  if (e.event_type === 'os_patch_missing' && e.details?.patch_status === 'unsupported') return 'Windows Out of Support'
  if (e.event_type === 'os_patch_missing') return e.details?.platform === 'linux' ? 'Linux Security Updates Missing' : 'Windows Updates Missing'
  if (e.event_type === 'exposure') return e.details?.title ?? 'Exposure'
  return EVENT_TYPE_LABELS[e.event_type] || e.event_type
}

// One-line evidence for the table
export function renderDetail(e) {
  const d = e.details ?? {}
  if (isPackageAlert(d)) return vulnerablePackageSummary(d)
  if (isSighting(e)) return sightingSummary(d)
  if (isPublicAddressListed(e)) return `${d.indicator_value} on ${(d.sources ?? []).join(', ') || 'a blocklist'}`
  if (d.cve_id) return d.cve_id
  if (d.indicator_value) return d.indicator_value
  if (e.event_type === 'config_change') {
    if (d.changed_attribute === 'internet_facing') {
      return `${d.from ? 'Internet-facing' : 'Internal'} → ${d.to ? 'Internet-facing' : 'Internal'}`
    }
    return d.from != null && d.to != null ? `${d.from} → ${d.to}` : (d.changed_attribute ?? '—')
  }
  if (e.event_type === 'port_opened' || e.event_type === 'port_closed') {
    const svc = RISKY_PORTS[d.port]
    return `Port ${d.port}${d.protocol ? `/${d.protocol}` : ''}${svc ? ` (${svc})` : ''}`
  }
  if (e.event_type === 'version_downgrade' || e.event_type === 'version_upgrade') {
    const target = d.package ?? 'OS'
    return d.from && d.to ? `${target}: ${d.from} → ${d.to}` : target
  }
  if (e.event_type === 'new_package')     return `+${d.package ?? ''}${d.version ? ` ${d.version}` : ''}`
  if (e.event_type === 'removed_package') return `-${d.package ?? ''}`
  if (e.event_type === 'new_device')      return `New: ${d.ip ?? ''}${d.mac ? ` (${d.mac})` : ''}`
  if (e.event_type === 'os_patch_missing') return windowsPatchSummary(d)
  if (e.event_type === 'exposure') return exposureSummary(d)
  if (e.event_type === 'vulnerable_service') return vulnerableServiceSummary(d)
  if (e.event_type === 'security_baseline') return baselineSummary(d)
  if (e.event_type === 'retired_active') return `${d.tool ?? 'Register'}: ${d.status_label ?? d.status ?? 'retired'}${d.asset_tag ? ` (${d.asset_tag})` : ''}`
  return d.changed_attribute ?? '—'
}

export function baselineSummary(d) {
  return `${d.percent ?? '?'}% of checks passed (target ${d.target ?? '?'}%) · ${d.failed ?? '?'} failed`
}

/** An SBOM alert for one vulnerable package with its CVEs inside (details.shape 'package'). */
export const isPackageAlert = (d) => d?.shape === 'package'

/** The computer itself looked up or connected to a listed domain or IP (rule R7,
 *  workers/src/lib/sightings.ts), as its agent saw it. */
export const isSighting = (e) => e?.event_type === 'cti_match' && e.details?.match_kind === 'sighting'
/** A package version published as malware (rule R8, workers/src/lib/maliciousPackages.ts). */
export const isMaliciousPackage = (e) => e?.event_type === 'cti_match' && e.details?.match_kind === 'malicious_package'
/** The organisation's public address is on a blocklist (rule R11, workers/src/services/publicAddresses.ts). */
export const isPublicAddressListed = (e) => e?.event_type === 'cti_match' && e.details?.match_kind === 'public_address'

const shortTime = (iso) => {
  if (!iso) return null
  const t = new Date(iso)
  return Date.now() - t.getTime() < 86400000 ? t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : t.toLocaleDateString()
}

// "Looked up c2.evil.com (DNS) 14×, last 10:32" / "Connected to 198.51.100.7:443 (msedge.exe) 3×, last 10:32"
export function sightingSummary(d) {
  const n = d.count ?? 1
  const what = d.matched_on === 'process'
    ? `Ran ${d.process ?? 'a program'}, a listed malware file (${String(d.indicator_value ?? '').slice(0, 12)}…)`
    : d.matched_on === 'connection'
      ? `Connected to ${d.observed ?? d.indicator_value}${d.port ? `:${d.port}` : ''}${d.process ? ` (${d.process})` : ''}`
      : `Looked up ${d.observed ?? d.indicator_value} (DNS)`
  const last = shortTime(d.last_seen_at)
  return `${what}${n > 1 ? ` ${n.toLocaleString()}×` : ''}${last ? `, last ${last}` : ''}`
}

// "lodash 4.17.15 · 5 CVEs (1 exploited) · upgrade to 4.17.21" (workers/src/lib/packageAlerts.ts)
export function vulnerablePackageSummary(d) {
  const n = d.cve_count ?? 0
  const cves = `${n} CVE${n === 1 ? '' : 's'}${d.kev_count ? ` (${d.kev_count} exploited)` : ''}`
  const fix = d.fix_to ? `upgrade to ${d.fix_to}` : 'no fix available yet'
  const copies = (d.installed_versions?.length ?? 0) > 1 ? ` (+${d.installed_versions.length - 1} more installed)` : ''
  return [`${d.package_name ?? 'Package'}${d.package_version ? ` ${d.package_version}` : ''}${copies}`, cves, fix].join(' · ')
}

// "OpenSSH 8.9p1 · port 22 · 32 CVEs (1 exploited)" (workers/src/lib/serviceIdentity.ts)
export function vulnerableServiceSummary(d) {
  const cves = d.cve_count ? `${d.cve_count} CVE${d.cve_count === 1 ? '' : 's'}${d.kev_count ? ` (${d.kev_count} exploited)` : ''}` : null
  return [`${d.product ?? 'Service'}${d.version ? ` ${d.version}` : ''}`, d.port != null ? `port ${d.port}` : null, cves].filter(Boolean).join(' · ')
}

// "Port 80 · realm "Router"" / "Port 443 · expired 8 days ago (nas.lab)" (workers/src/lib/exposureRules.ts)
export function exposureSummary(d) {
  const ev = d.evidence ?? {}
  const what = ev.product ? ` ${ev.product}${ev.version ? ` ${ev.version}` : ''}` : RISKY_PORTS[d.port] ? ` ${RISKY_PORTS[d.port]}` : ''
  const extra = ev.realm ? `login realm "${ev.realm}"`
    : ev.title ? `page "${ev.title}"`
    : ev.days_left != null ? (ev.days_left < 0 ? `expired ${-ev.days_left} day${ev.days_left === -1 ? '' : 's'} ago` : `expires in ${ev.days_left} day${ev.days_left === 1 ? '' : 's'}`) + (ev.subject ? ` (${ev.subject})` : '')
    : ev.security ? `security: ${ev.security}`
    : ev.what ?? null
  return [`Port ${d.port}${what}`, extra].filter(Boolean).join(' · ')
}

// "1,009 missing fixes (25 critical, 1 exploited) · install KB5127648"; Linux: "3 security updates waiting: openssl, ..."
export function windowsPatchSummary(d) {
  if (d.platform === 'linux') {
    const names = (d.packages ?? []).slice(0, 3).map(p => p.name).join(', ')
    return `${d.updates} security update${d.updates === 1 ? '' : 's'} waiting${names ? `: ${names}${d.updates > 3 ? '…' : ''}` : ''}`
  }
  const extra = [d.critical ? `${d.critical} critical` : null, d.exploited ? `${d.exploited} exploited` : null].filter(Boolean)
  const fixes = d.cves ? `${Number(d.cves).toLocaleString()} missing fix${d.cves === 1 ? '' : 'es'}${extra.length ? ` (${extra.join(', ')})` : ''}` : null
  if (d.patch_status === 'unsupported') return ['No longer receives updates', fixes].filter(Boolean).join(' · ')
  return [fixes, d.kb ? `install KB${d.kb}` : null].filter(Boolean).join(' · ') || 'Windows updates missing'
}

// The alert categories to look at before the general backlog. Ids and meaning
// must match workers/src/lib/concerns.ts — the backend does the counting.
export const CONCERNS = [
  {
    id: 'threat_intel', title: 'Threat-intel matches', short: 'Threat intel', icon: Crosshair, tone: 'critical',
    why: 'A live threat feed flagged something on your asset. Possible active compromise.',
    action: 'Isolate and escalate now',
  },
  {
    id: 'exposed_services', title: 'Risky services exposed', short: 'Risky services', icon: Radio, tone: 'critical',
    why: 'Services attackers try first: a newly opened risky port (SMB, RDP, databases…), a risky setup (Telnet, a database without a password, RDP from the internet), a service version with known CVEs, or a host newly reachable from the internet.',
    action: 'Close or firewall within 24h',
  },
  {
    id: 'identity', title: 'Device identity changed', short: 'Identity changes', icon: Fingerprint, tone: 'serious',
    why: 'Same IP now answers with a different MAC or hostname. Spoofing, or an unrecorded hardware swap.',
    action: 'Verify within 24h',
  },
  {
    id: 'exploitable', title: 'Likely-exploited CVEs', short: 'Exploitable CVEs', icon: Bug, tone: 'serious',
    why: 'Exploited in the wild (CISA KEV or a MyCERT advisory, or a missing Windows update Microsoft marks exploited), ≥10% chance of exploitation in the next 30 days (EPSS), or critical on an internet-facing host.',
    action: 'Patch within 72h',
  },
  {
    id: 'new_devices', title: 'Unclaimed new devices', short: 'New devices', icon: MonitorSmartphone, tone: 'warning',
    why: 'Devices that joined the network and nobody has confirmed yet.',
    action: 'Find the owner or isolate',
  },
]

export const TONE = {
  critical: { text: 'text-red-400',    bg: 'bg-red-500/10',    border: 'border-red-500/40',    bar: 'rgb(var(--sev-critical))' },
  serious:  { text: 'text-orange-400', bg: 'bg-orange-500/10', border: 'border-orange-500/40', bar: 'rgb(var(--sev-high))' },
  warning:  { text: 'text-yellow-400', bg: 'bg-yellow-500/10', border: 'border-yellow-500/40', bar: 'rgb(var(--sev-medium))' },
  good:     { text: 'text-emerald-400', bg: 'bg-emerald-500/5', border: 'border-dark-700/50',  bar: 'rgb(var(--sev-low))' },
}

// The tiers of backend lib/alertRank.ts: why an alert is urgent. The priority number is
// (5 - tier) x 1000 + a 0-100 score, so the tier is read back from it.
export const TIERS = {
  1: { tier: 1, label: 'Compromise', hint: 'Threat intelligence seen on this device: investigate within 24 hours', cls: 'bg-red-500/20 text-red-300 border-red-500/50' },
  2: { tier: 2, label: 'Exploited',  hint: 'A vulnerability attackers are exploiting (CISA KEV or a MyCERT advisory): 7 days if internet-facing, otherwise 14', cls: 'bg-orange-500/15 text-orange-300 border-orange-500/40' },
  3: { tier: 3, label: 'Fix',        hint: 'Fix by its target: critical 15, high 30, medium 90, low 180 days', cls: 'bg-yellow-500/10 text-yellow-300 border-yellow-500/30' },
  4: { tier: 4, label: 'Review',     hint: 'A change or new device to confirm within 7 days', cls: 'bg-dark-700 text-dark-300 border-dark-600' },
}

export function tierOfPriority(score) {
  if (score == null) return null
  const t = 5 - Math.floor(Number(score) / 1000)
  return t >= 1 && t <= 4 ? t : 4
}

/** The tier badge for an alert: its `tier` field, else read from its priority number. */
export function priorityTier(score, tier) {
  const t = tier ?? tierOfPriority(score)
  if (t == null) return null
  return { ...TIERS[t], score: score == null ? null : Math.round((Number(score) % 1000) * 10) / 10 }
}

// The facts that pushed an alert up the queue, as short chips. `e` may be a
// queue row (asset_* fields) or a dashboard item (nested asset).
export function riskReasons(e) {
  const d = e.details ?? {}
  const exposed = e.asset_internet_facing ?? e.asset?.internet_facing
  const crit = e.asset_criticality ?? e.asset?.criticality
  const out = []
  if (isSighting(e)) out.push({ label: 'Contacted by this computer', tone: 'critical' })
  if (isCtiHit(e)) out.push({ label: e.event_type === 'cti_match' ? `On threat intel: ${(d.sources ?? []).join(', ') || 'feed'}` : 'Threat intel hit', tone: 'critical' })
  if (e.event_type === 'cti_match' && d.match_kind === 'watchlist') {
    out.push({ label: `Watched by: ${(d.sources ?? []).join(', ') || 'threat intel'}`, tone: 'serious' })
  }
  if (e.event_type === 'cve_detected' && d.has_cti_match) {
    const titles = Array.isArray(d.ti_event_titles) ? d.ti_event_titles : []
    if (d.kev) out.push({ label: d.kev_count > 1 ? `${d.kev_count} actively exploited (CISA KEV / MyCERT)` : 'Actively exploited (CISA KEV / MyCERT)', tone: 'critical' })
    if (titles.length) out.push({ label: `In threat intel: ${titles[0]}${titles.length > 1 ? ` +${titles.length - 1}` : ''}`, tone: 'critical' })
    if (!d.kev && !titles.length) out.push({ label: 'Named in threat intel', tone: 'critical' })
  }
  if (e.event_type === 'os_patch_missing' && d.platform === 'linux') {
    out.push({ label: `${d.updates} security update${d.updates === 1 ? '' : 's'} waiting`, tone: 'serious' })
    if (d.restart_pending) out.push({ label: 'Restart pending', tone: 'serious' })
  }
  if (e.event_type === 'os_patch_missing') {
    if (d.exploited) out.push({ label: `${d.exploited} exploited in the wild (Microsoft)`, tone: 'critical' })
    if (d.patch_status === 'unsupported') out.push({ label: 'Out of support', tone: 'critical' })
    if (d.critical) out.push({ label: `${d.critical} critical`, tone: 'serious' })
    if (d.kb) out.push({ label: `Fix: KB${d.kb}`, tone: 'good' })
  }
  if (e.event_type === 'security_baseline') {
    out.push({ label: `${d.percent}% of ${d.target}% target`, tone: d.percent < 80 ? 'critical' : 'serious' })
    const supported = (d.failed_checks ?? []).find(c => c.id?.endsWith('.os_supported'))
    if (supported) out.push({ label: 'OS out of support', tone: 'critical' })
  }
  if (exposed) out.push({ label: 'Internet-facing', tone: 'critical' })
  if (d.port != null && RISKY_PORTS[d.port]) out.push({ label: `${RISKY_PORTS[d.port]} is a common attack target`, tone: 'serious' })
  // a package alert keeps its worst CVE's values as max_epss / max_cvss
  const epss = d.max_epss ?? d.epss_score
  const cvss = d.max_cvss ?? d.cvss_base_score
  if (epss >= 0.1) out.push({ label: `${Math.round(epss * 100)}% exploit chance`, tone: 'serious' })
  if (cvss >= 9) out.push({ label: `CVSS ${cvss}`, tone: 'serious' })
  if (crit >= 8) out.push({ label: `Critical asset ${crit}/10`, tone: 'serious' })
  if (isPackageAlert(d)) {
    out.push(d.fix_to ? { label: `Fix: upgrade to ${d.fix_to}`, tone: 'good' } : { label: 'No fix available yet', tone: 'serious' })
  } else if (Array.isArray(d.fix_versions) && d.fix_versions.length) out.push({ label: 'Fix available', tone: 'good' })
  return out
}

// A threat feed matched something on the asset itself: possible compromise. A feed
// naming a CVE (KEV) is different: the flaw is exploited somewhere, so patch first.
// Must match workers/src/lib/concerns.ts and priority.ts.
// cti_match on watched software (rule R6) is exposure, not compromise.
export function isCtiHit(e) {
  if (e.event_type === 'cti_match') return e.details?.match_kind !== 'watchlist'
  return e.event_type !== 'cve_detected' && !!e.details?.has_cti_match
}

// Deadline from the playbook urgency, measured from first_seen.
export function dueInfo(e) {
  // The server's fix-time target (lib/alertRank.ts, the tenant's own targets) when it sent one
  if (e.due_at) {
    const left = new Date(e.due_at).getTime() - Date.now()
    const h = Math.abs(left) / 3600000
    const t = h < 48 ? `${Math.max(1, Math.round(h))}h` : `${Math.round(h / 24)}d`
    return left < 0
      ? { label: `Overdue ${t}`, overdue: true, soon: false }
      : { label: `Due in ${t}`, overdue: false, soon: e.due_status === 'due_soon' }
  }
  const hours = playbook(e).hours
  if (hours == null || !e.first_seen) return null
  if (hours === 0) return { label: 'Act now', overdue: true }
  const left = new Date(e.first_seen).getTime() + hours * 3600000 - Date.now()
  const fmt = (ms) => {
    const h = Math.abs(ms) / 3600000
    return h < 48 ? `${Math.max(1, Math.round(h))}h` : `${Math.round(h / 24)}d`
  }
  return left < 0 ? { label: `Overdue ${fmt(left)}`, overdue: true } : { label: `Due in ${fmt(left)}`, overdue: false }
}

export const DRIFT_TYPES = new Set([
  'port_opened', 'port_closed', 'version_downgrade', 'version_upgrade',
  'config_change', 'new_package', 'removed_package',
])

// Response window per playbook urgency, in hours (0 = immediately)
const URGENCY_HOURS = { 'Now': 0, '≤24h': 24, '≤72h': 72, '≤3d': 72, 'Patch cycle': 720, 'Review': 168 }

// First step for a junior analyst, per alert kind. Static on purpose: fast,
// consistent, and available even when no AI advisory has been generated.
export function playbook(e) {
  const p = basePlaybook(e)
  return { ...p, hours: URGENCY_HOURS[p.urgency] ?? null }
}

function basePlaybook(e) {
  const d = e.details ?? {}
  const exposed = e.asset_internet_facing ?? e.asset?.internet_facing
  if (e.event_type === 'cti_match' && d.match_kind === 'watchlist') {
    return { urgency: '≤72h', text: `Your threat intel watches ${d.indicator_value} and ${d.observed} is on this asset. Read the event's description, then update or remove the software, or mark it accepted risk if this version is not affected.` }
  }
  if (isMaliciousPackage(e) && d.match_scope === 'name') {
    return { urgency: 'Review', text: `A package named ${d.package_name} (${d.ecosystem}) was published as malware${d.summary ? ` (${d.summary})` : ''}, under that name in any version: often a squat of a company's internal package name. The copy on this device may be something else with the same name, such as a VS Code extension or an in-house package. Find where it is installed and where it came from. If it was downloaded from the public registry, treat the device as compromised: isolate it, remove the package and rotate its secrets. If not, mark the alert a false positive.` }
  }
  if (isMaliciousPackage(e)) {
    return { urgency: 'Now', text: `${d.package_name} ${d.package_version} (${d.ecosystem}) is a release published as malware${d.summary ? `: ${d.summary}` : ''}. Its install scripts may already have run on this device. Isolate it, find which project or program pulled the package in, remove it, and rotate any secrets the device holds (tokens, SSH keys, cloud credentials). Escalate to a senior analyst.` }
  }
  if (isPublicAddressListed(e)) {
    const lists = (d.sources ?? []).join(', ') || 'a blocklist'
    const c2 = (d.listings ?? []).some((l) => l.kind === 'c2')
    if (d.address_status !== 'ours') {
      return { urgency: 'Review', text: `Your agents reach the internet from ${d.indicator_value}, and ${lists} lists it. First decide whose address it is (Network → Public addresses): a laptop at home or a shared campus network also reports addresses that are not the organisation's. Mark it ours to make this a firm alert, or not ours to close it.` }
    }
    return { urgency: 'Now', text: `The organisation's own address ${d.indicator_value} is listed by ${lists}${c2 ? ' as a command-and-control or malware server' : ''}. Something behind it is probably infected or misused: find which computer or port-forward makes the traffic (the firewall's outbound log for the listed time, the threat sightings of computers behind it), clean it up, then ask the list to remove the address.` }
  }
  if (isSighting(e) && d.matched_on === 'process') {
    return { urgency: 'Now', text: `The program ${d.process ?? '(name unknown)'} running on this computer is a file ${(d.sources ?? []).join(', ') || 'threat intel'} lists as malware (its file hash matches exactly). Isolate the computer from the network and escalate to a senior analyst. Do not delete the file before it is examined: note where it runs from, how it starts (services, scheduled tasks, Run keys) and when it arrived. If the listing is wrong (a legitimate tool listed by mistake), mark the alert a false positive.` }
  }
  if (isSighting(e)) {
    const who = d.process ? ` Find ${d.process} on the computer: where it was installed from, and whether anyone expects it to run.` : ' Find which program made it (the agent names the program only for connections).'
    return { urgency: 'Now', text: `This computer ${d.matched_on === 'connection' ? 'connected to' : 'looked up'} ${d.observed ?? d.indicator_value}, which ${(d.sources ?? []).join(', ') || 'threat intel'} lists as malicious. Isolate it from the network and escalate to a senior analyst.${who} If the contact is legitimate (a security tool, a sinkholed domain), mark the alert a false positive.` }
  }
  if (isCtiHit(e)) {
    const what = e.event_type === 'cti_match' && d.observed ? ` (${d.observed} is listed by ${(d.sources ?? []).join(', ') || 'threat intel'})` : ''
    return { urgency: 'Now', text: `Treat as possible compromise${what}. Isolate the host from the network and escalate to a senior analyst before touching it.` }
  }
  switch (e.event_type) {
    case 'cve_detected': {
      if (isPackageAlert(d)) return packagePlaybook(d, e.severity, exposed)
      const epss = d.epss_score ?? 0
      const fix = upgradePlan(d)
      if (d.has_cti_match) {
        const titles = Array.isArray(d.ti_event_titles) ? d.ti_event_titles : []
        const why = d.kev ? "It is on CISA's Known Exploited Vulnerabilities list: attackers are using it now."
          : titles.length ? `Your threat intel names it ("${titles[0]}").` : 'A threat feed names this CVE.'
        return { urgency: '≤72h', text: `${why} Patch ${d.package_name ?? 'the package'}${fix} first. If you cannot patch yet, restrict access to the host or remove the software.` }
      }
      if (exposed || epss >= 0.1 || e.severity === 'critical') {
        return { urgency: '≤72h', text: `Patch ${d.package_name ?? 'the package'}${fix}. Internet exposure or high exploit likelihood — do not wait for the patch cycle.` }
      }
      return { urgency: 'Patch cycle', text: `Schedule upgrade of ${d.package_name ?? 'the package'}${fix} in the next patch window.` }
    }
    case 'os_patch_missing': {
      if (d.platform === 'linux') {
        return { urgency: 'Patch cycle', text: `Install the ${d.updates} waiting security update${d.updates === 1 ? '' : 's'} from the distribution: sudo apt update && sudo apt upgrade (Red Hat family: sudo dnf upgrade --security), then restart if the kernel or core libraries changed. Turning on unattended-upgrades (dnf-automatic) keeps it current. The alert closes itself at the next inventory, and the SBOM's package alerts for the same packages close with it.` }
      }
      if (d.patch_status === 'unsupported') {
        return { urgency: '≤3d', text: `This Windows version no longer receives security updates. Plan an upgrade to a supported version (Windows 10 22H2 needs Extended Security Updates). Until then, limit what the machine can reach.` }
      }
      const kb = d.kb ? `KB${d.kb}` : 'the latest cumulative update'
      return d.exploited || exposed
        ? { urgency: '≤72h', text: `Install ${kb} through Windows Update and restart. It fixes ${d.exploited ? 'a CVE attackers are already using' : 'CVEs on an internet-facing machine'}, so do not wait for the patch cycle.` }
        : { urgency: 'Patch cycle', text: `Install ${kb} through Windows Update and restart in the next patch window. One cumulative update fixes every CVE listed; the alert closes itself at the next inventory.` }
    }
    case 'retired_active': {
      const lost = d.status === 'lost'
      return { urgency: lost ? '≤72h' : 'Patch cycle', text: lost
        ? `${d.tool ?? 'The asset register'} lists this device as ${d.status_label ?? 'lost or stolen'}, yet it is still on your network. Find it (its address and switch port are on the asset page), confirm who has it, and if it should not be there, take it off the network and reset its passwords and keys. If it was found, set its status back in ${d.tool ?? 'the register'}; the alert closes at the next sync.`
        : `${d.tool ?? 'The asset register'} lists this device as ${d.status_label ?? 'retired'}, yet it is still on your network. Either it was put back into use (update its status in ${d.tool ?? 'the register'}, and the alert closes at the next sync) or it should have been wiped and disposed of: take it off the network and dispose of it properly.` }
    }
    case 'security_baseline': {
      const first = (d.failed_checks ?? []).slice(0, 3).map(c => c.label).join('; ')
      return { urgency: 'Patch cycle', text: `This computer passes ${d.percent}% of the security-baseline checks; the organisation's target is ${d.target}%. Fix the failed checks listed below (each has its own instructions on the asset page)${first ? `, starting with: ${first}` : ''}. For many computers, apply the settings once through Group Policy, Intune or a configuration script. The alert closes itself at the next inventory that reaches the target.` }
    }
    case 'vulnerable_service': {
      const distro = d.outside_sbom ? ' It is not in the device\'s SBOM: look for a container (docker ps) or a hand-installed copy serving this port, and update its image or binary.'
        : d.distro ? ` The banner names ${d.distro}: its packages often carry the fixes without changing the version, so check the installed package first (e.g. apt changelog / rpm -q --changelog).` : ''
      const urgency = d.kev_count ? '≤72h' : e.severity === 'critical' ? '≤72h' : 'Patch cycle'
      return { urgency, text: `Update ${d.product ?? 'the service'}${d.version ? ` ${d.version}` : ''} on port ${d.port} to a version without these CVEs, or close the port if it is not needed.${distro} The alert closes itself when a scan sees a version without known CVEs.` }
    }
    case 'exposure': {
      const urgency = e.severity === 'critical' ? '≤24h' : e.severity === 'high' ? '≤72h' : 'Patch cycle'
      return { urgency, text: `${d.fix ?? 'Remove the risky configuration.'} The alert closes itself when the next active scan of this device no longer sees it; if it is intended, mark it accepted risk.` }
    }
    case 'port_opened': {
      const svc = RISKY_PORTS[d.port]
      return svc
        ? { urgency: '≤24h', text: `${svc} (port ${d.port}) is a commonly attacked service. Confirm with the asset owner; if not required, close it or firewall it to admin hosts only.` }
        : { urgency: '≤3d', text: `Confirm port ${d.port} is expected with the asset owner. If yes, accept the risk; if not, close it.` }
    }
    case 'port_closed':
      return { urgency: 'Review', text: 'Check the service was intentionally stopped. If expected, accept the change to update the baseline.' }
    case 'new_device':
      return { urgency: '≤24h', text: 'Identify the device from MAC vendor, hostname and open ports. If nobody can claim it within 24h, isolate it as a rogue device.' }
    case 'version_downgrade':
      return { urgency: '≤24h', text: 'Confirm whether this was a planned rollback. An unexplained downgrade can reintroduce old CVEs or indicate tampering.' }
    case 'version_upgrade':
    case 'new_package':
    case 'removed_package':
      return { urgency: 'Review', text: 'Match against a change ticket. If planned, accept the change to update the baseline.' }
    case 'config_change':
      switch (d.changed_attribute) {
        case 'mac_address':
          return { urgency: '≤24h', text: 'Same IP, different hardware. Check the switch port and DHCP logs — possible spoofing or an unrecorded hardware swap.' }
        case 'internet_facing':
          return d.to
            ? { urgency: 'Now', text: 'Host became internet-facing. Confirm the firewall/NAT change was approved; if not, revert it immediately.' }
            : { urgency: 'Review', text: 'Host is no longer internet-facing. Confirm this was intended and accept the change.' }
        case 'firmware':
          return { urgency: '≤3d', text: 'Network device firmware changed. Match against a change ticket and confirm the image is vendor-signed.' }
        case 'hostname':
          return { urgency: 'Review', text: 'Confirm the rename with the asset owner, then accept the change.' }
        default:
          return { urgency: 'Review', text: 'Confirm the change was planned, then accept it or investigate.' }
      }
    default:
      return { urgency: 'Review', text: 'Review the evidence and decide: resolve, accept the risk, or mark as false positive.' }
  }
}

// An SBOM alert for one vulnerable package (its CVEs inside): what to do and by when.
function packagePlaybook(d, severity, exposed) {
  const n = d.cve_count ?? 0
  const pkg = `${d.package_name ?? 'the package'}${d.package_version ? ` ${d.package_version}` : ''}`
  const fix = d.fix_to ? ` to ${d.fix_to}` : ''
  const rest = d.fix_to && d.no_fix_count ? ` ${d.no_fix_count} of its CVEs have no fix yet; they stay listed on this alert.` : ''
  const titles = Array.isArray(d.ti_event_titles) ? d.ti_event_titles : []
  if (d.kev) {
    return { urgency: '≤72h', text: `${d.kev_count > 1 ? `${d.kev_count} of its CVEs are` : 'One of its CVEs is'} on CISA's Known Exploited Vulnerabilities list: attackers are using ${d.kev_count > 1 ? 'them' : 'it'} now. Upgrade ${pkg}${fix} first; if you cannot yet, restrict access to the host or remove the software.${rest}` }
  }
  if (!d.fix_to) {
    return { urgency: 'Patch cycle', text: `No fixed version of ${pkg} is published yet for its ${n} CVE${n === 1 ? '' : 's'}. Check the vendor's advisory for a workaround, limit who can reach the software, and watch for an update: the alert shows the fix as soon as one appears.` }
  }
  if (d.has_cti_match && titles.length) {
    return { urgency: '≤72h', text: `Your threat intel names a CVE of this package ("${titles[0]}"). Upgrade ${pkg}${fix} first.${rest}` }
  }
  if (exposed || (d.max_epss ?? 0) >= 0.1 || severity === 'critical') {
    return { urgency: '≤72h', text: `Upgrade ${pkg}${fix}: it fixes ${d.fixable_count ?? n} of its ${n} CVE${n === 1 ? '' : 's'}. Internet exposure or high exploit likelihood — do not wait for the patch cycle.${rest}` }
  }
  return { urgency: 'Patch cycle', text: `Schedule the upgrade of ${pkg}${fix} in the next patch window: it fixes ${d.fixable_count ?? n} of its ${n} CVE${n === 1 ? '' : 's'}.${rest} The alert closes itself when the next SBOM no longer finds them.` }
}

// A CVE alert covers every installed version of its package the CVE affects
// (details.affected_versions, oldest first); package_version is the oldest.
export const affectedVersions = (d) =>
  Array.isArray(d?.affected_versions) && d.affected_versions.length
    ? d.affected_versions
    : (d?.package_version ? [{ version: d.package_version, fix_versions: d.fix_versions ?? [] }] : [])

/** "1.1.11, 1.1.12 and 2.0.2" */
export const versionList = (versions) =>
  versions.length <= 1 ? (versions[0] ?? '') : `${versions.slice(0, -1).join(', ')} and ${versions[versions.length - 1]}`

// Same rule as the server (workers/src/lib/fixTarget.ts): numeric parts compared, and a
// version's fix is the SMALLEST listed version above it, so it stays on its release line
// (2.0.2 -> 2.1.2, not 1.1.16).
const cleanVer = (v) => String(v).trim().replace(/^[^\d]+/, '')
function compareVer(a, b) {
  const pa = cleanVer(a).split(/[.\-+_:~]/), pb = cleanVer(b).split(/[.\-+_:~]/)
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? '0', y = pb[i] ?? '0'
    const nx = Number(x), ny = Number(y)
    const c = !Number.isNaN(nx) && !Number.isNaN(ny) ? nx - ny : x.localeCompare(y)
    if (c) return c
  }
  return 0
}
export const fixFor = (version, fixes) =>
  (fixes ?? []).filter(f => compareVer(f, version) > 0).sort(compareVer)[0] ?? null

/** How to fix a CVE alert's package: " to 1.1.16", or for several installed versions
 *  " (1.1.11 and 1.1.12 to 1.1.16; 2.0.2 to 2.1.2)". Empty when no fix is published. */
export function upgradePlan(d) {
  const versions = affectedVersions(d)
  const byTarget = new Map()
  for (const v of versions) {
    const to = fixFor(v.version, v.fix_versions)
    if (!to) continue
    byTarget.set(to, [...(byTarget.get(to) ?? []), v.version])
  }
  if (byTarget.size === 0) return ''
  if (versions.length <= 1) return ` to ${[...byTarget.keys()][0]}`
  const parts = [...byTarget].sort(([a], [b]) => compareVer(a, b)).map(([to, from]) => `${versionList(from)} to ${to}`)
  const unfixed = versions.filter(v => !fixFor(v.version, v.fix_versions)).map(v => v.version)
  return ` (${parts.join('; ')}${unfixed.length ? `; ${versionList(unfixed)}: no fix yet` : ''})`
}

export const STATUS_META = {
  open:           { label: 'Open',           cls: 'bg-eagle-500/15 text-eagle-400 border-eagle-500/30' },
  in_progress:    { label: 'In progress',    cls: 'bg-accent-purple/15 text-accent-purple border-accent-purple/30' },
  resolved:       { label: 'Resolved',       cls: 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30' },
  false_positive: { label: 'False positive', cls: 'bg-dark-600/40 text-dark-300 border-dark-500/40' },
  accepted_risk:  { label: 'Accepted risk',  cls: 'bg-amber-500/15 text-amber-400 border-amber-500/30' },
}

// Closed by the system because the device was not seen, without anyone looking at it
// (server services/alertHygiene.ts UNSEEN_NOTE; the alerts list filters them with
// ?closed=unreviewed). Reopened automatically if the device comes back.
export const isClosedUnreviewed = (e) =>
  e?.status === 'resolved' && /^Auto-resolved: the device has not been seen/.test(e?.resolution_note ?? '')

const UNREVIEWED = { label: 'Closed – not reviewed', cls: 'bg-amber-500/10 text-amber-300 border-amber-500/30' }

/** An alert's status. Pass `note` (its resolution_note) to tell "Closed – not reviewed" apart. */
export function StatusBadge({ status, note }) {
  const m = isClosedUnreviewed({ status, resolution_note: note }) ? UNREVIEWED : (STATUS_META[status] ?? STATUS_META.open)
  return (
    <span className={`text-xs px-2 py-0.5 rounded-md border font-medium whitespace-nowrap ${m.cls}`}
      title={m === UNREVIEWED ? 'Closed because the device was not seen; nobody reviewed it' : undefined}>{m.label}</span>
  )
}

export function SevBadge({ sev }) {
  const cls = {
    critical: 'bg-red-500/20 text-red-400 border-red-500/30',
    high:     'bg-orange-500/20 text-orange-400 border-orange-500/30',
    medium:   'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
    low:      'bg-green-500/20 text-green-400 border-green-500/30',
  }[sev] ?? 'bg-dark-700 text-dark-300 border-dark-600'
  return (
    <span className={`text-xs px-2 py-0.5 rounded-md border font-semibold uppercase tracking-wide ${cls}`}>
      {sev}
    </span>
  )
}

export function timeAgo(ts) {
  if (!ts) return '—'
  const s = Math.max(0, (Date.now() - new Date(ts).getTime()) / 1000)
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}

export const CHART_TOOLTIP_STYLE = {
  background: 'rgb(var(--dark-800))', border: '1px solid rgb(var(--dark-700))', borderRadius: '8px',
  color: 'rgb(var(--dark-100))', boxShadow: '0 12px 32px -8px rgb(var(--shadow) / 0.35)',
  fontSize: '12px',
}
