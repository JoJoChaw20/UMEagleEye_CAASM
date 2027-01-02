// Shared alert vocabulary for the Dashboard and Alerts pages: labels, detail
// rendering, status badges and the junior-analyst playbook.
import { Crosshair, Radio, Fingerprint, Bug, MonitorSmartphone } from 'lucide-react'
import { bilingualMap, tr } from '../../i18n/lang'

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
/** A CVSS number's colour. Always small text, so the text variant of the severity colour (index.css
 *  --sev-*-text: darker on white, the same as the fill on dark surfaces). */
export const cvssColor = (score) =>
  `rgb(var(--sev-${score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low'}-text))`

// Labels and descriptions in English and Bahasa Melayu (i18n/lang.js, the user's language; terms:
// docs/i18n/glossary-ms.md). Read like plain objects.
export const EVENT_TYPE_LABELS = bilingualMap({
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
}, {
  cve_detected:      'Pakej Terdedah',
  cti_match:         'Padanan Perisikan Ancaman',
  cti_sighting:      'Ancaman Dihubungi',
  port_opened:       'Port Dibuka',
  port_closed:       'Port Ditutup',
  version_downgrade: 'Penurunan Versi',
  version_upgrade:   'Naik Taraf Versi',
  config_change:     'Perubahan Konfigurasi',
  new_package:       'Pakej Baharu',
  removed_package:   'Pakej Dibuang',
  new_device:        'Peranti Baharu',
  os_patch_missing:  'Kemas Kini OS Tertinggal',
  exposure:          'Pendedahan',
  vulnerable_service: 'Perkhidmatan Terdedah',
  security_baseline: 'Di Bawah Garis Dasar Keselamatan',
  retired_active:    'Dilupuskan Tetapi Aktif',
})

// The Alerts page's type filter: the types the server raises today, by what they are about.
// What each one is (title of its option): workers/src/services and lib/exposureRules.ts.
const TYPE_GROUPS_TEXT = [
  { label: ['Vulnerabilities', 'Kerentanan'], types: {
    cve_detected:       ['A package from the device\'s SBOM with known CVEs (one alert per package, its CVEs inside)',
                         'Pakej daripada SBOM peranti dengan CVE yang diketahui (satu amaran bagi setiap pakej, CVE-nya di dalamnya)'],
    vulnerable_service: ['A service version with known CVEs, from its network banner (devices without an SBOM)',
                         'Versi perkhidmatan dengan CVE yang diketahui, daripada banner rangkaiannya (peranti tanpa SBOM)'],
    os_patch_missing:   ['A computer behind on its operating system\'s security updates: Windows against the fixes Microsoft released, Linux against its distribution\'s security channel',
                         'Komputer yang ketinggalan kemas kini keselamatan sistem pengendaliannya: Windows berbanding pembetulan yang dikeluarkan Microsoft, Linux berbanding saluran keselamatan pengedarannya'],
  } },
  { label: ['Threats', 'Ancaman'], types: {
    cti_match:          ['Every threat-intel match: the device\'s address or name is listed, it contacted a listed domain or IP, or watched software is installed',
                         'Setiap padanan perisikan ancaman: alamat atau nama peranti tersenarai, peranti menghubungi domain atau IP yang tersenarai, atau perisian yang dipantau dipasang'],
    cti_sighting:       ['The device\'s agent saw it look up or connect to a domain or IP threat intel lists',
                         'Ejen peranti melihatnya mencari atau menyambung ke domain atau IP yang disenaraikan oleh perisikan ancaman'],
  } },
  { label: ['Exposure', 'Pendedahan'], types: {
    exposure:           ['A risky setup a scan saw now: Telnet, a database without a password, RDP from the internet…',
                         'Tetapan berisiko yang dilihat oleh imbasan sekarang: Telnet, pangkalan data tanpa kata laluan, RDP dari Internet…'],
    port_opened:        ['A port open that was not in the device\'s drift baseline, seen by a scan or reported by its agent', 'Port terbuka yang tiada dalam garis dasar hanyutan peranti, dilihat oleh imbasan atau dilaporkan oleh ejennya'],
    security_baseline:  ['A computer passing fewer of its security-baseline checks (aligned with BNM RMiT) than the organisation\'s target',
                         'Komputer yang lulus semakan garis dasar keselamatan (selaras dengan BNM RMiT) kurang daripada sasaran organisasi'],
  } },
  { label: ['Changes', 'Perubahan'], types: {
    config_change:      ['Hostname, MAC, device type, internet exposure or firmware changed', 'Nama hos, MAC, jenis peranti, pendedahan Internet atau perisian tegar berubah'],
    version_downgrade:  ['The operating system went back to an older version', 'Sistem pengendalian kembali kepada versi yang lebih lama'],
  } },
  { label: ['Devices', 'Peranti'], types: {
    new_device:         ['A device seen for the first time', 'Peranti yang dilihat buat kali pertama'],
    retired_active:     ['A device marked retired, disposed of, lost or stolen (in a connected asset register, or in the Inventory) still seen on the network',
                         'Peranti yang ditandakan dilupuskan, hilang atau dicuri (dalam daftar aset yang disambungkan, atau dalam Inventori) tetapi masih dilihat dalam rangkaian'],
  } },
]
export const TYPE_GROUPS = TYPE_GROUPS_TEXT.map((g) => ({
  get label() { return tr(...g.label) },
  get types() { return Object.fromEntries(Object.entries(g.types).map(([k, [en, ms]]) => [k, tr(en, ms)])) },
}))
// No longer raised (workers/src/services/drift.ts): only older alerts have them, so the filter
// offers them on the closed views.
export const RETIRED_TYPES = ['port_closed', 'version_upgrade', 'new_package', 'removed_package']

const CONFIG_CHANGE_LABELS = bilingualMap({
  hostname:        'Hostname Changed',
  mac_address:     'MAC Address Changed',
  internet_facing: 'Exposure Changed',
  device_type:     'Device Type Changed',
  availability:    'Asset Offline',
  os_version:      'OS Version Changed',
  package_version: 'Package Updated',
  firmware:        'Firmware Changed',
  local_admins:    'New Local Administrator',
}, {
  local_admins:    'Pentadbir Tempatan Baharu',
  hostname:        'Nama Hos Berubah',
  mac_address:     'Alamat MAC Berubah',
  internet_facing: 'Pendedahan Berubah',
  device_type:     'Jenis Peranti Berubah',
  availability:    'Aset Luar Talian',
  os_version:      'Versi OS Berubah',
  package_version: 'Pakej Dikemas Kini',
  firmware:        'Perisian Tegar Berubah',
})

// Must match workers/src/lib/exposure.ts RISKY_PORTS
export const RISKY_PORTS = {
  21: 'FTP', 23: 'Telnet', 135: 'MS-RPC', 139: 'NetBIOS', 161: 'SNMP', 445: 'SMB',
  1433: 'MS SQL', 2375: 'Docker API', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
  5900: 'VNC', 6379: 'Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB',
}

export function alertLabel(e) {
  // R12 (workers/src/lib/advisoryProducts.ts): a watchlist kind, but about an out-of-date version
  if (e.event_type === 'cti_match' && e.details?.rule === 'R12') return tr('Outdated Software in an Advisory', 'Perisian Lapuk dalam Nasihat')
  if (e.event_type === 'cti_match' && e.details?.match_kind === 'watchlist') return tr('Watched Software Found', 'Perisian Dipantau Ditemui')
  if (isMaliciousPackage(e)) return e.details?.match_scope === 'name' ? tr('Package Named as Malware', 'Pakej Dinamakan sebagai Perisian Hasad') : tr('Malicious Package', 'Pakej Berniat Jahat')
  if (isSighting(e)) return tr('Threat Contacted', 'Ancaman Dihubungi')
  if (isPublicAddressListed(e)) return e.details?.address_status === 'ours' ? tr('Public Address Listed', 'Alamat Awam Tersenarai') : tr('Public Address Listed (to confirm)', 'Alamat Awam Tersenarai (perlu disahkan)')
  if (e.event_type === 'config_change') return CONFIG_CHANGE_LABELS[e.details?.changed_attribute] ?? tr('Config Change', 'Perubahan Konfigurasi')
  if (e.event_type === 'os_patch_missing' && e.details?.patch_status === 'unsupported') return tr('Windows Out of Support', 'Windows Tiada Sokongan Lagi')
  if (e.event_type === 'os_patch_missing') return e.details?.platform === 'linux' ? tr('Linux Security Updates Missing', 'Kemas Kini Keselamatan Linux Tertinggal') : tr('Windows Updates Missing', 'Kemas Kini Windows Tertinggal')
  // an exposure's title comes from the server's rule catalogue (workers/src/lib/exposureRules.ts), in English
  if (e.event_type === 'exposure') return e.details?.title ?? tr('Exposure', 'Pendedahan')
  return EVENT_TYPE_LABELS[e.event_type] || e.event_type
}

// One-line evidence for the table
export function renderDetail(e) {
  const d = e.details ?? {}
  if (isPackageAlert(d)) return vulnerablePackageSummary(d)
  if (isSighting(e)) return sightingSummary(d)
  if (isPublicAddressListed(e)) return `${d.indicator_value} on ${(d.sources ?? []).join(', ') || 'a blocklist'}`
  // R12: the program and the advisory, not the alert's key ("MA-1521.122026:jdk")
  if (e.event_type === 'cti_match' && d.rule === 'R12') {
    const n = Array.isArray(d.installed) ? d.installed.length : 1
    return `${d.installed_name} ${d.installed_version}${n > 1 ? ` +${n - 1} more` : ''} · MyCERT ${String(d.indicator_value ?? '').replace(/\.\d{6}:.*$/, '')}`
  }
  if (d.cve_id) return d.cve_id
  if (d.indicator_value) return d.indicator_value
  if (e.event_type === 'config_change') {
    if (d.changed_attribute === 'internet_facing') {
      return `${d.from ? 'Internet-facing' : 'Internal'} → ${d.to ? 'Internet-facing' : 'Internal'}`
    }
    if (d.changed_attribute === 'local_admins') {
      return Array.isArray(d.added) ? `Added: ${d.added.join(', ')}` : `${d.from} → ${d.to} administrators`
    }
    return d.from != null && d.to != null ? `${d.from} → ${d.to}` : (d.changed_attribute ?? '—')
  }
  if (e.event_type === 'port_opened' || e.event_type === 'port_closed') {
    const svc = RISKY_PORTS[d.port]
    return `Port ${d.port}${d.protocol ? `/${d.protocol}` : ''}${svc ? ` (${svc})` : ''}${d.source === 'agent' ? ', reported by the agent' : ''}`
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
  if (e.event_type === 'retired_active') return `${d.source === 'inventory' ? 'Marked in the Inventory' : d.tool ?? 'Register'}: ${d.status_label ?? d.status ?? 'retired'}${d.asset_tag ? ` (${d.asset_tag})` : ''}`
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
  const fix = d.malware ? (d.malware_scope === 'version' ? 'known malware: remove it' : 'possible malware (name match): check it')
    : d.fix_to ? `upgrade to ${d.fix_to}` : 'no fix available yet'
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
    action: 'Isolate and escalate',
  },
  {
    id: 'exposed_services', title: 'Risky services exposed', short: 'Risky services', icon: Radio, tone: 'critical',
    why: 'Services attackers try first: a newly opened risky port (SMB, RDP, databases…), a risky setup (Telnet, a database without a password, RDP from the internet), a service version with known CVEs, or a host newly reachable from the internet.',
    action: 'Close or firewall',
  },
  {
    id: 'identity', title: 'Device identity changed', short: 'Identity changes', icon: Fingerprint, tone: 'serious',
    why: 'Same IP now answers with a different MAC or hostname. Spoofing, or an unrecorded hardware swap.',
    action: 'Verify',
  },
  {
    id: 'exploitable', title: 'Likely-exploited CVEs', short: 'Exploitable CVEs', icon: Bug, tone: 'serious',
    why: 'Exploited in the wild (on CISA KEV or called exploited by a MyCERT advisory: in a package, a network service\'s version or a program an advisory names, or a missing Windows update Microsoft marks exploited), ≥10% chance of exploitation in the next 30 days (EPSS), or critical on an internet-facing host. A CVE or program an advisory only mentions is a fix (P3), not listed here.',
    action: 'Patch',
  },
  {
    id: 'new_devices', title: 'Unclaimed new devices', short: 'New devices', icon: MonitorSmartphone, tone: 'warning',
    why: 'Devices that joined the network and nobody has confirmed yet.',
    action: 'Find the owner or isolate',
  },
]

// A fix-time target in words: hours up to two days, then days (the SLA policy is kept in hours). A [strictest, loosest]
// pair (every organisation at once, slaPolicyRange) reads as a range: "24 hours–3 days".
export function slaWindow(hours) {
  if (Array.isArray(hours)) {
    const [lo, hi] = hours.map(slaWindow)
    return lo && hi && lo !== hi ? `${lo}–${hi}` : lo ?? hi
  }
  const h = Number(hours)
  if (!Number.isFinite(h) || h <= 0) return null
  return h < 48 ? `${h} hour${h === 1 ? '' : 's'}` : `${Math.round(h / 24)} days`
}

// The targets a response states (sla_policy, hours), each a [strictest, loosest] pair where organisations differ
// (sla_policy_max: the platform superadmin with no organisation chosen); null without a policy.
export function slaPolicyRange(res) {
  const pol = res?.sla_policy
  if (!pol) return null
  const max = res.sla_policy_max
  if (!max) return pol
  return Object.fromEntries(Object.entries(pol).map(([k, v]) => [k, max[k] != null && max[k] !== v ? [v, max[k]] : v]))
}

/** What a concern asks for and by when: the deadlines come from the organisation's SLA policy (GET /events/stats/summary
 *  sla_policy, hours), so the page never states a deadline of its own. Without a policy, the action alone. */
export function concernAction(meta, policy) {
  const w = (k) => slaWindow(policy?.[k])
  if (!policy) return meta.action
  switch (meta.id) {
    case 'threat_intel': return `${meta.action}: investigate within ${w('compromise')}`
    case 'exposed_services': return `${meta.action}: within ${w('critical')} if critical, ${w('high')} if high`
    case 'identity': return `${meta.action}: review within ${w('review')}`
    case 'exploitable': return `${meta.action}: exploited flaws within ${w('kev_exposed')} if internet-facing, ${w('kev')} otherwise; others by severity`
    case 'new_devices': return `${meta.action}: review within ${w('review')}`
    default: return meta.action
  }
}

export const TONE = {
  critical: { text: 'text-red-400',    bg: 'bg-red-500/10',    border: 'border-red-500/40',    bar: 'rgb(var(--sev-critical))' },
  serious:  { text: 'text-orange-400', bg: 'bg-orange-500/10', border: 'border-orange-500/40', bar: 'rgb(var(--sev-high))' },
  warning:  { text: 'text-yellow-400', bg: 'bg-yellow-500/10', border: 'border-yellow-500/40', bar: 'rgb(var(--sev-medium))' },
  good:     { text: 'text-emerald-400', bg: 'bg-emerald-500/5', border: 'border-dark-700/50',  bar: 'rgb(var(--sev-low))' },
}

// The tiers of backend lib/alertRank.ts: why an alert is urgent, shown as SOC priorities P1 (most urgent) to P4.
// The priority number is (5 - tier) x 1000 + a 0-100 score, so the tier is read back from it. The hints give the
// default SLA targets (the SLA policy page has the tenant's own).
export const TIERS = {
  1: { tier: 1, p: 'P1', label: 'Compromise', hint: 'P1, possible compromise: threat intelligence seen on this device. Default SLA: respond within 1 hour, resolve within 24 hours', cls: 'bg-red-500/20 text-red-300 border-red-500/50' },
  2: { tier: 2, p: 'P2', label: 'Exploited',  hint: 'P2, known exploited: a vulnerability attackers are exploiting (CISA KEV or a MyCERT advisory). Default SLA: respond within 4 hours, resolve within 7 days if internet-facing, otherwise 14', cls: 'bg-orange-500/15 text-orange-300 border-orange-500/40' },
  3: { tier: 3, p: 'P3', label: 'Fix',        hint: 'P3, fix by severity. Default SLA: respond within 24 hours, resolve critical 15, high 30, medium 90, low 180 days', cls: 'bg-yellow-500/10 text-yellow-300 border-yellow-500/30' },
  4: { tier: 4, p: 'P4', label: 'Review',     hint: 'P4, review: a change or new device to confirm. Default SLA: respond within 72 hours, resolve within 7 days', cls: 'bg-dark-700 text-dark-300 border-dark-600' },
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

const clip = (s, n) => { const t = String(s ?? ''); return t.length > n ? `${t.slice(0, n - 1).trimEnd()}…` : t }

// The facts that pushed an alert up the queue, as short chips. `e` may be a
// queue row (asset_* fields) or a dashboard item (nested asset).
export function riskReasons(e) {
  const d = e.details ?? {}
  const exposed = e.asset_internet_facing ?? e.asset?.internet_facing
  const crit = e.asset_criticality ?? e.asset?.criticality
  const out = []
  if (isSighting(e)) out.push({ label: 'Contacted by this computer', tone: 'critical' })
  if (isCtiHit(e)) out.push({ label: `On threat intel: ${(d.sources ?? []).join(', ') || 'feed'}`, tone: 'critical' })
  // a service version with an exploited CVE (CISA KEV or MyCERT: workers/src/services/threatIntel.ts refreshServiceKev)
  if (e.event_type === 'vulnerable_service' && d.kev) out.push({ label: d.kev_count > 1 ? `${d.kev_count} actively exploited (CISA KEV / MyCERT)` : 'Actively exploited (CISA KEV / MyCERT)', tone: 'critical' })
  if (e.event_type === 'cti_match' && d.rule === 'R12') {
    if (d.exploited) out.push({ label: 'Exploited, per MyCERT', tone: 'critical' })
    // several copies: each has its own fixed version, listed in the evidence and the next step (no single "update to")
    if ((d.installed?.length ?? 1) === 1) out.push(d.fixed_version ? { label: `Fix: update to ${d.fixed_version} or later`, tone: 'good' } : { label: `Affected up to ${d.last_affected_version}`, tone: 'serious' })
  } else if (e.event_type === 'cti_match' && d.match_kind === 'watchlist') {
    out.push({ label: `Watched by: ${(d.sources ?? []).join(', ') || 'threat intel'}`, tone: 'serious' })
  }
  if (e.event_type === 'cve_detected' && d.has_cti_match) {
    const titles = Array.isArray(d.ti_event_titles) ? d.ti_event_titles : []
    if (d.kev) out.push({ label: d.kev_count > 1 ? `${d.kev_count} actively exploited (CISA KEV / MyCERT)` : 'Actively exploited (CISA KEV / MyCERT)', tone: 'critical' })
    // an advisory title can be a sentence: the chip keeps its start and the count, the full titles on hover
    if (titles.length) out.push({
      label: `In threat intel: ${clip(titles[0], 48)}${titles.length > 1 ? ` +${titles.length - 1}` : ''}`,
      title: titles.join('\n'), tone: 'critical',
    })
    if (!d.kev && !titles.length) out.push({ label: 'Named in threat intel', tone: 'critical' })
  }
  // MyCERT advisories that name this program in this version with no CVE to link them (rule R12 folded into the package
  // alert: workers/src/services/advisoryProducts.ts)
  const carried = e.event_type === 'cve_detected' && Array.isArray(d.advisories) ? d.advisories : []
  if (carried.length) {
    if (!d.kev && !d.kev_count && carried.some(a => a.exploited)) out.push({ label: 'Exploited, per MyCERT', tone: 'critical' })
    out.push({ label: `In threat intel: MyCERT ${carried.map(a => a.external_id).join(', ')}`, title: carried.map(a => a.title).join('\n'), tone: 'critical' })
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
  if (crit >= 8) out.push({ label: 'Asset of critical importance', tone: 'serious' })
  if (isPackageAlert(d)) {
    const malChip = !d.malware ? null : d.malware_scope === 'version'
      ? { label: 'Known malware: remove it', tone: 'critical' }
      : { label: 'Possible malware (name match): check it', tone: 'serious', title: 'A malware record covers every version of this name: it may be another product\'s own package of the same name' }
    // down: the chip lowers the rank (workers/src/lib/alertRank.ts halves a no-fix package's score), shown apart in WhyAlert
    if (!malChip) out.push(d.fix_to ? { label: `Fix: upgrade to ${d.fix_to}`, tone: 'good' } : { label: 'No fix available yet', tone: 'serious', down: !d.kev && !d.kev_count })
    const ai = aiTriageChip(d)
    if (ai) out.unshift(ai)                  // first: the list shows only a few chips
    if (malChip) out.unshift(malChip)
  } else if (Array.isArray(d.fix_versions) && d.fix_versions.length) out.push({ label: 'Fix available', tone: 'good' })
  return out
}

// The offline AI triage verdict on a package alert (workers/src/lib/aiTriage.ts), as a chip with its reason.
export const AI_EXPLOITABILITY = {
  likely: 'AI: likely exploitable here',
  needs_review: 'AI: needs review',
  unlikely_on_this_host: 'AI: unlikely exploitable here',
}
// run 'rule': the package knowledge rules (workers/src/lib/packageTriage.ts) judged it from the device's own facts, not a model
export const isRuleTriage = (t) => t?.run === 'rule'
export function aiTriageChip(d) {
  const t = d?.ai_triage
  if (!t || !AI_EXPLOITABILITY[t.exploitability]) return null
  const stale = t.cve_count != null && d.cve_count != null && t.cve_count !== d.cve_count
  const label = isRuleTriage(t) ? AI_EXPLOITABILITY[t.exploitability].replace(/^AI:/, 'Rule:') : AI_EXPLOITABILITY[t.exploitability]
  return {
    label: label + (stale && !isRuleTriage(t) ? ' (older than its CVEs)' : ''),
    tone: t.exploitability === 'likely' ? 'critical' : t.exploitability === 'needs_review' ? 'serious' : 'good',
    // an "unlikely here" verdict moves the alert to P4 at half score (lib/alertRank.ts), unless it is exploited
    down: t.exploitability === 'unlikely_on_this_host' && !d.kev && !d.kev_count,
    title: `${t.reason} (${t.confidence} confidence, ${t.model}, ${String(t.at ?? '').slice(0, 10)})`,
  }
}

// A threat feed matched something on the asset itself: possible compromise. A feed
// naming a CVE (KEV) is different: the flaw is exploited somewhere, so patch first.
// Must match workers/src/lib/concerns.ts and priority.ts.
// cti_match on watched software (rule R6) is exposure, not compromise.
// A threat-intel match on the device itself (an indicator seen or listed): a possible compromise. Not watched software,
// and not a vulnerable service's has_cti_match, which only says one of its CVEs is exploited somewhere
// (workers/src/lib/serviceIdentity.ts: kev > 0): an exploited flaw to patch, as workers/src/lib/concerns.ts counts it.
export function isCtiHit(e) {
  return e.event_type === 'cti_match' && e.details?.match_kind !== 'watchlist'
}

// Deadline from the playbook urgency, measured from first_seen.
export function dueInfo(e) {
  // The server's resolution SLA (lib/alertRank.ts, the tenant's own targets) when it sent one
  if (e.due_at) {
    const left = new Date(e.due_at).getTime() - Date.now()
    const h = Math.abs(left) / 3600000
    const t = h < 48 ? `${Math.max(1, Math.round(h))}h` : `${Math.round(h / 24)}d`
    return left < 0
      ? { label: `SLA breached ${t}`, overdue: true, soon: false }
      : { label: `SLA due in ${t}`, overdue: false, soon: e.due_status === 'due_soon' }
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

/** The response SLA of an open alert (the server's ack_status / ack_due_at): nothing once a person has responded. */
export function responseInfo(e) {
  if (!e.ack_due_at || !e.ack_status || e.ack_status === 'acknowledged') return null
  const left = new Date(e.ack_due_at).getTime() - Date.now()
  const h = Math.abs(left) / 3600000
  const t = h < 1 ? `${Math.max(1, Math.round(h * 60))}m` : h < 48 ? `${Math.round(h)}h` : `${Math.round(h / 24)}d`
  return e.ack_status === 'overdue'
    ? { label: `No response, ${t} late`, overdue: true, soon: false }
    : { label: `Respond in ${t}`, overdue: false, soon: e.ack_status === 'due_soon' }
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

// R12's installed copies with their own bound ("JDK 17.0.8 (affected up to 17.0.21) and JDK 21.0.1 (affected up to 21.0.13)")
export function r12Copies(d) {
  const list = Array.isArray(d.installed) && d.installed.length ? d.installed
    : [{ name: d.installed_name, version: d.installed_version, fixed_version: d.fixed_version, last_affected_version: d.last_affected_version }]
  const one = (c, ms) => `${c.name} ${c.version} (${c.fixed_version
    ? (ms ? `dibetulkan dalam ${c.fixed_version}` : `fixed in ${c.fixed_version}`)
    : (ms ? `terjejas sehingga ${c.last_affected_version}` : `affected up to ${c.last_affected_version}`)})`
  const join = (ms) => list.map((c) => one(c, ms)).join(ms ? ' dan ' : ' and ')
  return { many: list.length > 1, en: `${join(false)} ${list.length > 1 ? 'are' : 'is'}`, ms: join(true) }
}

function basePlaybook(e) {
  const d = e.details ?? {}
  const exposed = e.asset_internet_facing ?? e.asset?.internet_facing
  if (e.event_type === 'cti_match' && d.rule === 'R12') {
    const copies = r12Copies(d)
    return { urgency: d.exploited ? '≤72h' : 'Patch cycle', text: tr(
      `On this device ${copies.en} older than the version the advisory says is fixed. Update ${copies.many ? 'each' : 'it'} (most of these programs update themselves when restarted: check it did), or remove ${copies.many ? 'the ones' : 'it if it is'} not needed.${d.exploited ? ' MyCERT says the flaw is being exploited: do it now.' : ''} If this device runs another edition the advisory does not cover, mark the alert a false positive with that reason.`,
      `Pada peranti ini ${copies.ms} lebih lama daripada versi yang dinyatakan telah dibetulkan oleh nasihat itu. Kemas kini ${copies.many ? 'setiap satu' : 'program itu'} (kebanyakan program ini mengemas kini sendiri apabila dimulakan semula: pastikan ia berlaku), atau buang yang tidak diperlukan.${d.exploited ? ' MyCERT menyatakan kelemahan ini sedang dieksploitasi: lakukan sekarang.' : ''} Jika peranti ini menjalankan edisi lain yang tidak diliputi nasihat itu, tandakan amaran ini sebagai positif palsu dengan sebab tersebut.`) }
  }
  if (e.event_type === 'cti_match' && d.match_kind === 'watchlist') {
    return { urgency: '≤72h', text: tr(
      `Your threat intel watches ${d.indicator_value} and ${d.observed} is on this asset. Read the event's description, then update or remove the software, or mark it accepted risk if this version is not affected.`,
      `Perisikan ancaman anda memantau ${d.indicator_value} dan ${d.observed} terdapat pada aset ini. Baca keterangan peristiwa itu, kemudian kemas kini atau buang perisian tersebut, atau tandakan sebagai risiko diterima jika versi ini tidak terjejas.`) }
  }
  if (isMaliciousPackage(e) && d.match_scope === 'name') {
    return { urgency: 'Review', text: tr(
      `A package named ${d.package_name} (${d.ecosystem}) was published as malware${d.summary ? ` (${d.summary})` : ''}, under that name in any version: often a squat of a company's internal package name. The copy on this device may be something else with the same name, such as a VS Code extension or an in-house package. Find where it is installed and where it came from. If it was downloaded from the public registry, treat the device as compromised: isolate it, remove the package and rotate its secrets. If not, mark the alert a false positive.`,
      `Pakej bernama ${d.package_name} (${d.ecosystem}) telah diterbitkan sebagai perisian hasad${d.summary ? ` (${d.summary})` : ''}, dengan nama itu dalam apa-apa versi: selalunya meniru nama pakej dalaman sesebuah syarikat. Salinan dalam peranti ini mungkin sesuatu yang lain dengan nama yang sama, seperti sambungan VS Code atau pakej dalaman. Cari di mana ia dipasang dan dari mana asalnya. Jika ia dimuat turun daripada registri awam, anggap peranti itu telah diceroboh: asingkannya, buang pakej itu dan tukar rahsianya. Jika tidak, tandakan amaran ini sebagai positif palsu.`) }
  }
  if (isMaliciousPackage(e)) {
    return { urgency: 'Now', text: tr(
      `${d.package_name} ${d.package_version} (${d.ecosystem}) is a release published as malware${d.summary ? `: ${d.summary}` : ''}. Its install scripts may already have run on this device. Isolate it, find which project or program pulled the package in, remove it, and rotate any secrets the device holds (tokens, SSH keys, cloud credentials). Escalate to a senior analyst.`,
      `${d.package_name} ${d.package_version} (${d.ecosystem}) ialah keluaran yang diterbitkan sebagai perisian hasad${d.summary ? `: ${d.summary}` : ''}. Skrip pemasangannya mungkin telah dijalankan pada peranti ini. Asingkan peranti, cari projek atau program yang memasukkan pakej itu, buang pakej tersebut, dan tukar semua rahsia yang disimpan oleh peranti (token, kunci SSH, bukti kelayakan awan). Eskalasi kepada penganalisis kanan.`) }
  }
  if (isPublicAddressListed(e)) {
    const lists = (d.sources ?? []).join(', ') || tr('a blocklist', 'senarai sekatan')
    const c2 = (d.listings ?? []).some((l) => l.kind === 'c2')
    if (d.address_status !== 'ours') {
      return { urgency: 'Review', text: tr(
        `Your agents reach the internet from ${d.indicator_value}, and ${lists} lists it. First decide whose address it is (Network → Public addresses): a laptop at home or a shared campus network also reports addresses that are not the organisation's. Mark it ours to make this a firm alert, or not ours to close it.`,
        `Ejen anda menyambung ke Internet daripada ${d.indicator_value}, dan ${lists} menyenaraikannya. Tentukan dahulu milik siapa alamat itu (Network → Public addresses): komputer riba di rumah atau rangkaian kampus yang dikongsi juga melaporkan alamat yang bukan milik organisasi. Tandakan sebagai milik kita untuk menjadikan amaran ini muktamad, atau bukan milik kita untuk menutupnya.`) }
    }
    return { urgency: 'Now', text: tr(
      `The organisation's own address ${d.indicator_value} is listed by ${lists}${c2 ? ' as a command-and-control or malware server' : ''}. Something behind it is probably infected or misused: find which computer or port-forward makes the traffic (the firewall's outbound log for the listed time, the threat sightings of computers behind it), clean it up, then ask the list to remove the address.`,
      `Alamat milik organisasi sendiri ${d.indicator_value} disenaraikan oleh ${lists}${c2 ? ' sebagai pelayan kawalan (command-and-control) atau perisian hasad' : ''}. Kemungkinan besar ada sesuatu di sebaliknya yang dijangkiti atau disalah guna: cari komputer atau port-forward yang menghasilkan trafik itu (log keluar tembok api bagi masa yang tersenarai, pengesanan ancaman komputer di sebaliknya), bersihkannya, kemudian minta senarai itu membuang alamat tersebut.`) }
  }
  const sources = (d.sources ?? []).join(', ') || tr('threat intel', 'perisikan ancaman')
  if (isSighting(e) && d.matched_on === 'process') {
    return { urgency: 'Now', text: tr(
      `The program ${d.process ?? '(name unknown)'} running on this computer is a file ${sources} lists as malware (its file hash matches exactly). Isolate the computer from the network and escalate to a senior analyst. Do not delete the file before it is examined: note where it runs from, how it starts (services, scheduled tasks, Run keys) and when it arrived. If the listing is wrong (a legitimate tool listed by mistake), mark the alert a false positive.`,
      `Program ${d.process ?? '(nama tidak diketahui)'} yang berjalan pada komputer ini ialah fail yang disenaraikan oleh ${sources} sebagai perisian hasad (cincangan failnya sepadan sepenuhnya). Asingkan komputer daripada rangkaian dan eskalasi kepada penganalisis kanan. Jangan padam fail itu sebelum ia diperiksa: catat dari mana ia dijalankan, bagaimana ia bermula (perkhidmatan, tugas berjadual, kunci Run) dan bila ia tiba. Jika penyenaraian itu salah (alat yang sah tersenarai secara silap), tandakan amaran ini sebagai positif palsu.`) }
  }
  if (isSighting(e)) {
    const who = d.process
      ? tr(` Find ${d.process} on the computer: where it was installed from, and whether anyone expects it to run.`, ` Cari ${d.process} pada komputer: dari mana ia dipasang, dan sama ada sesiapa menjangka ia berjalan.`)
      : tr(' Find which program made it (the agent names the program only for connections).', ' Cari program yang membuatnya (ejen hanya menamakan program bagi sambungan).')
    const conn = d.matched_on === 'connection'
    return { urgency: 'Now', text: tr(
      `This computer ${conn ? 'connected to' : 'looked up'} ${d.observed ?? d.indicator_value}, which ${sources} lists as malicious. Isolate it from the network and escalate to a senior analyst.${who} If the contact is legitimate (a security tool, a sinkholed domain), mark the alert a false positive.`,
      `Komputer ini ${conn ? 'menyambung ke' : 'mencari'} ${d.observed ?? d.indicator_value}, yang disenaraikan oleh ${sources} sebagai berniat jahat. Asingkannya daripada rangkaian dan eskalasi kepada penganalisis kanan.${who} Jika hubungan itu sah (alat keselamatan, domain sinkhole), tandakan amaran ini sebagai positif palsu.`) }
  }
  if (isCtiHit(e)) {
    const what = e.event_type === 'cti_match' && d.observed ? tr(` (${d.observed} is listed by ${sources})`, ` (${d.observed} disenaraikan oleh ${sources})`) : ''
    return { urgency: 'Now', text: tr(
      `Treat as possible compromise${what}. Isolate the host from the network and escalate to a senior analyst before touching it.`,
      `Anggap sebagai kemungkinan pencerobohan${what}. Asingkan hos daripada rangkaian dan eskalasi kepada penganalisis kanan sebelum menyentuhnya.`) }
  }
  switch (e.event_type) {
    case 'cve_detected': {
      if (isPackageAlert(d)) return packagePlaybook(d, e.severity, exposed)
      const epss = d.epss_score ?? 0
      const fix = upgradePlan(d)
      const pkg = d.package_name ?? tr('the package', 'pakej itu')
      if (d.has_cti_match) {
        const titles = Array.isArray(d.ti_event_titles) ? d.ti_event_titles : []
        const why = d.kev ? tr("It is on CISA's Known Exploited Vulnerabilities list: attackers are using it now.", 'CVE ini tersenarai dalam Known Exploited Vulnerabilities CISA: penyerang sedang menggunakannya sekarang.')
          : titles.length ? tr(`Your threat intel names it ("${titles[0]}").`, `Perisikan ancaman anda menamakannya ("${titles[0]}").`) : tr('A threat feed names this CVE.', 'Suapan ancaman menamakan CVE ini.')
        return { urgency: '≤72h', text: tr(
          `${why} Patch ${pkg}${fix} first. If you cannot patch yet, restrict access to the host or remove the software.`,
          `${why} Pasang tampalan pada ${pkg}${fix} dahulu. Jika belum boleh, hadkan akses ke hos atau buang perisian itu.`) }
      }
      if (exposed || epss >= 0.1 || e.severity === 'critical') {
        return { urgency: '≤72h', text: tr(
          `Patch ${pkg}${fix}. Internet exposure or high exploit likelihood — do not wait for the patch cycle.`,
          `Pasang tampalan pada ${pkg}${fix}. Terdedah kepada Internet atau kemungkinan eksploitasi tinggi: jangan tunggu kitaran tampalan.`) }
      }
      return { urgency: 'Patch cycle', text: tr(`Schedule upgrade of ${pkg}${fix} in the next patch window.`, `Jadualkan naik taraf ${pkg}${fix} dalam tetingkap tampalan seterusnya.`) }
    }
    case 'os_patch_missing': {
      if (d.platform === 'linux') {
        return { urgency: 'Patch cycle', text: tr(
          `Install the ${d.updates} waiting security update${d.updates === 1 ? '' : 's'} from the distribution: sudo apt update && sudo apt upgrade (Red Hat family: sudo dnf upgrade --security), then restart if the kernel or core libraries changed. Turning on unattended-upgrades (dnf-automatic) keeps it current. The alert closes itself at the next inventory, and the SBOM's package alerts for the same packages close with it.`,
          `Pasang ${d.updates} kemas kini keselamatan yang sedang menunggu daripada pengedaran: sudo apt update && sudo apt upgrade (keluarga Red Hat: sudo dnf upgrade --security), kemudian mulakan semula jika kernel atau pustaka teras berubah. Menghidupkan unattended-upgrades (dnf-automatic) memastikannya sentiasa terkini. Amaran ini ditutup dengan sendirinya pada inventori seterusnya, dan amaran pakej SBOM bagi pakej yang sama turut ditutup.`) }
      }
      if (d.patch_status === 'unsupported') {
        return { urgency: '≤3d', text: tr(
          `This Windows version no longer receives security updates. Plan an upgrade to a supported version (Windows 10 22H2 needs Extended Security Updates). Until then, limit what the machine can reach.`,
          `Versi Windows ini tidak lagi menerima kemas kini keselamatan. Rancang naik taraf kepada versi yang disokong (Windows 10 22H2 memerlukan Extended Security Updates). Sementara itu, hadkan apa yang boleh dicapai oleh mesin ini.`) }
      }
      const kb = d.kb ? `KB${d.kb}` : tr('the latest cumulative update', 'kemas kini kumulatif terkini')
      return d.exploited || exposed
        ? { urgency: '≤72h', text: tr(
          `Install ${kb} through Windows Update and restart. It fixes ${d.exploited ? 'a CVE attackers are already using' : 'CVEs on an internet-facing machine'}, so do not wait for the patch cycle.`,
          `Pasang ${kb} melalui Windows Update dan mulakan semula. Ia membetulkan ${d.exploited ? 'CVE yang sudah digunakan oleh penyerang' : 'CVE pada mesin yang terdedah kepada Internet'}, jadi jangan tunggu kitaran tampalan.`) }
        : { urgency: 'Patch cycle', text: tr(
          `Install ${kb} through Windows Update and restart in the next patch window. One cumulative update fixes every CVE listed; the alert closes itself at the next inventory.`,
          `Pasang ${kb} melalui Windows Update dan mulakan semula dalam tetingkap tampalan seterusnya. Satu kemas kini kumulatif membetulkan semua CVE yang disenaraikan; amaran ini ditutup dengan sendirinya pada inventori seterusnya.`) }
    }
    case 'retired_active': {
      const lost = d.status === 'lost'
      // marked in the Inventory by a person (no register record): the status is set back there
      if (d.source === 'inventory') {
        const st = (d.status_label ?? d.status ?? 'retired').toLowerCase()
        return { urgency: lost ? '≤72h' : 'Patch cycle', text: lost
          ? tr(`This device is marked ${st} in the Inventory, yet it was seen on your network after that. Find it (its address and switch port are on the asset page), confirm who has it, and if it should not be there, take it off the network and reset its passwords and keys. If it was found, set its status back to In use on the asset page; the alert closes then.`,
            `Peranti ini ditandakan hilang atau dicuri dalam Inventori, tetapi ia dilihat dalam rangkaian anda selepas itu. Cari peranti itu (alamat dan port suisnya ada di halaman aset), sahkan siapa yang memegangnya, dan jika ia tidak sepatutnya berada di situ, keluarkannya daripada rangkaian dan tetapkan semula kata laluan serta kuncinya. Jika ia telah ditemui, kembalikan statusnya kepada Sedang digunakan di halaman aset; amaran ini ditutup ketika itu.`)
          : tr(`This device is marked ${st} in the Inventory, yet it was seen on your network after that. Either it was put back into use (set its status back on the asset page, and the alert closes) or it should have been wiped and disposed of: take it off the network and dispose of it properly.`,
            `Peranti ini ditandakan dilupuskan dalam Inventori, tetapi ia dilihat dalam rangkaian anda selepas itu. Sama ada ia telah digunakan semula (kembalikan statusnya di halaman aset, dan amaran ini ditutup) atau ia sepatutnya telah dipadam dan dilupuskan: keluarkannya daripada rangkaian dan lupuskannya dengan betul.`) }
      }
      const tool = d.tool ?? tr('The asset register', 'Daftar aset')
      const reg = d.tool ?? tr('the register', 'daftar itu')
      return { urgency: lost ? '≤72h' : 'Patch cycle', text: lost
        ? tr(`${tool} lists this device as ${d.status_label ?? 'lost or stolen'}, yet it is still on your network. Find it (its address and switch port are on the asset page), confirm who has it, and if it should not be there, take it off the network and reset its passwords and keys. If it was found, set its status back in ${reg}; the alert closes at the next sync.`,
          `${tool} menyenaraikan peranti ini sebagai ${d.status_label ?? 'hilang atau dicuri'}, tetapi ia masih berada dalam rangkaian anda. Cari peranti itu (alamat dan port suisnya ada di halaman aset), sahkan siapa yang memegangnya, dan jika ia tidak sepatutnya berada di situ, keluarkannya daripada rangkaian dan tetapkan semula kata laluan serta kuncinya. Jika ia telah ditemui, kembalikan statusnya dalam ${reg}; amaran ini ditutup pada penyegerakan seterusnya.`)
        : tr(`${tool} lists this device as ${d.status_label ?? 'retired'}, yet it is still on your network. Either it was put back into use (update its status in ${reg}, and the alert closes at the next sync) or it should have been wiped and disposed of: take it off the network and dispose of it properly.`,
          `${tool} menyenaraikan peranti ini sebagai ${d.status_label ?? 'dilupuskan'}, tetapi ia masih berada dalam rangkaian anda. Sama ada ia telah digunakan semula (kemas kini statusnya dalam ${reg}, dan amaran ini ditutup pada penyegerakan seterusnya) atau ia sepatutnya telah dipadam dan dilupuskan: keluarkannya daripada rangkaian dan lupuskannya dengan betul.`) }
    }
    case 'security_baseline': {
      const first = (d.failed_checks ?? []).slice(0, 3).map(c => c.label).join('; ')
      return { urgency: 'Patch cycle', text: tr(
        `This computer passes ${d.percent}% of the security-baseline checks; the organisation's target is ${d.target}%. Fix the failed checks listed below (each has its own instructions on the asset page)${first ? `, starting with: ${first}` : ''}. For many computers, apply the settings once through Group Policy, Intune or a configuration script. The alert closes itself at the next inventory that reaches the target.`,
        `Komputer ini lulus ${d.percent}% semakan garis dasar keselamatan; sasaran organisasi ialah ${d.target}%. Betulkan semakan yang gagal di bawah (setiap satu mempunyai arahan sendiri di halaman aset)${first ? `, bermula dengan: ${first}` : ''}. Bagi banyak komputer, gunakan tetapan itu sekali gus melalui Group Policy, Intune atau skrip konfigurasi. Amaran ini ditutup dengan sendirinya pada inventori seterusnya yang mencapai sasaran.`) }
    }
    case 'vulnerable_service': {
      const distro = d.outside_sbom
        ? tr(' It is not in the device\'s SBOM: look for a container (docker ps) or a hand-installed copy serving this port, and update its image or binary.',
          ' Ia tiada dalam SBOM peranti: cari kontena (docker ps) atau salinan yang dipasang secara manual yang melayani port ini, dan kemas kini imej atau fail binarinya.')
        : d.distro ? tr(` The banner names ${d.distro}: its packages often carry the fixes without changing the version, so check the installed package first (e.g. apt changelog / rpm -q --changelog).`,
          ` Banner menamakan ${d.distro}: pakejnya sering membawa pembetulan tanpa mengubah nombor versi, jadi semak pakej yang dipasang dahulu (cth. apt changelog / rpm -q --changelog).`) : ''
      const urgency = d.kev_count ? '≤72h' : e.severity === 'critical' ? '≤72h' : 'Patch cycle'
      const svc = `${d.product ?? tr('the service', 'perkhidmatan itu')}${d.version ? ` ${d.version}` : ''}`
      // an exploited CVE: patch first, not isolate (nothing says this device was attacked)
      const n = Number(d.kev_count ?? 0)
      const why = !d.kev ? '' : tr(
        `${n > 1 ? `${n} of its CVEs are` : 'One of its CVEs is'} exploited in the wild (CISA KEV / MyCERT): do this first. `,
        `${n > 1 ? `${n} daripada CVEnya` : 'Satu daripada CVEnya'} dieksploitasi secara aktif (CISA KEV / MyCERT): lakukan ini dahulu. `)
      return { urgency, text: tr(
        `${why}Update ${svc} on port ${d.port} to a version without these CVEs, or close the port if it is not needed.${distro} The alert closes itself when a scan sees a version without known CVEs.`,
        `${why}Kemas kini ${svc} pada port ${d.port} kepada versi tanpa CVE ini, atau tutup port itu jika tidak diperlukan.${distro} Amaran ini ditutup dengan sendirinya apabila imbasan melihat versi tanpa CVE yang diketahui.`) }
    }
    case 'exposure': {
      const urgency = e.severity === 'critical' ? '≤24h' : e.severity === 'high' ? '≤72h' : 'Patch cycle'
      // the fix text comes from the server's rule catalogue (workers/src/lib/exposureRules.ts), in English
      return { urgency, text: tr(
        `${d.fix ?? 'Remove the risky configuration.'} The alert closes itself when the next active scan of this device no longer sees it; if it is intended, mark it accepted risk.`,
        `${d.fix ?? 'Buang konfigurasi berisiko itu.'} Amaran ini ditutup dengan sendirinya apabila imbasan aktif seterusnya pada peranti ini tidak lagi melihatnya; jika ia memang dikehendaki, tandakan sebagai risiko diterima.`) }
    }
    case 'port_opened': {
      const svc = RISKY_PORTS[d.port]
      return svc
        ? { urgency: '≤24h', text: tr(
          `${svc} (port ${d.port}) is a commonly attacked service. Confirm with the asset owner; if not required, close it or firewall it to admin hosts only.`,
          `${svc} (port ${d.port}) ialah perkhidmatan yang sering diserang. Sahkan dengan pemilik aset; jika tidak diperlukan, tutup atau hadkannya dengan tembok api kepada hos pentadbir sahaja.`) }
        : { urgency: '≤3d', text: tr(
          `Confirm port ${d.port} is expected with the asset owner. If yes, accept the risk; if not, close it.`,
          `Sahkan dengan pemilik aset bahawa port ${d.port} memang dijangka. Jika ya, terima risikonya; jika tidak, tutup port itu.`) }
    }
    case 'port_closed':
      return { urgency: 'Review', text: tr('Check the service was intentionally stopped. If expected, accept the change to update the baseline.', 'Semak bahawa perkhidmatan itu sengaja dihentikan. Jika dijangka, terima perubahan itu untuk mengemas kini garis dasar.') }
    case 'new_device':
      return { urgency: '≤24h', text: tr('Identify the device from MAC vendor, hostname and open ports. If nobody can claim it within 24h, isolate it as a rogue device.', 'Kenal pasti peranti itu daripada vendor MAC, nama hos dan port terbuka. Jika tiada sesiapa menuntutnya dalam masa 24 jam, asingkannya sebagai peranti tidak sah.') }
    case 'version_downgrade':
      return { urgency: '≤24h', text: tr('Confirm whether this was a planned rollback. An unexplained downgrade can reintroduce old CVEs or indicate tampering.', 'Sahkan sama ada ini rollback yang dirancang. Penurunan versi yang tidak dapat dijelaskan boleh membawa semula CVE lama atau menandakan gangguan.') }
    case 'version_upgrade':
    case 'new_package':
    case 'removed_package':
      return { urgency: 'Review', text: tr('Match against a change ticket. If planned, accept the change to update the baseline.', 'Padankan dengan tiket perubahan. Jika dirancang, terima perubahan itu untuk mengemas kini garis dasar.') }
    case 'config_change':
      switch (d.changed_attribute) {
        case 'mac_address':
          return { urgency: '≤24h', text: tr('Same IP, different hardware. Check the switch port and DHCP logs — possible spoofing or an unrecorded hardware swap.', 'IP yang sama, perkakasan berbeza. Semak port suis dan log DHCP: kemungkinan penyamaran (spoofing) atau pertukaran perkakasan yang tidak direkodkan.') }
        case 'internet_facing':
          return d.to
            ? { urgency: 'Now', text: tr('Host became internet-facing. Confirm the firewall/NAT change was approved; if not, revert it immediately.', 'Hos menjadi terdedah kepada Internet. Sahkan perubahan tembok api/NAT telah diluluskan; jika tidak, kembalikannya dengan segera.') }
            : { urgency: 'Review', text: tr('Host is no longer internet-facing. Confirm this was intended and accept the change.', 'Hos tidak lagi terdedah kepada Internet. Sahkan ini memang dikehendaki dan terima perubahan itu.') }
        case 'firmware':
          return { urgency: '≤3d', text: tr('Network device firmware changed. Match against a change ticket and confirm the image is vendor-signed.', 'Perisian tegar peranti rangkaian berubah. Padankan dengan tiket perubahan dan sahkan imej itu ditandatangani oleh vendor.') }
        case 'hostname':
          return { urgency: 'Review', text: tr('Confirm the rename with the asset owner, then accept the change.', 'Sahkan penukaran nama dengan pemilik aset, kemudian terima perubahan itu.') }
        case 'local_admins':
          return { urgency: '≤24h', text: tr(
            `${Array.isArray(d.added) ? `${d.added.join(', ')} ${d.added.length === 1 ? 'is' : 'are'} now` : 'Another account is now'} a local administrator of this computer. Confirm who added it and why; an unexpected administrator is a common step after a break-in. If it is not needed, remove it; if it is, accept the change.`,
            `${Array.isArray(d.added) ? `${d.added.join(', ')} kini` : 'Satu lagi akaun kini'} pentadbir tempatan komputer ini. Sahkan siapa yang menambahnya dan sebabnya; pentadbir yang tidak dijangka ialah langkah biasa selepas pencerobohan. Jika tidak diperlukan, buangnya; jika diperlukan, terima perubahan itu.`) }
        default:
          return { urgency: 'Review', text: tr('Confirm the change was planned, then accept it or investigate.', 'Sahkan perubahan itu dirancang, kemudian terimanya atau siasat.') }
      }
    default:
      return { urgency: 'Review', text: tr('Review the evidence and decide: resolve, accept the risk, or mark as false positive.', 'Semak bukti dan putuskan: selesaikan, terima risiko, atau tandakan sebagai positif palsu.') }
  }
}

// An SBOM alert for one vulnerable package (its CVEs inside): what to do and by when.
function packagePlaybook(d, severity, exposed) {
  const n = d.cve_count ?? 0
  const fc = d.fixable_count ?? n
  const pkg = `${d.package_name ?? tr('the package', 'pakej itu')}${d.package_version ? ` ${d.package_version}` : ''}`
  const fix = d.fix_to ? ` ${tr('to', 'kepada')} ${d.fix_to}` : ''
  const rest = d.fix_to && d.no_fix_count
    ? tr(` ${d.no_fix_count} of its CVEs have no fix yet; they stay listed on this alert.`, ` ${d.no_fix_count} daripada CVE-nya belum ada pembetulan; ia kekal tersenarai dalam amaran ini.`) : ''
  const titles = Array.isArray(d.ti_event_titles) ? d.ti_event_titles : []
  if (d.malware && d.malware_scope !== 'version') {
    // the record covers every version of the name: maybe another product's own package of that name (Adobe's ngllibmanager)
    return { urgency: 'Review', text: tr(
      `A malicious package called ${d.package_name ?? 'this'} exists on a public registry, and something with that name is installed here. The record covers every version of the name, so this may be another product's own internal package of the same name (dependency confusion squats copy such names). Check where it is installed, its publisher and its signature: if it belongs to a product you use, mark this alert a false positive with that reason; if a project installed it from the registry, remove it and treat the computer as possibly compromised.`,
      `Pakej berniat jahat bernama ${d.package_name ?? 'ini'} wujud di repositori awam, dan sesuatu dengan nama itu dipasang di sini. Rekod itu meliputi setiap versi nama tersebut, jadi ini mungkin pakej dalaman produk lain yang sama nama (serangan dependency confusion meniru nama sebegini). Semak lokasi pemasangan, penerbit dan tandatangannya: jika ia milik produk yang anda gunakan, tandakan amaran ini sebagai positif palsu dengan sebab itu; jika projek memasangnya dari repositori, buang ia dan anggap komputer ini mungkin telah dikompromi.`) }
  }
  if (d.malware) {
    // a listed malicious release never gets a fix: it is removed, and the computer checked
    return { urgency: '≤24h', text: tr(
      `${pkg} is known malware: it was published to steal data or run an attacker's code. Remove it now (find which project or tool installed it, delete it and its lockfile entry), then treat this computer as possibly compromised: check for unknown startup items and change passwords used on it.`,
      `${pkg} ialah perisian hasad yang diketahui: ia diterbitkan untuk mencuri data atau menjalankan kod penyerang. Buang sekarang (cari projek atau alat yang memasangnya, padam ia dan entri lockfile-nya), kemudian anggap komputer ini mungkin telah dikompromi: semak item permulaan yang tidak dikenali dan tukar kata laluan yang digunakan padanya.`) }
  }
  if (d.kev) {
    return { urgency: '≤72h', text: tr(
      `${d.kev_count > 1 ? `${d.kev_count} of its CVEs are` : 'One of its CVEs is'} on CISA's Known Exploited Vulnerabilities list: attackers are using ${d.kev_count > 1 ? 'them' : 'it'} now. Upgrade ${pkg}${fix} first; if you cannot yet, restrict access to the host or remove the software.${rest}`,
      `${d.kev_count > 1 ? `${d.kev_count} daripada CVE-nya` : 'Satu daripada CVE-nya'} tersenarai dalam Known Exploited Vulnerabilities CISA: penyerang sedang menggunakannya sekarang. Naik taraf ${pkg}${fix} dahulu; jika belum boleh, hadkan akses ke hos atau buang perisian itu.${rest}`) }
  }
  if (!d.fix_to) {
    return { urgency: 'Patch cycle', text: tr(
      `No fixed version of ${pkg} is published yet for its ${n} CVE${n === 1 ? '' : 's'}. Check the vendor's advisory for a workaround, limit who can reach the software, and watch for an update: the alert shows the fix as soon as one appears.`,
      `Belum ada versi ${pkg} yang membetulkan ${n} CVE-nya. Semak nasihat vendor untuk penyelesaian sementara, hadkan siapa yang boleh mencapai perisian itu, dan pantau kemas kini: amaran ini menunjukkan pembetulan sebaik sahaja ia tersedia.`) }
  }
  if (d.has_cti_match && titles.length) {
    return { urgency: '≤72h', text: tr(
      `Your threat intel names a CVE of this package ("${titles[0]}"). Upgrade ${pkg}${fix} first.${rest}`,
      `Perisikan ancaman anda menamakan satu CVE pakej ini ("${titles[0]}"). Naik taraf ${pkg}${fix} dahulu.${rest}`) }
  }
  if (exposed || (d.max_epss ?? 0) >= 0.1 || severity === 'critical') {
    return { urgency: '≤72h', text: tr(
      `Upgrade ${pkg}${fix}: it fixes ${fc} of its ${n} CVE${n === 1 ? '' : 's'}. Internet exposure or high exploit likelihood — do not wait for the patch cycle.${rest}`,
      `Naik taraf ${pkg}${fix}: ia membetulkan ${fc} daripada ${n} CVE-nya. Terdedah kepada Internet atau kemungkinan eksploitasi tinggi: jangan tunggu kitaran tampalan.${rest}`) }
  }
  return { urgency: 'Patch cycle', text: tr(
    `Schedule the upgrade of ${pkg}${fix} in the next patch window: it fixes ${fc} of its ${n} CVE${n === 1 ? '' : 's'}.${rest} The alert closes itself when the next SBOM no longer finds them.`,
    `Jadualkan naik taraf ${pkg}${fix} dalam tetingkap tampalan seterusnya: ia membetulkan ${fc} daripada ${n} CVE-nya.${rest} Amaran ini ditutup dengan sendirinya apabila SBOM seterusnya tidak lagi menemuinya.`) }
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
  const to = tr('to', 'kepada')
  if (versions.length <= 1) return ` ${to} ${[...byTarget.keys()][0]}`
  const parts = [...byTarget].sort(([a], [b]) => compareVer(a, b)).map(([target, from]) => `${versionList(from)} ${to} ${target}`)
  const unfixed = versions.filter(v => !fixFor(v.version, v.fix_versions)).map(v => v.version)
  return ` (${parts.join('; ')}${unfixed.length ? `; ${versionList(unfixed)}: ${tr('no fix yet', 'belum ada pembetulan')}` : ''})`
}

/** The playbook's urgency as shown (the keys stay English: URGENCY_HOURS) */
export const urgencyLabel = (u) => tr(u, { 'Now': 'Sekarang', 'Patch cycle': 'Kitaran tampalan', 'Review': 'Semak' }[u] ?? u)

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
