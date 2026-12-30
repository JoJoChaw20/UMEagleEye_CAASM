// The sentences of the reports (lib/reportActions.ts) in English and Bahasa Melayu. English is
// worded exactly as before; the Malay follows docs/i18n/glossary-ms.md (CVE, EPSS, CVSS, SBOM, KEV kept as is;
// Malay has no plural "s"). Tested by storyText.test.ts.
import type { Lang } from './language'

const s = (n: number) => (n === 1 ? '' : 's')
const SEV_MS: Record<string, string> = { critical: 'kritikal', high: 'tinggi', medium: 'sederhana', low: 'rendah' }
// the asset statuses' labels (lib/sourceChecks.ts STATUS_LABEL) in Malay
const MS_STATUS: Record<string, string> = { Retired: 'dilupuskan', 'Lost or stolen': 'hilang atau dicuri', Disposed: 'dibuang' }

export interface StoryText {
  unknownAsset: string
  overdue: (days: number) => string
  inHours: (h: number) => string
  upgrade: (pkg: string, to: string, n: number) => string
  mitigate: (pkg: string, n: number) => string
  portOpened: (port: unknown, proto: unknown) => string
  newDevice: string
  ctiMatch: string
  vulnerableService: (product: string, version: string, port: unknown, cves: unknown, kev: unknown) => string
  exposure: (title: string, port: unknown, fix: string) => string
  linuxUpdates: (n: unknown) => string
  windowsUpdates: (kb: string | null) => string
  baseline: (failed: unknown, percent: unknown, target: unknown) => string
  retiredActive: (tool: string, status: string) => string
  /** marked retired, lost or disposed in the Inventory (no register) */
  retiredMarked: (status: string) => string
  downgrade: (attr: string, from?: unknown, to?: unknown) => string
  configChange: (attr?: unknown) => string
  review: (type: string) => string
  why: { kev: string; intel: string; patchExploited: string; internet: string; critical: (c: number) => string; severity: (sev: string) => string
    /** EPSS and CVSS in plain words (the reports keep the acronyms out of their main text) */
    epss: (pct: number) => string; cvss: (score: number) => string }
  headline: {
    kev: (n: number) => string
    intel: (n: number) => string
    exposed: (n: number) => string
    critical: (parts: string[], c: number, h: number, a: number) => string
    elevated: (c: number, h: number, a: number) => string
    stable: string
  }
  blindSpot: (missing: number, total: number) => string
}

const EN: StoryText = {
  unknownAsset: 'unknown asset',
  overdue: (d) => `SLA breached ${d} day${s(d)} ago`,
  inHours: (h) => `in ${h} hours`,
  upgrade: (pkg, to, n) => `Upgrade ${pkg} to ${to} (fixes ${n} CVE${s(n)})`,
  mitigate: (pkg, n) => `Mitigate ${pkg}: no fixed version yet (${n} CVE${s(n)})`,
  portOpened: (port, proto) => `Review new open port ${port ?? '?'}/${proto ?? 'tcp'}: close it or accept it`,
  newDevice: 'Identify the new device and give it an owner, or isolate it',
  ctiMatch: 'Investigate the threat-intelligence match on this host',
  vulnerableService: (product, version, port, cves, kev) => `Update ${product}${version ? ` ${version}` : ''} on port ${port ?? '?'} (${cves ?? '?'} known CVEs${kev ? `, ${kev} exploited` : ''})`,
  exposure: (title, port, fix) => `${title || 'Fix the exposure'} on port ${port ?? '?'}: ${fix}`,
  linuxUpdates: (n) => `Install the ${n != null ? `${n} ` : ''}waiting Linux security updates (apt upgrade / dnf upgrade --security)`,
  windowsUpdates: (kb) => `Install the missing Windows updates${kb ? ` (latest ${kb})` : ''}`,
  baseline: (failed, percent, target) => `Fix the ${failed ?? '?'} failed security-baseline checks (${percent ?? '?'}% against a ${target ?? '?'}% target)`,
  retiredActive: (tool, status) => `Find out why a device ${tool} lists as ${status} is still on the network, then update the register or remove the device`,
  retiredMarked: (status) => `Find out why a device marked ${status.toLowerCase()} in the Inventory is still on the network, then set its status back or remove the device`,
  downgrade: (attr, from, to) => `Check the downgrade of ${attr}${from ? ` from ${from} to ${to}` : ''}`,
  configChange: (attr) => attr === 'local_admins' ? 'Confirm who added the new local administrator, and remove it if it is not needed'
    : `Review the configuration change${attr ? ` (${String(attr).replaceAll('_', ' ')})` : ''}`,
  review: (type) => `Review the ${type.replace(/_/g, ' ')} alert`,
  why: {
    kev: 'exploited in the wild (CISA KEV)', intel: 'named by threat intelligence', patchExploited: 'missing fixes include exploited CVEs',
    internet: 'internet-facing', critical: () => 'asset of critical importance', severity: (sev) => `${sev} severity`,
    epss: (pct) => `high chance of attack (${pct}%)`, cvss: (score) => `severity ${score} of 10`,
  },
  headline: {
    kev: (n) => `${n} alert${n === 1 ? ' is' : 's are'} on CVEs exploited in the wild`,
    intel: (n) => `${n} alert${n === 1 ? ' shows' : 's show'} threat intelligence seen on a host`,
    exposed: (n) => `${n} internet-facing asset${n === 1 ? ' has' : 's have'} critical or high alerts`,
    critical: (parts, c, h, a) => `Act now: ${parts.join('; ')}. ${c} critical and ${h} high alerts are open on ${a} assets.`,
    elevated: (c, h, a) => `Needs attention: ${c} critical and ${h} high alerts are open on ${a} assets; none is known to be exploited or internet-facing.`,
    stable: 'Stable: no critical or high alerts are open.',
  },
  blindSpot: (missing, total) => `${missing} of ${total} assets are not CVE-checked (no SBOM), so their vulnerabilities are not in these numbers.`,
}

const MS: StoryText = {
  unknownAsset: 'aset tidak dikenali',
  overdue: (d) => `SLA dilanggar ${d} hari lalu`,
  inHours: (h) => `dalam ${h} jam`,
  upgrade: (pkg, to, n) => `Naik taraf ${pkg} kepada ${to} (membetulkan ${n} CVE)`,
  mitigate: (pkg, n) => `Kurangkan risiko ${pkg}: belum ada versi yang membetulkannya (${n} CVE)`,
  portOpened: (port, proto) => `Semak port terbuka baharu ${port ?? '?'}/${proto ?? 'tcp'}: tutup atau terima`,
  newDevice: 'Kenal pasti peranti baharu itu dan tetapkan pemiliknya, atau asingkannya',
  ctiMatch: 'Siasat padanan perisikan ancaman pada hos ini',
  vulnerableService: (product, version, port, cves, kev) => `Kemas kini ${product}${version ? ` ${version}` : ''} pada port ${port ?? '?'} (${cves ?? '?'} CVE diketahui${kev ? `, ${kev} dieksploitasi` : ''})`,
  exposure: (title, port, fix) => `Betulkan pendedahan pada port ${port ?? '?'}${title ? ` (${title})` : ''}${fix ? `: ${fix}` : ''}`,
  linuxUpdates: (n) => `Pasang ${n != null ? `${n} ` : ''}kemas kini keselamatan Linux yang sedang menunggu (apt upgrade / dnf upgrade --security)`,
  windowsUpdates: (kb) => `Pasang kemas kini Windows yang tertinggal${kb ? ` (terkini ${kb})` : ''}`,
  baseline: (failed, percent, target) => `Betulkan ${failed ?? '?'} semakan garis dasar keselamatan yang gagal (${percent ?? '?'}% berbanding sasaran ${target ?? '?'}%)`,
  retiredActive: (tool, status) => `Ketahui sebab peranti yang disenaraikan oleh ${tool} sebagai ${status} masih berada dalam rangkaian, kemudian kemas kini daftar atau keluarkan peranti itu`,
  retiredMarked: (status) => `Ketahui sebab peranti yang ditandakan ${MS_STATUS[status] ?? status.toLowerCase()} dalam Inventori masih berada dalam rangkaian, kemudian kembalikan statusnya atau keluarkan peranti itu`,
  downgrade: (attr, from, to) => `Semak penurunan versi ${attr}${from ? ` daripada ${from} kepada ${to}` : ''}`,
  configChange: (attr) => attr === 'local_admins' ? 'Sahkan siapa yang menambah pentadbir tempatan baharu itu, dan buangnya jika tidak diperlukan'
    : `Semak perubahan konfigurasi${attr ? ` (${String(attr).replaceAll('_', ' ')})` : ''}`,
  review: (type) => `Semak amaran ${type.replace(/_/g, ' ')}`,
  why: {
    kev: 'dieksploitasi secara aktif (CISA KEV)', intel: 'dinamakan oleh perisikan ancaman', patchExploited: 'kemas kini yang tertinggal termasuk CVE yang dieksploitasi',
    internet: 'terdedah kepada Internet', critical: () => 'aset berkepentingan kritikal', severity: (sev) => `keterukan ${SEV_MS[sev] ?? sev}`,
    epss: (pct) => `peluang diserang tinggi (${pct}%)`, cvss: (score) => `keterukan ${score} daripada 10`,
  },
  headline: {
    kev: (n) => `${n} amaran melibatkan CVE yang dieksploitasi secara aktif`,
    intel: (n) => `${n} amaran menunjukkan perisikan ancaman dikesan pada hos`,
    exposed: (n) => `${n} aset yang terdedah kepada Internet mempunyai amaran kritikal atau tinggi`,
    critical: (parts, c, h, a) => `Bertindak sekarang: ${parts.join('; ')}. ${c} amaran kritikal dan ${h} amaran tinggi masih terbuka pada ${a} aset.`,
    elevated: (c, h, a) => `Perlu perhatian: ${c} amaran kritikal dan ${h} amaran tinggi masih terbuka pada ${a} aset; tiada satu pun diketahui dieksploitasi atau terdedah kepada Internet.`,
    stable: 'Stabil: tiada amaran kritikal atau tinggi yang terbuka.',
  },
  blindSpot: (missing, total) => `${missing} daripada ${total} aset tidak disemak untuk CVE (tiada SBOM), jadi kerentanannya tidak termasuk dalam angka ini.`,
}

export const storyText = (lang: Lang): StoryText => (lang === 'ms' ? MS : EN)
