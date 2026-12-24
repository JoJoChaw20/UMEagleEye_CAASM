/**
 * advisoryKit.ts — PURE helpers for AI advisories (no DB, no network).
 *
 * Design: code owns the FACTS (versions, KEV/EPSS flags, commands, source links,
 * urgency); the model only writes prose around them. The same facts drive a
 * rule-based advisory, so a useful advisory exists even with no AI key or when the
 * AI call fails. Everything here is free and offline.
 *
 * The advisory is stored in the existing text columns with labelled lines, so older
 * readers (chatbot, dashboard, PDF) keep working and no migration is needed:
 *
 *   1. step            <- numbered steps (what every reader already parses)
 *   Why now: ...
 *   Command: ...       <- repeatable
 *   Verify: ...
 *   Rollback: ...
 *   Confidence: High - reason
 *   Sources: label url | label url
 *   Basis: AI + NVD, OSV | Rule-based
 */
import { fixTarget } from './fixTarget'
import { SLA_DEFAULTS } from './alertRank'
import { unsafeRecommendations } from '../kg/safety'

// ── Untrusted text ───────────────────────────────────────────────
// Hostnames, banners, DHCP names and package names come off the network and can be
// attacker-controlled. They only ever reach the model as quoted JSON data.
export function sanitizeText(value: unknown, max = 160): string {
  return String(value ?? '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max)
}

/** A package name / version safe to show inside a shell command (else null). */
export function safeToken(value: unknown): string | null {
  const s = String(value ?? '').trim()
  return /^[A-Za-z0-9][A-Za-z0-9._+:@/~-]{0,127}$/.test(s) ? s : null
}

export const cleanVersion = (v: string) => v.trim().replace(/^[^\d]+/, '')

// ── Commands per package ecosystem (Syft package types) ──────────
export interface CommandSet { upgrade: string[]; verify: string | null; rollback: string | null; note?: string }

export function commandsFor(args: {
  packageType: string | null; pkg: string | null; installed: string | null; to: string | null; windows: boolean
}): CommandSet {
  const type = (args.packageType ?? '').toLowerCase()
  const pkg = safeToken(args.pkg)
  const to = safeToken(args.to ? cleanVersion(args.to) : null)
  const was = safeToken(args.installed ? cleanVersion(args.installed) : null)
  if (!pkg) return { upgrade: [], verify: null, rollback: null }

  switch (type) {
    case 'deb':
      return { upgrade: [`sudo apt update && sudo apt install --only-upgrade ${pkg}`], verify: `dpkg -l ${pkg}`,
               rollback: was ? `sudo apt install ${pkg}=${was}` : null }
    case 'rpm':
      return { upgrade: [`sudo dnf upgrade ${pkg}`], verify: `rpm -q ${pkg}`,
               rollback: `sudo dnf history undo last` }
    case 'apk':
      return { upgrade: [`apk update && apk upgrade ${pkg}`], verify: `apk info -v ${pkg}`, rollback: null }
    case 'python':
      return { upgrade: [to ? `pip install --upgrade "${pkg}>=${to}"` : `pip install --upgrade ${pkg}`],
               verify: `pip show ${pkg}`, rollback: was ? `pip install "${pkg}==${was}"` : null }
    case 'npm':
      return { upgrade: [to ? `npm install ${pkg}@${to}` : `npm update ${pkg}`], verify: `npm ls ${pkg}`,
               rollback: was ? `npm install ${pkg}@${was}` : null }
    case 'go-module':
      return { upgrade: [to ? `go get ${pkg}@v${to} && go mod tidy` : `go get -u ${pkg} && go mod tidy`],
               verify: `go list -m ${pkg}`, rollback: was ? `go get ${pkg}@v${was}` : null }
    case 'gem':
      return { upgrade: [`bundle update ${pkg}`], verify: `bundle list | grep ${pkg}`, rollback: null }
    case 'nuget':
    case 'dotnet':
      return { upgrade: [to ? `dotnet add package ${pkg} --version ${to}` : `dotnet add package ${pkg}`],
               verify: `dotnet list package`, rollback: was ? `dotnet add package ${pkg} --version ${was}` : null }
    case 'rust-crate':
      return { upgrade: [to ? `cargo update -p ${pkg} --precise ${to}` : `cargo update -p ${pkg}`],
               verify: `cargo tree -i ${pkg}`, rollback: null }
    case 'php-composer':
      return { upgrade: [`composer update ${pkg}`], verify: `composer show ${pkg}`, rollback: null }
    case 'java-archive':
    case 'maven':
      return { upgrade: [], verify: null, rollback: null,
               note: `Raise the ${pkg} dependency${to ? ` to ${to}` : ''} in pom.xml or build.gradle and rebuild; also replace any bundled copy of the JAR.` }
    default:
      return { upgrade: [], verify: null, rollback: null,
               note: args.windows
                 ? `Update ${pkg} with its installer or winget (winget upgrade --id <package id>), then restart the application.`
                 : `Update ${pkg} with the vendor's installer or your package manager.` }
  }
}

// ── Urgency ──────────────────────────────────────────────────────
export interface Urgency { level: 'now' | 'soon' | 'planned'; window: string; reasons: string[] }

export function urgencyFor(f: {
  kev: boolean; threatIntel: boolean; epss: number | null; cvss: number | null
  internetFacing: boolean; criticality: number | null; severity: string
}): Urgency {
  const reasons: string[] = []
  if (f.threatIntel) reasons.push('named by threat intelligence')
  if (f.kev) reasons.push('on CISA Known Exploited Vulnerabilities')
  if ((f.epss ?? 0) >= 0.1) reasons.push(`EPSS ${Math.round((f.epss ?? 0) * 100)}% chance of exploitation in 30 days`)
  if (f.internetFacing) reasons.push('the asset is internet-facing')
  if ((f.criticality ?? 0) >= 8) reasons.push('the asset is of critical importance')
  if (f.cvss != null && f.cvss >= 9) reasons.push(`CVSS ${f.cvss}`)

  // The windows are the default fix-time targets (lib/alertRank.ts), so an advisory and the
  // alert's due date say the same thing.
  if (f.threatIntel) return { level: 'now', window: `investigate ${within(SLA_DEFAULTS.compromise)}`, reasons }
  if (f.kev) return { level: 'now', window: within(f.internetFacing ? SLA_DEFAULTS.kev_exposed : SLA_DEFAULTS.kev), reasons }
  const sev = (['critical', 'high', 'medium', 'low'] as const).find((s) => s === f.severity) ?? 'low'
  const severe = sev === 'critical' || sev === 'high'
  if ((f.epss ?? 0) >= 0.1 || (f.internetFacing && severe) || ((f.criticality ?? 0) >= 8 && severe)) {
    return { level: 'soon', window: within(SLA_DEFAULTS[sev]), reasons }
  }
  return { level: severe ? 'soon' : 'planned', window: within(SLA_DEFAULTS[sev]), reasons }
}

/** A malware package alert: a listed bad release is investigated at once, like a compromise; a name-only record
 *  (possibly another product's package of the same name) keeps the normal urgency for its severity. */
export function malwareUrgency(scope: 'version' | 'name', base: Parameters<typeof urgencyFor>[0]): Urgency {
  const normal = urgencyFor(base)
  if (scope === 'name') return normal
  return { level: 'now', window: `investigate ${within(SLA_DEFAULTS.compromise)}`, reasons: ['the installed release is listed as malicious', ...normal.reasons] }
}

/** A MyCERT (R12) alert: MyCERT's own "exploited" flag makes it urgent, said as MyCERT, never as the CISA KEV list. */
export function mycertUrgency(exploited: boolean, base: Parameters<typeof urgencyFor>[0]): Urgency {
  const normal = urgencyFor({ ...base, kev: false, threatIntel: false })
  if (!exploited) return normal
  return { level: 'now', window: within(base.internetFacing ? SLA_DEFAULTS.kev_exposed : SLA_DEFAULTS.kev), reasons: ['MyCERT reports attackers are already using it', ...normal.reasons] }
}

/** "within 24 hours", "within 14 days" */
function within(hours: number): string {
  return hours < 48 ? `within ${hours} hours` : `within ${Math.round(hours / 24)} days`
}

// ── Facts handed to the model and to the rule-based writer ───────
export interface AdvisoryFacts {
  eventType: string
  severity: string
  asset: { label: string; type: string; os: string | null; owner: string | null; criticality: number | null
           internetFacing: boolean; windows: boolean; ports: number[] }
  neighbours: { total: number; critical: number }
  cve?: {
    id: string; pkg: string | null; packageType: string | null; installed: string | null
    cvss: number | null; epss: number | null; kev: boolean; threatIntel: boolean; tiTitles: string[]
    cwe: string[]; description: string | null
    group: { openCves: number; kevCves: number; fixTo: string | null; fixedCount: number; noFixCount: number }
    /** every CVE of the package alert (the advisory may name any of them) */
    all?: string[]
    nvd?: { vector: string | null; attackVector: string | null; complexity: string | null
            privileges: string | null; userInteraction: string | null; published: string | null }
    osv?: { summary: string | null; aliases: string[] }
    /** the package itself is malicious (rule R8): fixed rule-based steps, no AI, no automatic action */
    malware?: { scope: 'version' | 'name'; ids: string[] }
  }
  /** a MyCERT advisory names this program version (rule R12): exposure, not compromise */
  mycert?: MycertFacts
  other: Record<string, unknown>
  urgency: Urgency
  commands: CommandSet
  sources: Array<{ label: string; url: string }>
}

export interface MycertFacts {
  title: string; product: string; installedName: string; installedVersion: string | null
  fixedVersion: string | null; lastAffectedVersion: string | null
  /** every installed copy, each with its own target ("version 24.1 or later", "a version newer than 21.0.9") */
  copies: Array<{ label: string; target: string }>; exploited: boolean
  url: string | null; line: string | null
}

const MYCERT_URL = 'https://www.mycert.org.my/'
const str = (v: unknown, max: number): string | null => (typeof v === 'string' && v.trim() ? sanitizeText(v, max) || null : null)
/** A malware advisory id safe to put in a link (MAL-2022-4848, GHSA-qrq6-47g6-mmq7). */
export const MALWARE_ID = /^[A-Z]+-[A-Za-z0-9-]+$/

/** "version 24.1 or later", "a version newer than 17.0.17", or the maker's latest when neither is known */
export function mycertTarget(fixed: string | null, lastAffected: string | null): string {
  return fixed ? `version ${fixed} or later` : lastAffected ? `a version newer than ${lastAffected}` : 'the latest version from its maker'
}

/** The malware scope of a package alert (lib/packageAlerts.ts details.malware / malware_scope), or null. A malware
 *  alert with a missing or unknown scope counts as a name-only match, as lib/alertRank.ts ranks it. */
export function malwareScopeOf(details: Record<string, unknown>): 'version' | 'name' | null {
  if (details.malware !== true) return null
  return details.malware_scope === 'version' ? 'version' : 'name'
}

/** An alert about a malicious package: a package alert flagged malware, or the R8 cti_match (match_kind 'malicious_package'). */
export const isMalwareAlertDetails = (details: Record<string, unknown> | null | undefined): boolean =>
  !!details && (details.malware === true || details.match_kind === 'malicious_package')

/** The package facts of an R8 malicious-package alert (lib/maliciousPackages.ts malDetails), shaped like a package
 *  alert's so the same malware advice applies; undefined for any other alert. */
export function malwarePackageFactsOf(details: Record<string, unknown>): NonNullable<AdvisoryFacts['cve']> | undefined {
  if (details.match_kind !== 'malicious_package') return undefined
  const pkg = str(details.package_name, 80)
  if (!pkg) return undefined
  const ids = (Array.isArray(details.advisory_ids) ? details.advisory_ids : [])
    .filter((id): id is string => typeof id === 'string' && MALWARE_ID.test(id)).slice(0, 3)
  return {
    id: ids[0] ?? 'malware', pkg, packageType: str(details.ecosystem, 40), installed: str(details.package_version, 40),
    cvss: null, epss: null, kev: false, threatIntel: false, tiTitles: [], cwe: [], description: str(details.summary, 300),
    group: { openCves: 0, kevCves: 0, fixTo: null, fixedCount: 0, noFixCount: 0 },
    malware: { scope: details.match_scope === 'version' ? 'version' : 'name', ids },
  }
}

/** The MyCERT facts of an R12 alert (lib/advisoryProducts.ts r12Details), read by name, so no detail is cut off.
 *  Any R12 alert gets them, even with a missing title or name, so it never falls to the indicator-match advice. */
export function mycertFactsOf(details: Record<string, unknown>): MycertFacts | undefined {
  if (details.rule !== 'R12') return undefined
  const titles = Array.isArray(details.ti_event_titles) ? details.ti_event_titles : []
  const installed = Array.isArray(details.installed) ? details.installed as Array<Record<string, unknown>> : []
  const advisoryId = str(String(details.indicator_value ?? '').split(':')[0], 60)
  const title = str(titles[0], 160) ?? `MyCERT advisory ${advisoryId ?? ''}`.trim()
  const installedName = str(details.installed_name, 80) ?? str(installed[0]?.name, 80) ?? str(details.product, 80) ?? 'the program'
  const fixedVersion = str(details.fixed_version, 40)
  const lastAffectedVersion = str(details.last_affected_version, 40)
  const copies = installed
    .map(c => ({ label: str(`${c?.name ?? ''} ${c?.version ?? ''}`, 80), target: mycertTarget(str(c?.fixed_version, 40), str(c?.last_affected_version, 40)) }))
    .filter((c): c is { label: string; target: string } => !!c.label)
    .slice(0, 10)
  const url = typeof details.advisory_url === 'string' && details.advisory_url.startsWith(MYCERT_URL) ? sanitizeText(details.advisory_url, 200) : null
  return {
    title, product: str(details.product, 80) ?? installedName, installedName,
    installedVersion: str(details.installed_version, 40), fixedVersion, lastAffectedVersion,
    copies, exploited: details.exploited === true, url: url || null, line: str(details.advisory_line, 300),
  }
}

/** Malware advisories are written by the rules only: the AI is never asked. */
export const usesAi = (f: AdvisoryFacts): boolean => !f.cve?.malware
export const MALWARE_BASIS = 'Rule-based (malware: fixed steps)'

export function buildSources(cve: AdvisoryFacts['cve'] | undefined, extra: Array<{ label: string; url: string }> = []) {
  const out: Array<{ label: string; url: string }> = []
  if (cve) {
    out.push({ label: cve.id, url: `https://nvd.nist.gov/vuln/detail/${cve.id}` })
    if (cve.kev) out.push({ label: 'CISA KEV catalog', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' })
    if (cve.epss != null) out.push({ label: 'EPSS', url: `https://api.first.org/data/v1/epss?cve=${cve.id}` })
    for (const a of (cve.osv?.aliases ?? []).filter(x => /^GHSA-/.test(x)).slice(0, 1)) {
      out.push({ label: a, url: `https://github.com/advisories/${a}` })
    }
  }
  for (const e of extra) if (!out.some(o => o.url === e.url)) out.push(e)
  return out.slice(0, 6)
}

// ── Rule-based advisory (no AI) ──────────────────────────────────
export interface AdvisoryDraft {
  summary: string
  steps: string[]
  whyNow: string | null
  verify: string | null
  rollback: string | null
  confidence: { level: 'High' | 'Medium' | 'Low'; reason: string }
  /** the expert note of each step, by index ('' for none): the technical detail kept out of the plain step text */
  stepNotes?: string[]
}

const UPPER = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)
/** Plain step text for anyone, and the technical detail for the expert note under it. */
type PlainStep = [text: string, note: string]
const split = (pairs: PlainStep[]) => ({ steps: pairs.map(p => p[0]), stepNotes: pairs.map(p => p[1]) })
const JAVA_TYPES = new Set(['java-archive', 'maven'])

export function ruleBasedDraft(f: AdvisoryFacts): AdvisoryDraft {
  const a = f.asset
  const where = `${a.label}${a.owner ? ` (owner: ${a.owner})` : ''}`
  const whyNow = f.urgency.reasons.length ? `${UPPER(f.urgency.reasons.join('; '))}.` : null
  const reach = f.neighbours.total > 0
    ? ` It is connected to ${f.neighbours.total} other asset${f.neighbours.total === 1 ? '' : 's'}${f.neighbours.critical ? `, ${f.neighbours.critical} of them critical` : ''}.` : ''

  // A malicious package (rule R8): fixed steps, never "update it" alone, and no AI (services/advisory.ts usesAi)
  if (f.cve?.malware) {
    const c = f.cve
    const pkg = c.pkg ?? 'the package'
    const ids = c.malware!.ids.length ? ` (${c.malware!.ids.join(', ')})` : ''
    const rescan: PlainStep = [`Check the software on ${a.label} again: on the SBOM page, press "Run SBOM scan". The alert closes by itself once ${pkg} is gone.`,
      'The SBOM rescan re-reads the installed packages; the alert resolves when the malicious package is no longer reported.']
    const rollback = 'There is no undo for this fix: do not reinstall the harmful package.'
    if (c.malware!.scope === 'version') {
      return {
        summary: `${pkg}${c.installed ? ` ${c.installed}` : ''} on ${where} is a release listed as malicious software${ids}. Treat the device as possibly misused until it has been checked.${reach}`,
        ...split([
          [`Remove ${pkg} from ${a.label}.`,
           `The installed release is listed in a malware advisory${ids}. Uninstall it with the tool that installed it, delete cached copies, and check lock files so it is not installed again.`],
          [`If a program on ${a.label} needs ${pkg}, reinstall a safe version from its official source, never the same release.`,
           `Pin a known-good version${c.group.fixTo ? ` such as ${c.group.fixTo} or later` : ''} from the official registry and confirm the publisher before installing.`],
          [`Check ${a.label} for signs of misuse: programs you do not know, new user accounts and unusual network connections.`,
           'Look for persistence (services, scheduled tasks, startup items), new local accounts and unexpected outbound connections; preserve logs before cleaning up.'],
          [`Change the passwords and keys that were stored on ${a.label} or typed on it while the package was installed.`,
           'Rotate credentials, API tokens, SSH keys and browser sessions the package could read; malicious packages often steal secrets when they are installed.'],
          rescan,
        ]),
        whyNow, verify: 'Rescan the SBOM and confirm the package is gone, and that the checks of the device found nothing unexpected.',
        rollback, confidence: { level: 'High', reason: 'malware advisory match' },
      }
    }
    return {
      summary: `${pkg} on ${where} has the same name as a package listed as malicious software${ids}. It may be a harmless package of another program that shares the name, so check where it came from first.${reach}`,
      ...split([
        [`Find out where ${pkg} on ${a.label} came from and which program installed it.`,
         'The malware record covers every version of the name, so it can match a vendor\'s own internal module of the same name (dependency confusion). Check the install path, the publisher and the registry it came from.'],
        ['If it belongs to a program you trust and came from that program\'s maker, write that down and mark the alert as a false alarm.',
         'Record the owning program and publisher; marking it a false positive stops the same match from reopening.'],
        ['If you cannot confirm where it came from, treat it as harmful: remove it, check the device for signs of misuse, and change the passwords and keys used on it.',
         'Then follow the steps for a known malicious release: uninstall it, look for persistence and unexpected connections, and rotate credentials.'],
        rescan,
      ]),
      whyNow, verify: 'Confirm where the package came from, or that it was removed, and that the alert is closed.',
      rollback, confidence: { level: 'Medium', reason: 'name-only malware record; may be a same-name package' },
    }
  }

  // A MyCERT advisory names this program version (rule R12): update it; this is exposure, not compromise
  if (f.mycert) {
    const m = f.mycert
    const target = mycertTarget(m.fixedVersion, m.lastAffectedVersion)
    const one = `${m.installedName}${m.installedVersion ? ` ${m.installedVersion}` : ''}`
    const copies = m.copies.length ? m.copies : [{ label: one, target }]
    // each copy has its own fixed version (two Java lines, for example): one target for all would mislead
    const sameTarget = copies.every(c => c.target === copies[0]!.target)
    const update = sameTarget
      ? `Update ${copies.length > 1 ? 'every copy of ' : ''}${m.installedName} on ${a.label} to ${copies[0]!.target}.`
      : `Update each copy of ${m.installedName} on ${a.label}: ${copies.slice(0, 4).map(c => `${c.label} to ${c.target}`).join('; ')}${copies.length > 4 ? `; and ${copies.length - 4} more (see the note)` : ''}.`
    return {
      summary: `MyCERT advisory "${m.title}" covers ${m.product}. ${where} has ${one}, which the advisory lists as vulnerable.${m.exploited ? ' Attackers are already using this weakness.' : ''}${reach}`,
      ...split([
        [update,
         `Affected copies found: ${copies.map(c => `${c.label} (needs ${c.target})`).join('; ')}.${m.line ? ` Advisory text: ${m.line}.` : ''} Use the maker's own installer or update channel.`],
        ['If you cannot update yet, limit who can use or reach this program until you can.',
         'Restrict access to the application (remove it from shared machines, block its network service at the firewall) until the fixed version is installed.'],
        [`After the update, wait for the next software check of ${a.label}. The alert closes by itself once it shows the new version.`,
         'The agent inventory or SBOM scan re-reads installed program versions; the R12 alert resolves when the version is past the advisory\'s fixed version.'],
      ]),
      whyNow, verify: sameTarget ? `Confirm ${m.installedName} shows ${copies[0]!.target} in the device's software list.` : `Confirm every copy of ${m.installedName} shows its own target version in the device's software list.`,
      rollback: 'If the update causes problems, contact the software maker; do not stay on the vulnerable version longer than needed.',
      confidence: { level: 'High', reason: 'MyCERT advisory names this program version' },
    }
  }

  if (f.cve) {
    const c = f.cve
    const pkg = c.pkg ?? 'the package'
    const fix = c.group.fixTo
    const summary = `${c.id} affects ${pkg}${c.installed ? ` ${c.installed}` : ''} on ${where}.`
      + (c.description ? ` ${sanitizeText(c.description, 220)}` : '')
      + (c.kev ? ' It is known to be exploited in the wild.' : '') + reach
    const problems = (n: number) => `${n} known security problem${n === 1 ? '' : 's'}`
    const pairs: PlainStep[] = []
    pairs.push(fix
      ? [`Update ${pkg}${c.installed ? ` from version ${cleanVersion(c.installed)}` : ''} to version ${fix}. This one update fixes ${c.group.fixedCount} of the ${problems(c.group.openCves)} in this software${c.group.kevCves ? `, including ${c.group.kevCves} that attackers are already using` : ''}.`,
         `Upgrading to ${fix} closes ${c.group.fixedCount} of ${c.group.openCves} open CVE${c.group.openCves === 1 ? '' : 's'} on this package${c.group.kevCves ? `, ${c.group.kevCves} of them on CISA's KEV list` : ''}. Test it on one machine first if the package is shared by critical services.`]
      : [`There is no fixed version of ${pkg} yet. Follow the software maker's advice to lower the risk, or limit who can reach the affected program until a fix comes out.`,
         'No patched release is published. Apply the vendor\'s mitigation or workaround, or restrict network access to the service until a fixed version is released.'])
    if (f.commands.note) {
      pairs.push(JAVA_TYPES.has((c.packageType ?? '').toLowerCase())
        ? [`Ask the developers to update ${pkg}${fix ? ` to version ${fix}` : ''} in the application, then release and install a new build.`, f.commands.note]
        : [`Update ${pkg} with its own installer or update tool, then restart it.`, f.commands.note])
    } else if (f.commands.upgrade.length) {
      pairs.push([`Run the command shown below at a quiet time, when a short break in service is acceptable. Then restart any program that uses ${pkg}.`,
        'Schedule it in a change window. Services that load the package keep the old code in memory until they restart.'])
    }
    if (a.internetFacing && !fix) {
      pairs.push(['Until a fix is out, let only trusted networks reach this program.',
        'Restrict the service to trusted subnets with a firewall rule, or place it behind a VPN or reverse proxy.'])
    }
    pairs.push([`Check the software on ${a.label} again: on the SBOM page, press "Run SBOM scan". The alert closes by itself once ${pkg} is no longer at an unsafe version.`,
      `The SBOM rescan re-reads the installed package versions; the alert resolves when ${pkg} is no longer reported at a vulnerable version.`])
    const verify = f.commands.verify
      ? `Run ${f.commands.verify} and confirm ${fix ? `version ${fix} or later` : 'the new version'}; then rescan the SBOM.`
      : 'Rescan the SBOM and confirm the alert closes.'
    const level = c.cvss != null && fix ? 'High' : fix ? 'Medium' : 'Low'
    return {
      summary, ...split(pairs), whyNow, verify, rollback: f.commands.rollback
        ? `If the upgrade breaks the service, restore the previous version: ${f.commands.rollback}`
        : 'Take a snapshot or backup before upgrading so you can roll back.',
      confidence: { level, reason: fix ? 'fix version computed from scanner data' : 'no fixed version known' },
    }
  }

  switch (f.eventType) {
    case 'port_opened': {
      const ports = (f.other.port ? [f.other.port] : a.ports).slice(0, 4).join(', ')
      const svc = typeof f.other.service_on_port === 'string' && !/^not identified/.test(f.other.service_on_port) ? f.other.service_on_port : null
      // seen by a network scan, or reported by the EagleEye agent on the computer itself (services/drift.ts)
      const byAgent = f.other.source === 'agent'
      return {
        summary: `A new network port${ports ? ` (${ports}${f.other.protocol ? `/${f.other.protocol}` : ''})` : ''}${svc ? ` running ${svc}` : ''} ${byAgent ? 'is listening, as reported by the EagleEye agent on' : 'appeared on'} ${where}${a.os ? ` (${a.os})` : ''}. If nobody opened it on purpose, it widens the attack surface.${reach}`,
        ...split([
          [`Find out which program is using ${ports ? `port ${ports}` : 'the new port'}.`,
           'Windows: netstat -ano lists the listening PID; match it in Task Manager. Linux: ss -tulpn shows the process name.'],
          ['If the program is meant to be there, write down why and accept the change. If not, stop it and remove it.',
           'Accepting records the port as expected so it does not alert again. Removing means uninstalling or disabling the service that listens on it.'],
          a.internetFacing
            ? ['This device can be reached from the internet. Block the port in the firewall unless people outside must use it.',
               'Add an inbound block rule at the host or perimeter firewall; keep the port public only if an external service depends on it.']
            : ['Let only trusted computers reach this port, using the firewall on the device or on the network.',
               'Add a host or network firewall rule that limits the port to trusted subnets.'],
        ]),
        whyNow, verify: byAgent ? 'Check the next agent inventory, or the asset page, to confirm the port is closed or accepted.' : 'Rescan the asset and confirm the port is closed or accepted.', rollback: null,
        confidence: { level: 'Medium', reason: byAgent ? 'based on the agent\'s report of its own computer' : 'based on scan data only' },
      }
    }
    case 'new_device':
      return {
        summary: `A device not seen before joined the network: ${where}.${reach}`,
        ...split([
          ['Find out who owns this device: ask the likely owner, or check the network records of which device got which address.',
           'Check DHCP leases and the switch MAC address table to trace the device to a port and an owner.'],
          ['If the device is allowed, set its owner and move it to My Assets. If not, cut it off from the network.',
           'To isolate it, disable its switch port, block its MAC address, or move it to a quarantine VLAN.'],
          ['On the device\'s page, check its open ports and programs for anything unexpected.',
           'Review the open ports and detected services on the asset page; an unknown listening service is the first thing to explain.'],
        ]),
        whyNow, verify: 'Confirm the asset has an owner and no unexpected open ports.', rollback: null,
        confidence: { level: 'Medium', reason: 'based on discovery data only' },
      }
    case 'cti_match':
      return {
        summary: `${where} matches a threat-intelligence indicator. This is a possible compromise indicator, not confirmation.${reach}`,
        ...split([
          ['Open the alert\'s "Why this alert" panel and read which warning sign matched and where the warning came from.',
           'The panel shows the matching threat-intelligence indicator (IP address, domain or file hash) and the feed that listed it.'],
          ['Check the device for what that warning describes, such as unknown connections, new programs or new user accounts.',
           'Look for unexpected outbound connections, new processes, services or scheduled tasks, and new local accounts.'],
          ['If anything looks wrong, cut the device off from the network and keep its logs before you clean it up.',
           'Isolate the host and preserve logs and disk evidence before remediation, so the cause can still be investigated.'],
          ['If it is a false alarm, mark it so the same warning does not come back.',
           'Marking the match a false positive stops it from reopening the alert.'],
        ]),
        whyNow: whyNow ?? 'Threat-intelligence matches indicate possible compromise.', verify: 'Confirm no suspicious activity remains and the match is resolved.',
        rollback: null, confidence: { level: 'Medium', reason: 'indicator match, not proof of compromise' },
      }
    case 'version_downgrade':
      return {
        summary: `A package or OS component on ${where} moved to an older version. Downgrades can reintroduce fixed vulnerabilities.${reach}`,
        ...split([
          ['Find out who or what put back the older version, for example from the update history or recent installs.',
           'Check the package manager history (apt history.log, dnf history, Windows update history) and deployment logs.'],
          ['If it was not meant to happen, put the newer version back and find the cause.',
           'An older version can bring back security holes that were already fixed.'],
          ['If it was planned, write down why and accept the change.',
           'Accepting records the reason so the same change does not alert again.'],
        ]),
        whyNow, verify: 'Rescan and confirm the version is as expected.', rollback: null,
        confidence: { level: 'Medium', reason: 'based on version drift' },
      }
    default:
      return {
        summary: `A ${f.eventType.replace(/_/g, ' ')} change (${f.severity}) was detected on ${where}.${reach}`,
        ...split([
          ['Read what changed in the alert and decide whether it was planned.',
           'The alert details show the values before and after the change.'],
          ['If it was planned, accept the change so it becomes the new normal. If not, find out who made it and undo it.',
           'Accepting updates the baseline that later scans compare against.'],
          ['Scan the device again afterwards to confirm it looks as expected.',
           'A rescan confirms the device matches the accepted baseline.'],
        ]),
        whyNow, verify: 'Rescan the asset and confirm it matches the baseline.', rollback: null,
        confidence: { level: 'Low', reason: 'generic guidance; limited context for this change type' },
      }
  }
}

// ── Validate model output (never trust it) ───────────────────────
const URL_RE = /https?:\/\/\S+/gi

function cleanProse(v: unknown, max: number): string | null {
  if (typeof v !== 'string') return null
  const s = sanitizeText(v.replace(URL_RE, '').replace(/`/g, ''), max)
  return s.length >= 3 ? s : null
}

const CVE_RE = /\bCVE-\d{4}-\d{4,}\b/gi

/** Every CVE id in a text, upper-cased. */
export function cveIdsIn(text: string): string[] {
  return [...new Set((text.match(CVE_RE) ?? []).map(s => s.toUpperCase()))]
}

/** Parses the model's JSON. Returns null (the caller keeps the rule-based draft) when it is
 *  not usable, including when it names a CVE that is not in the facts it was given: an
 *  invented id is worse than no AI text. Confidence always comes from the rules, which know
 *  whether a fix version was computed; the model's own rating is ignored. */
export type AiDraftReason = 'ok' | 'not_json' | 'no_summary_or_steps' | 'unknown_cve' | 'unsafe'
export function parseAiDraft(raw: string, fallback: AdvisoryDraft, knownCves: string[] = []): (AdvisoryDraft & { stepNotes: string[] }) | null {
  return parseAiDraftWithReason(raw, fallback, knownCves).draft
}

/** Same as parseAiDraft, but says why a reply was not used (never includes reply text). */
export function parseAiDraftWithReason(raw: string, fallback: AdvisoryDraft, knownCves: string[] = []): { draft: (AdvisoryDraft & { stepNotes: string[] }) | null; reason: AiDraftReason; unsafe?: string[] } {
  let obj: Record<string, unknown>
  try {
    const body = raw.replace(/```json\s*/gi, '').replace(/```/g, '').trim()
    const start = body.indexOf('{'); const end = body.lastIndexOf('}')
    obj = JSON.parse(start >= 0 && end > start ? body.slice(start, end + 1) : body)
  } catch { return { draft: null, reason: 'not_json' } }
  const summary = cleanProse(obj.summary, 700)
  const stepsRaw = Array.isArray(obj.steps) ? obj.steps : typeof obj.recommended_action === 'string' ? String(obj.recommended_action).split('\n') : []
  // A step is a string or {text, expert_note}. A step that fails is dropped (with its note);
  // a note that fails is dropped alone. Notes go through the same cleaning as steps.
  const pairs: Array<{ text: string; note: string }> = []
  for (const s of stepsRaw) {
    const isObj = s !== null && typeof s === 'object' && !Array.isArray(s)
    const rawText = isObj ? (s as Record<string, unknown>).text : s
    if (isObj && typeof rawText !== 'string') continue
    const text = cleanProse(String(rawText ?? '').replace(/^\s*\d+[.)]\s*/, ''), 320)
    if (!text) continue
    const note = isObj ? cleanProse((s as Record<string, unknown>).expert_note, 280) : null
    pairs.push({ text, note: note ?? '' })
  }
  const kept = pairs.slice(0, 6)
  const steps = kept.map(p => p.text)
  if (!summary || steps.length === 0) return { draft: null, reason: 'no_summary_or_steps' }
  const known = new Set(knownCves.map(s => s.toUpperCase()))
  const stepNotes = kept.map(p => (p.note && !cveIdsIn(p.note).some(id => !known.has(id)) ? p.note : ''))
  const draft: AdvisoryDraft & { stepNotes: string[] } = {
    summary, steps, stepNotes,
    whyNow: cleanProse(obj.why_now, 300) ?? fallback.whyNow,
    verify: cleanProse(obj.verify, 300) ?? fallback.verify,
    rollback: cleanProse(obj.rollback, 300) ?? fallback.rollback,
    confidence: fallback.confidence,
  }
  const prose = [draft.summary, ...draft.steps, draft.whyNow, draft.verify, draft.rollback].filter(Boolean).join(' ')
  if (cveIdsIn(prose).some(id => !known.has(id))) return { draft: null, reason: 'unknown_cve' }
  // The same fixed safety check as every chat answer (kg/safety.ts). Each field is checked on its own,
  // so a warning in one step ("never use telnet") cannot cover advice in the next. Any unsafe advice,
  // in a step, an expert note or the summary, verify, rollback or why-now text, rejects the whole draft:
  // the rule-based advisory is used instead (safety first).
  const fields = [draft.summary, ...draft.steps, ...draft.stepNotes, draft.whyNow, draft.verify, draft.rollback]
  const unsafe = [...new Set(fields.flatMap(f => (f ? unsafeRecommendations(f) : [])))]
  if (unsafe.length > 0) return { draft: null, reason: 'unsafe', unsafe }
  return { draft, reason: 'ok' }
}

// ── Storage format ───────────────────────────────────────────────
export function formatAdvisoryText(draft: AdvisoryDraft, facts: AdvisoryFacts, basis: string): string {
  const lines: string[] = draft.steps.map((s, i) => `${i + 1}. ${s}`)
  lines.push('')
  if (draft.whyNow) lines.push(`Why now: ${draft.whyNow} Target: ${facts.urgency.window}.`)
  else lines.push(`Why now: Target ${facts.urgency.window}.`)
  for (const cmd of facts.commands.upgrade) lines.push(`Command: ${cmd}`)
  if (draft.verify) lines.push(`Verify: ${draft.verify}`)
  if (draft.rollback) lines.push(`Rollback: ${draft.rollback}`)
  lines.push(`Confidence: ${draft.confidence.level} - ${draft.confidence.reason}`)
  if (facts.sources.length) lines.push(`Sources: ${facts.sources.map(s => `${s.label} ${s.url}`).join(' | ')}`)
  lines.push(`Basis: ${basis}`)
  return lines.join('\n')
}

// ── Group fix summary over a package's open CVE alerts ───────────
export function groupSummary(installed: string | null, rows: Array<{ kev: boolean; fixVersions: unknown }>) {
  const t = fixTarget(installed, rows.map(r => r.fixVersions))
  return {
    openCves: rows.length,
    kevCves: rows.filter(r => r.kev).length,
    fixTo: t.to,
    fixedCount: t.fixed,
    noFixCount: t.noFix,
  }
}
