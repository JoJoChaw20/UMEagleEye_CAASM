/**
 * lib/reportActions.ts: how a report words one alert: the action to take, why it matters and when it is due.
 * Moved out of the old services/reportStory.ts unchanged, so every report wording comes from one place.
 */
import { isDirectIntel, isKevAlert, kbLabel } from './alertSignals'
import { shortDate, type Lang } from './language'
import { storyText, type StoryText } from './storyText'

/** PURE. The due date as a report shows it, in the report's language. */
export function dueLabel(dueAt: Date | string | null, status: string | null, now: Date = new Date(), lang: Lang = 'en'): string {
  if (!dueAt) return '—'
  const d = new Date(dueAt)
  const T = storyText(lang)
  if (status === 'overdue') return T.overdue(Math.max(1, Math.floor((now.getTime() - d.getTime()) / 86400_000)))
  const hoursLeft = (d.getTime() - now.getTime()) / 3600_000
  if (hoursLeft < 48) return T.inHours(Math.max(1, Math.round(hoursLeft)))
  return shortDate(d, lang)
}

export const num = (v: unknown): number | null => (v == null || v === '' || Number.isNaN(Number(v)) ? null : Number(v))

/** PURE. The action for one alert, or for one package upgrade (group). */
export function actionText(T: StoryText, type: string, d: Record<string, unknown>, group?: { pkg: string; to: string | null; count: number }): string {
  if (group) return group.to ? T.upgrade(group.pkg, group.to, group.count) : T.mitigate(group.pkg, group.count)
  switch (type) {
    case 'port_opened': return T.portOpened(d.port, d.protocol)
    case 'new_device': return T.newDevice
    case 'cti_match': return T.ctiMatch
    case 'vulnerable_service': return T.vulnerableService(String(d.product ?? 'the service'), d.version ? String(d.version) : '', d.port, d.cve_count, d.kev_count)
    case 'exposure': return T.exposure(d.title ? String(d.title) : '', d.port, String(d.fix ?? '').slice(0, 160))
    case 'os_patch_missing': return d.platform === 'linux' ? T.linuxUpdates(d.updates) : T.windowsUpdates(kbLabel(d.kb) ? kbLabel(d.kb)!.slice(0, 40) : null)
    case 'security_baseline': return T.baseline(d.failed, d.percent, d.target)
    case 'retired_active': return d.source === 'inventory'
      ? T.retiredMarked(String(d.status_label ?? d.status ?? 'Retired'))
      : T.retiredActive(String(d.tool ?? 'the asset register'), String(d.status_label ?? d.status ?? 'retired'))
    case 'version_downgrade': return T.downgrade(String(d.changed_attribute ?? 'a component'), d.from, d.to)
    case 'config_change': return T.configChange(d.changed_attribute)
    default: return T.review(type)
  }
}

/** PURE. A package alert's action: upgrade to its fix target, or mitigate while there is none. */
export function packageAction(T: StoryText, d: Record<string, unknown>): string {
  const ver = typeof d.package_version === 'string' ? ` ${d.package_version}` : ''
  const pkg = `${String(d.package_name ?? '')}${ver}`
  // "fixes N": the CVEs the target fixes; with no target, how many are waiting for one
  return actionText(T, 'cve_detected', {}, typeof d.fix_to === 'string' && d.fix_to
    ? { pkg, to: d.fix_to, count: num(d.fixable_count) ?? 1 }
    : { pkg, to: null, count: num(d.cve_count) ?? 1 })
}

/** PURE. Why the alert matters (exploited, threat intel, EPSS, CVSS, internet, criticality) and when it is due. */
export function whyAndDue(T: StoryText, lang: Lang, type: string, severity: string, d: Record<string, unknown>, a: {
  isInternetFacing: boolean | null; criticalityScore: number | null; dueAt?: string | Date | null; dueStatus?: string | null; tier?: number | null
}) {
  const why: string[] = []
  const kev = isKevAlert(d)
  const ti = isDirectIntel(type, d)
  // an SBOM package alert keeps its worst CVE's values as max_epss / max_cvss
  const epss = num(d.max_epss) ?? num(d.epss_score) ?? 0
  const cvss = num(d.max_cvss) ?? num(d.cvss_base_score)
  if (kev) why.push(T.why.kev)
  if (ti) why.push(T.why.intel)
  if (type === 'os_patch_missing' && (num(d.exploited) ?? 0) > 0) why.push(T.why.patchExploited)
  if (epss >= 0.1) why.push(T.why.epss(Math.round(epss * 100)))
  if (cvss != null && cvss >= 9) why.push(T.why.cvss(cvss))
  if (a.isInternetFacing) why.push(T.why.internet)
  if ((a.criticalityScore ?? 0) >= 8) why.push(T.why.critical(a.criticalityScore ?? 0))
  if (why.length === 0) why.push(T.why.severity(severity))
  // when it is due comes from the fix-time policy (lib/priority.ts dueAtExpr), not from here
  const due = dueLabel(a.dueAt ?? null, a.dueStatus ?? null, new Date(), lang)
  return { why, due, due_at: a.dueAt ? new Date(a.dueAt).toISOString() : null, due_status: a.dueStatus ?? null, tier: Number(a.tier ?? 4) }
}
