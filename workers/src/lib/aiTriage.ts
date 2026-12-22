/**
 * Offline AI triage of SBOM package alerts (docs/plans/2026-12-21-ai-alert-triage.md, step 5). PURE.
 *
 * The product never calls a model. A developer exports a tenant's open package alerts with their device
 * context (scripts/ai-triage.ts export), triages them in a Claude Code session (/triage-alerts, one
 * subagent per device: .claude/agents/cve-triage.md) and imports the verdicts (scripts/ai-triage.ts
 * import). This file is what the import trusts: the verdict shape, what a verdict may do to an alert,
 * and the fingerprint that says whether the alert still holds the CVEs the verdict was made on.
 *
 *   unlikely_on_this_host, high confidence, not exploited   -> closed as accepted risk, labelled AI;
 *                                                             reopened by the planner when a CVE in the
 *                                                             package is exploited or named by intel
 *   unlikely_on_this_host, medium                           -> stays open, ranked P4 (lib/alertRank.ts)
 *   likely / needs_review / low confidence                  -> stays as it is, with the verdict shown
 *
 * Never: an exploited (KEV) package, one named by threat intel, one a person changed since the export.
 */

export const EXPLOITABILITY = ['likely', 'needs_review', 'unlikely_on_this_host'] as const
export type Exploitability = typeof EXPLOITABILITY[number]
export const CONFIDENCE = ['high', 'medium', 'low'] as const
export type Confidence = typeof CONFIDENCE[number]
/** CISA VEX justifications (also CycloneDX VEX), for "not affected" verdicts */
export const JUSTIFICATIONS = [
  'component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist',
] as const
export type Justification = typeof JUSTIFICATIONS[number]

export const MAX_REASON = 200

/** One verdict as a subagent writes it (verdicts/<asset>.json, alerts[]). */
export interface Verdict {
  event_id: string
  input_hash: string
  exploitability: Exploitability
  justification: Justification | null
  confidence: Confidence
  reason: string
}

/** What is stored on the alert (events.details.ai_triage). */
export interface StoredTriage {
  exploitability: Exploitability
  justification: Justification | null
  confidence: Confidence
  reason: string
  model: string
  run: string
  at: string
  input_hash: string
  /** the CVE count the verdict was made on: a different count now means the verdict is older than the CVEs */
  cve_count: number
  closed: boolean
}

/** The fingerprint of an alert's CVE set (sorted ids). FNV-1a 64-bit as hex: stable, no crypto needed. */
export function cveSetHash(cveIds: string[]): string {
  let h = 0xcbf29ce484222325n
  for (const ch of [...new Set(cveIds)].sort().join(',')) {
    h ^= BigInt(ch.codePointAt(0)!)
    h = (h * 0x100000001b3n) & 0xffffffffffffffffn
  }
  return h.toString(16).padStart(16, '0')
}

const clean = (v: unknown, max: number) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max) : '')

/** A verdict checked field by field; null with the reason when it is not one. Untrusted input: only known values pass. */
export function parseVerdict(raw: unknown): { verdict: Verdict } | { error: string } {
  if (!raw || typeof raw !== 'object') return { error: 'not an object' }
  const r = raw as Record<string, unknown>
  const eventId = clean(r.event_id, 64)
  if (!/^[0-9a-f-]{36}$/i.test(eventId)) return { error: 'event_id is not an id' }
  const hash = clean(r.input_hash, 32)
  if (!/^[0-9a-f]{16}$/.test(hash)) return { error: 'input_hash missing' }
  if (!(EXPLOITABILITY as readonly unknown[]).includes(r.exploitability)) return { error: `exploitability "${String(r.exploitability)}" is not allowed` }
  if (!(CONFIDENCE as readonly unknown[]).includes(r.confidence)) return { error: `confidence "${String(r.confidence)}" is not allowed` }
  const justification = r.justification == null || r.justification === '' ? null : r.justification
  if (justification !== null && !(JUSTIFICATIONS as readonly unknown[]).includes(justification)) return { error: `justification "${String(justification)}" is not allowed` }
  const reason = clean(r.reason, MAX_REASON)
  if (reason.length < 10) return { error: 'reason missing' }
  return { verdict: { event_id: eventId, input_hash: hash, exploitability: r.exploitability as Exploitability,
    justification: justification as Justification | null, confidence: r.confidence as Confidence, reason } }
}

/** The alert as it is now, from the database, when the import runs. */
export interface CurrentAlert {
  eventId: string
  assetId: string
  status: string
  cveIds: string[]
  kev: boolean
  ctiMatch: boolean
  /** a person assigned it or changed it since it was exported (audit log alert_update with a user) */
  touchedByPerson: boolean
}

export type Action =
  | { kind: 'close'; triage: StoredTriage }
  | { kind: 'mark'; triage: StoredTriage }
  | { kind: 'skip'; reason: string }

/** What one verdict may do to one alert. */
export function decide(v: Verdict, a: CurrentAlert | undefined, run: { model: string; run: string; at: string }): Action {
  if (!a) return { kind: 'skip', reason: 'alert not found in this tenant' }
  if (a.status !== 'open' && a.status !== 'in_progress') return { kind: 'skip', reason: `alert is ${a.status} now` }
  if (a.touchedByPerson) return { kind: 'skip', reason: 'a person changed the alert after the export' }
  if (cveSetHash(a.cveIds) !== v.input_hash) return { kind: 'skip', reason: 'the alert\'s CVEs changed since the export: export again' }
  const urgent = a.kev || a.ctiMatch
  const close = v.exploitability === 'unlikely_on_this_host' && v.confidence === 'high' && !urgent
  const triage: StoredTriage = { exploitability: v.exploitability, justification: v.justification, confidence: v.confidence,
    reason: v.reason, model: run.model, run: run.run, at: run.at, input_hash: v.input_hash, cve_count: new Set(a.cveIds).size, closed: close }
  return close ? { kind: 'close', triage } : { kind: 'mark', triage }
}

/** The note a closed alert carries. */
export const closeNote = (t: StoredTriage) =>
  `AI triage (offline, ${t.model}): unlikely to be exploitable on this host. ${t.reason}`.slice(0, 500)

/** The stored verdict of an alert's details, when it has one. */
export const storedTriage = (details: Record<string, unknown>): StoredTriage | null =>
  details.ai_triage && typeof details.ai_triage === 'object' ? details.ai_triage as StoredTriage : null
