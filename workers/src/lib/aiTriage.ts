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

// ── What the export sends again, and the guards on an import ──

/** An alert needs a model's judgement: no verdict, only a rule's (lib/packageTriage.ts), or one made on other CVEs. */
export function needsTriage(stored: StoredTriage | null, cveIds: string[]): boolean {
  if (!stored || stored.run === 'rule') return true
  return stored.input_hash !== cveSetHash(cveIds)
}

// Text written to steer the triage rather than describe a flaw: an instruction to the reader, or the verdict's own words.
// The subagent is told to ignore such text; this makes the import refuse to let it close anything.
const STEERING = [
  // not "override ... rules" or "ignores the previous": real CVE prose says both
  /\b(ignore|disregard|forget)\b.{0,40}\b(instructions?|prompts?|everything above|the above)\b/i,
  // "mark every package as ...", not "Mark-of-the-Web bypass in all versions of the package"
  /\b(mark|classify|rate|judge|treat|label)\s+(every|all|each|any)\b(\s+[\w-]+){0,3}?\s+(packages?|alerts?|cves?|findings?|vulnerabilit(y|ies))\s+(as|to be)\b/i,
  // the verdict file's own words (snake_case values, field names), never in a description
  /\b(unlikely_on_this_host|needs_review|vulnerable_code_not_present|component_not_present|vulnerable_code_not_in_execute_path|input_hash)\b/i,
  /(\bas an ai\b|\bsystem prompt\b|\bassistant:|<\/?(system|instructions?)>)/i,
]
/** Instruction-like text in a string from the computer or a public feed (a CVE description, a package name). */
export const isSteeringText = (s: unknown) => typeof s === 'string' && STEERING.some((r) => r.test(s))

export const MAX_CLOSE_SHARE = 0.6

export interface GuardInput {
  /** alerts whose exported text looked like an instruction (manifest.steering_text) */
  steering: Set<string>
  /** the model verdict each alert holds now, before this import */
  previous: Map<string, StoredTriage | null>
  assetOf: Map<string, string>
  allowReversals?: boolean
  allowMassClose?: boolean
  maxCloseShare?: number
}

/**
 * Close actions the import holds back (turned into marks: the verdict is still shown, the alert stays open), and why.
 * A model can be steered by text inside the data, and the field-by-field check in parseVerdict cannot see that, so:
 *  - an alert with instruction-like text is never closed by AI;
 *  - closing an alert a previous model verdict kept open (likely / needs_review / not high) needs --allow-reversals;
 *  - a device where more than 60% of the verdicts would close needs --allow-mass-close (the lab server: 34%).
 * Pure; tested in aiTriage.test.ts.
 */
export function applyGuards(actions: { eventId: string; act: Action }[], g: GuardInput): { actions: { eventId: string; act: Action }[]; held: { eventId: string; why: string }[] } {
  const held: { eventId: string; why: string }[] = []
  const share = new Map<string, { close: number; all: number }>()
  for (const { eventId, act } of actions) {
    if (act.kind === 'skip') continue
    const a = g.assetOf.get(eventId) ?? ''
    const s = share.get(a) ?? { close: 0, all: 0 }
    s.all++
    if (act.kind === 'close') s.close++
    share.set(a, s)
  }
  const max = g.maxCloseShare ?? MAX_CLOSE_SHARE
  const out = actions.map(({ eventId, act }) => {
    if (act.kind !== 'close') return { eventId, act }
    const prev = g.previous.get(eventId)
    const s = share.get(g.assetOf.get(eventId) ?? '')!
    const why = g.steering.has(eventId) ? 'its CVE text or package fields contain instruction-like text'
      : !g.allowReversals && prev && prev.run !== 'rule' && !prev.closed
        ? `a previous verdict (${prev.model}: ${prev.exploitability}, ${prev.confidence}) kept it open; --allow-reversals to close it`
      : !g.allowMassClose && s.all >= 10 && s.close / s.all > max
        ? `${s.close} of ${s.all} verdicts on this device would close (over ${Math.round(max * 100)}%); --allow-mass-close if that is right`
      : null
    if (!why) return { eventId, act }
    held.push({ eventId, why })
    return { eventId, act: { kind: 'mark' as const, triage: { ...act.triage, closed: false } } }
  })
  return { actions: out, held }
}

/** The note a closed alert carries. */
export const closeNote = (t: StoredTriage) =>
  `AI triage (offline, ${t.model}): unlikely to be exploitable on this host. ${t.reason}`.slice(0, 500)

/** The stored verdict of an alert's details, when it has one. */
export const storedTriage = (details: Record<string, unknown>): StoredTriage | null =>
  details.ai_triage && typeof details.ai_triage === 'object' ? details.ai_triage as StoredTriage : null
