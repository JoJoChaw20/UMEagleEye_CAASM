/**
 * PDPA personal data breaches (Act 709 s.12B, from 1 June 2025) and the DPO record (s.12A): PURE rules.
 *
 * From the Commissioner's Guideline on Data Breach Notification v1.0 (25 Feb 2025, read with Circular 2/2025),
 * checked against the official text (docs/plans/2026-11-29-frameworks-pdpa-bm.md):
 *   - notify the Commissioner as soon as practicable and no later than 72 hours (G 6.1), counted from when the
 *     controller becomes aware of or confirms the breach (G 6.2), when it causes or is likely to cause
 *     significant harm (G 5.1): any one of five criteria (G 5.2-5.5);
 *   - notify affected people without unnecessary delay and no later than 7 days after notifying the
 *     Commissioner (G 9.1), on the same test without the "significant scale" criterion (G 8.2);
 *   - keep a register of every breach, notified or not, for at least 2 years (G 14.1 from the notification,
 *     Circular 4(7) from the breach: here from whichever is later).
 * UMEagleEye records what a person decides; it never decides that a breach happened or that harm is significant.
 * Tested by breach.test.ts.
 */

export const COMMISSIONER_HOURS = 72
export const SUBJECTS_DAYS = 7
export const KEEP_YEARS = 2
export const SCALE_PEOPLE = 1000

export const HARM_CRITERIA = [
  { key: 'harm_or_loss', label: 'Physical harm, financial loss, a negative effect on credit records, or damage to or loss of property' },
  { key: 'illegal_use', label: 'The data may be misused for illegal purposes' },
  { key: 'sensitive', label: 'It includes sensitive personal data (health, beliefs, offences, biometric data)' },
  { key: 'identity_fraud', label: 'Combined, the data could enable identity fraud' },
  { key: 'scale', label: `Significant scale: more than ${SCALE_PEOPLE.toLocaleString('en-MY')} people affected` },
] as const

export type HarmKey = typeof HARM_CRITERIA[number]['key']
const HARM_KEYS = new Set<string>(HARM_CRITERIA.map((c) => c.key))

export interface BreachFacts {
  awareAt: Date | string
  occurredAt?: Date | string | null
  sensitive: boolean
  peopleAffected?: number | null
  harmCriteria: readonly string[]
  commissionerNotifiedAt?: Date | string | null
  subjectsNotifiedAt?: Date | string | null
  noNoticeReason?: string | null
}

const ms = (v: Date | string | null | undefined): number | null => (v == null ? null : new Date(v).getTime())

/** The criteria that apply: those ticked, plus sensitive data and more than 1,000 people from the facts. */
export function harmCriteriaOf(b: BreachFacts): HarmKey[] {
  const keys = new Set(b.harmCriteria.filter((k) => HARM_KEYS.has(k)))
  if (b.sensitive) keys.add('sensitive')
  if ((b.peopleAffected ?? 0) > SCALE_PEOPLE) keys.add('scale')
  return HARM_CRITERIA.map((c) => c.key).filter((k) => keys.has(k))
}

/** G 5.5: any one criterion means the Commissioner is notified. */
export const commissionerRequired = (b: BreachFacts) => harmCriteriaOf(b).length > 0
/** G 8.2: the same test, but scale alone does not require telling the people affected. */
export const subjectsRequired = (b: BreachFacts) => harmCriteriaOf(b).some((k) => k !== 'scale')

export type NoticeState = 'not_required' | 'due' | 'overdue' | 'done' | 'reason_recorded' | 'waiting'

export interface BreachDeadlines {
  commissioner: { required: boolean; due_at: string; state: NoticeState }
  subjects: { required: boolean; due_at: string | null; state: NoticeState }
  keep_until: string
  /** a notice required, not made, no reason recorded, and its deadline has passed */
  overdue: boolean
  /** a notice required and not yet made (due or overdue) */
  open: boolean
}

export function breachDeadlines(b: BreachFacts, now: Date = new Date()): BreachDeadlines {
  const aware = ms(b.awareAt)!
  const t = now.getTime()
  const reason = !!b.noNoticeReason?.trim()
  const notified = ms(b.commissionerNotifiedAt)
  const told = ms(b.subjectsNotifiedAt)

  const cRequired = commissionerRequired(b)
  const cDue = aware + COMMISSIONER_HOURS * 3600_000
  const cState: NoticeState = notified != null ? 'done' : !cRequired ? 'not_required' : reason ? 'reason_recorded' : t > cDue ? 'overdue' : 'due'

  const sRequired = subjectsRequired(b)
  const sDue = notified != null ? notified + SUBJECTS_DAYS * 86400_000 : null
  const sState: NoticeState = told != null ? 'done' : !sRequired ? 'not_required' : reason ? 'reason_recorded'
    : sDue == null ? 'waiting' : t > sDue ? 'overdue' : 'due'

  const from = Math.max(ms(b.occurredAt) ?? aware, aware, notified ?? 0)
  const keep = new Date(from)
  keep.setUTCFullYear(keep.getUTCFullYear() + KEEP_YEARS)

  return {
    commissioner: { required: cRequired, due_at: new Date(cDue).toISOString(), state: cState },
    subjects: { required: sRequired, due_at: sDue == null ? null : new Date(sDue).toISOString(), state: sState },
    keep_until: keep.toISOString(),
    overdue: cState === 'overdue' || sState === 'overdue',
    open: cState === 'due' || cState === 'overdue' || sState === 'due' || sState === 'overdue' || (sState === 'waiting' && cState !== 'done'),
  }
}

/** A register entry may be deleted only after its retention (G 14.1 / Circular 4(7)). */
export const mayDelete = (b: BreachFacts, now: Date = new Date()) => now.getTime() >= Date.parse(breachDeadlines(b, now).keep_until)

/** The DPO record on the tenant (s.12A; DPO Guideline v1.0). */
export type DpoRecord =
  | { status: 'appointed'; name: string; email: string; registered_on: string | null }
  | { status: 'not_required'; reason: string }

/** A stored record, or null when it is missing or malformed. */
export function readDpo(raw: unknown): DpoRecord | null {
  if (!raw || typeof raw !== 'object') return null
  const r = raw as Record<string, unknown>
  if (r.status === 'appointed' && typeof r.name === 'string' && r.name.trim() && typeof r.email === 'string') {
    return { status: 'appointed', name: r.name.trim(), email: r.email.trim(), registered_on: typeof r.registered_on === 'string' && r.registered_on ? r.registered_on : null }
  }
  if (r.status === 'not_required' && typeof r.reason === 'string' && r.reason.trim()) return { status: 'not_required', reason: r.reason.trim() }
  return null
}
