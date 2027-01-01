// A tenant's contract and what follows from it: one rule for the Worker (services/tenantLifecycle.ts enforces it
// nightly) and the pages (the Tenants page, the banner and the guide each tenant reads). Dates are Malaysia calendar
// days, YYYY-MM-DD; the end date is the last day of service.
//
//   30 days before the end   a banner tells the tenant's users the contract is ending
//   after the end            30 days' grace: everything still works, the banner says what comes next
//   30 days after the end    the tenant is suspended (no sign-in, agents refused, nightly jobs stop); data kept
//   90 days after the end    its data is deleted (a record that it existed stays)
//   a later end date         undoes all of it, at any time before the deletion
//
// No end date: nothing happens by itself. The platform superadmin can also delete a deactivated tenant by hand; that
// deletion falls due 30 days after it is asked for and can be cancelled until then.

export const CONTRACT_RULE = { noticeDays: 30, graceDays: 30, deleteAfterDays: 90, deletionWaitDays: 30, deactivatedFlagDays: 90 }

const DAY_MS = 86_400_000
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

/** The Malaysia calendar date of a moment, YYYY-MM-DD. */
export function malaysiaDate(d = new Date()) {
  return new Date(d.getTime() + 8 * 3_600_000).toISOString().slice(0, 10)
}

/** A real calendar date written YYYY-MM-DD. */
export function isContractDate(s) {
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false
  const d = new Date(`${s}T00:00:00Z`)
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s
}

/** The date n days after (or before, n < 0) a date. */
export function addDays(date, n) {
  return new Date(Date.parse(`${date}T00:00:00Z`) + n * DAY_MS).toISOString().slice(0, 10)
}

const daysFrom = (from, to) => Math.round((Date.parse(`${to}T00:00:00Z`) - Date.parse(`${from}T00:00:00Z`)) / DAY_MS)

/** 00:00 in Malaysia on that date, as an ISO moment (the nightly run that day acts on it). */
export function malaysiaMidnightIso(date) {
  return new Date(Date.parse(`${date}T00:00:00Z`) - 8 * 3_600_000).toISOString()
}

/** "30 Jun 2027" */
export function contractDateText(date) {
  const [y, m, d] = date.split('-')
  return `${Number(d)} ${MONTHS[Number(m) - 1]} ${y}`
}

/**
 * Where a contract stands on `today`: open (no end date), active, ending (the last 30 days, the end day included),
 * grace (after the end, before the suspension), suspended (from day 30 after the end) or deleting (from day 90).
 * daysLeft counts to the next change: to the end, to the suspension, or to the deletion.
 */
export function contractStage(end, today) {
  if (!end) return { stage: 'open' }
  const suspendOn = addDays(end, CONTRACT_RULE.graceDays)
  const deleteOn = addDays(end, CONTRACT_RULE.deleteAfterDays)
  const at = { end, suspendOn, deleteOn }
  if (today >= deleteOn) return { stage: 'deleting', ...at, daysLeft: 0 }
  if (today >= suspendOn) return { stage: 'suspended', ...at, daysLeft: daysFrom(today, deleteOn) }
  if (today > end) return { stage: 'grace', ...at, daysLeft: daysFrom(today, suspendOn) }
  if (today >= addDays(end, -CONTRACT_RULE.noticeDays)) return { stage: 'ending', ...at, daysLeft: daysFrom(today, end) }
  return { stage: 'active', ...at, daysLeft: daysFrom(today, end) }
}

const days = (n) => `${n} day${n === 1 ? '' : 's'}`

/** The banner a tenant's users see while its contract is ending or has ended; null otherwise. */
export function contractNotice(s) {
  if (!s || (s.stage !== 'ending' && s.stage !== 'grace')) return null
  const after = `If it is not renewed, the organisation is suspended on ${contractDateText(s.suspendOn)} and its data deleted on ${contractDateText(s.deleteOn)}.`
  if (s.stage === 'ending') {
    const when = s.daysLeft === 0 ? 'Your organisation\'s contract ends today.' : `Your organisation's contract ends on ${contractDateText(s.end)} (in ${days(s.daysLeft)}).`
    return `${when} ${after} Contact the platform administrator to renew.`
  }
  return `Your organisation's contract ended on ${contractDateText(s.end)}. ${after} Download the reports you need before then, and contact the platform administrator to renew.`
}

/** The manual deletion's due moment: 30 days after it is asked for. */
export function deletionWaitEnds(now = new Date()) {
  return new Date(now.getTime() + CONTRACT_RULE.deletionWaitDays * DAY_MS)
}

/** Deactivated 90 days or more (the Tenants page suggests deleting it). */
export function deactivatedLong(deactivatedAt, now = new Date()) {
  if (!deactivatedAt) return false
  return now.getTime() - new Date(deactivatedAt).getTime() >= CONTRACT_RULE.deactivatedFlagDays * DAY_MS
}

/** The contract's state in a few words, for a table cell or a chip; tone: 'ok' | 'warn' | 'bad' | 'none'. */
export function contractLabel(s) {
  if (!s || s.stage === 'open') return { text: 'No end date', tone: 'none' }
  if (s.stage === 'active') return { text: `Until ${contractDateText(s.end)}`, tone: 'ok' }
  if (s.stage === 'ending') return { text: s.daysLeft === 0 ? 'Ends today' : `Ends in ${days(s.daysLeft)} (${contractDateText(s.end)})`, tone: 'warn' }
  if (s.stage === 'grace') return { text: `Ended ${contractDateText(s.end)}, grace until ${contractDateText(addDays(s.suspendOn, -1))}`, tone: 'warn' }
  if (s.stage === 'suspended') return { text: `Suspended by contract; data deleted on ${contractDateText(s.deleteOn)}`, tone: 'bad' }
  return { text: 'Contract ended: data being deleted', tone: 'bad' }
}

/** "Deletes on 31 Jan 2027" for a planned deletion (an ISO moment); null when none is planned. */
export function deletionText(dueAt) {
  if (!dueAt) return null
  const d = new Date(dueAt)
  return Number.isNaN(d.getTime()) ? null : `Deletes on ${contractDateText(malaysiaDate(d))}`
}

/** The tenant superadmin can ask for an extension while the contract runs or is in its grace (not once suspended:
 * nobody in the tenant can sign in then). */
export function canRequestExtension(contract) {
  return !!contract?.end && ['active', 'ending', 'grace'].includes(contract.stage)
}

/** The last day an extension asks for by default: the same day a year later (28 Feb for 29 Feb). */
export function nextYear(end) {
  const [y, m, d] = end.split('-')
  const same = `${Number(y) + 1}-${m}-${d}`
  return isContractDate(same) ? same : `${Number(y) + 1}-${m}-28`
}

/** An extension request's state in a line. */
export function extensionStatusText(r) {
  if (!r) return null
  if (r.status === 'open') return `Waiting for the platform administrator: asked for ${contractDateText(r.requested_end)}`
  if (r.status === 'approved') return `Approved: the last day is now ${contractDateText(r.approved_end ?? r.requested_end)}`
  if (r.status === 'declined') return 'Declined'
  return 'Withdrawn'
}

/** The guide each tenant reads (Tenant Management): its contract, and what happens to its data. */
export const CONTRACT_GUIDE = [
  {
    title: 'Your contract',
    body: 'The platform administrator records your organisation\'s contract: the first and the last day of service. You can see both dates here. To change them, renew or end early, contact the platform administrator.',
  },
  {
    title: 'Before it ends',
    body: 'From 30 days before the last day, everyone in your organisation sees a banner with the end date. Nothing else changes.',
  },
  {
    title: 'After it ends: 30 days\' grace',
    body: 'For 30 days after the last day everything still works: sign-in, agents, alerts, scheduled reports. Use this time to renew, or to download the reports you need.',
  },
  {
    title: 'Suspended, 30 days after the end',
    body: 'If the contract is not renewed, 30 days after the end your organisation is suspended: nobody can sign in, agents are refused (they stay installed and reconnect by themselves after a renewal), and nightly checks and scheduled reports stop. Your data is kept.',
  },
  {
    title: 'Deleted, 90 days after the end',
    body: '90 days after the end your organisation\'s data is deleted: devices, alerts, scans, software lists, reports, agents and integrations, and your users\' personal details. Only a record that the organisation existed stays, with the audit log, which is kept as evidence. A deletion cannot be undone, so renew before then if you want to keep your data.',
  },
  {
    title: 'Renewing',
    body: 'Ask for an extension on this page (Request extension) before the suspension day, or contact the platform administrator. The price and terms are agreed with them directly; once they approve, the new last day is set here. A later end date undoes a suspension or a planned deletion at once, as long as it comes before the deletion day.',
  },
  {
    title: 'Deletion on request',
    body: 'The platform administrator can also delete a suspended organisation on request, for example when a contract is ended early. It then has a 30-day wait, during which it can be cancelled.',
  },
  {
    title: 'Why',
    body: 'Personal data is kept only as long as it is needed and then destroyed (PDPA 2010, section 10, the retention principle), and information no longer needed is deleted (ISO/IEC 27001:2022, control 8.10).',
  },
]
