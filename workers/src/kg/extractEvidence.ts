/**
 * kg/extractEvidence.ts — extractors for the breach register and for how a device was identified.
 * Pure functions, same rules as extract.ts: a row with no tenant produces nothing, and only the fields
 * named here are read.
 *
 * Breach: only structured facts (dates, counts, data types, the system, the harm criteria, the notices and
 * links). The narratives (root cause, consequences, chronology, containment, the reason for not notifying,
 * the Commissioner's reference) and who created the entry are never read. Deadlines are computed against
 * a fixed clock, so the node holds no time-dependent state (due, overdue, open): that is worked out on read.
 * Breach nodes are hidden from users without breach.view by accessSql (kg/access.ts); roleGroup 'analyst'
 * is a second guard.
 *
 * Identification: the evidence may carry text the device itself sent (web page titles, SNMP descriptions,
 * banners, the classifier's label), so it is capped (EVIDENCE_MAX items, EVIDENCE_CHARS each). identify()
 * cuts values with its own clip, which can cut a secret into a fragment that safeDelta no longer matches:
 * so every raw string identify() reads is checked for a secret first, and on a match no node is made (fail
 * closed). Integration secrets, settings and SNMP communities are never read.
 */
import { clip, type GraphDelta, type KgNode, type Row } from './extract'
import { containsSecret } from './redact'
import { identify, type Evidence, type IdValue } from '../lib/identification'
import { HARM_CRITERIA, breachDeadlines, commissionerRequired, harmCriteriaOf, subjectsRequired } from '../lib/breach'

const EMPTY: GraphDelta = { nodes: [], edges: [] }

export const EVIDENCE_MAX = 12
export const EVIDENCE_CHARS = 160

function node(tenantId: string, key: string, type: string, title: string, body: string, props: Record<string, unknown>, sourceRef?: string): KgNode {
  const n: KgNode = { key, tenantId, visibility: 'company', roleGroup: 'analyst', type, title: clip(title, 300) || key, body, props }
  return sourceRef ? { ...n, sourceRef } : n
}

/** An ISO date, or null for a missing or unreadable value (never throws). */
const iso = (v: unknown): string | null => {
  if (v == null || v === '') return null
  const d = new Date(v as string)
  return Number.isNaN(d.getTime()) ? null : d.toISOString()
}
const num = (v: unknown): number | null => {
  if (v == null || v === '') return null
  const n = Number(v)
  return Number.isFinite(n) ? n : null
}
const obj = (v: unknown): Record<string, unknown> | null =>
  (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null)

/** The first EVIDENCE_MAX items, each with its detail cut to EVIDENCE_CHARS and value and source to 100. */
export function capEvidence(list: Evidence[]): Evidence[] {
  return (Array.isArray(list) ? list : []).slice(0, EVIDENCE_MAX).map(e => ({
    field: e.field, value: clip(e.value, 100), confidence: e.confidence, source: clip(e.source, 100), detail: clip(e.detail, EVIDENCE_CHARS),
  }))
}

const HARM_LABEL = new Map<string, string>(HARM_CRITERIA.map(c => [c.key, c.label]))

export function extractBreach(r: Row): GraphDelta {
  if (!r.tenant_id || !r.breach_id) return EMPTY
  const breachId = String(r.breach_id)
  const key = `breach:${breachId}`
  const title = clip(r.title, 120)
  const awareAt = iso(r.aware_at)
  const occurredAt = iso(r.occurred_at)
  const commissionerNotifiedAt = iso(r.commissioner_notified_at)
  const subjectsNotifiedAt = iso(r.subjects_notified_at)
  const sensitive = r.sensitive === true
  const peopleAffected = num(r.people_affected)
  const recordsAffected = num(r.records_affected)
  const noticeReasonRecorded = r.notice_reason_recorded === true
  const facts = {
    awareAt: awareAt ?? '', occurredAt, sensitive, peopleAffected,
    harmCriteria: Array.isArray(r.harm_criteria) ? (r.harm_criteria as unknown[]).filter((k): k is string => typeof k === 'string') : [],
    commissionerNotifiedAt, subjectsNotifiedAt,
    noNoticeReason: noticeReasonRecorded ? 'recorded' : null,
  }
  const harmCriteria = harmCriteriaOf(facts)
  // a fixed clock: only required, due_at and keep_until are kept, never the state at sync time
  const dl = awareAt ? breachDeadlines(facts, new Date(0)) : null
  const cRequired = commissionerRequired(facts)
  const sRequired = subjectsRequired(facts)
  // a notice that is not required has no due date: nothing may read one as a deadline
  const commissioner = { required: cRequired, dueAt: cRequired ? dl?.commissioner.due_at ?? null : null, notifiedAt: commissionerNotifiedAt }
  const subjects = { required: sRequired, dueAt: sRequired ? dl?.subjects.due_at ?? null : null, notifiedAt: subjectsNotifiedAt }
  const keepUntil = dl?.keep_until ?? null
  const assetKey = r.asset_id ? `asset:${r.asset_id}` : null
  const eventKey = r.event_id && r.event_type ? `event:${r.event_id}` : null

  const dataTypes = clip(r.data_types, 200)
  const system = clip(r.system_involved, 200)
  const device = clip(r.hostname || r.ip_address, 100)
  const notice = (who: string, n: { required: boolean; dueAt: string | null; notifiedAt: string | null }, waiting: string) => {
    const done = n.notifiedAt ? `notified on ${n.notifiedAt}` : 'not yet notified'
    if (!n.required) return `${who}: not required${n.notifiedAt ? `, ${done}` : ''}.`
    return `${who}: required, ${n.dueAt ? `due by ${n.dueAt}` : waiting}, ${done}${!n.notifiedAt && noticeReasonRecorded ? ' (a reason for not notifying is recorded)' : ''}.`
  }
  const body = [
    `Personal data breach "${title}".`,
    `Aware on ${awareAt ?? 'unknown date'}${occurredAt ? `, occurred on ${occurredAt}` : ''}.`,
    `People affected: ${peopleAffected ?? 'unknown'}. Records affected: ${recordsAffected ?? 'unknown'}.`,
    `Sensitive personal data: ${sensitive ? 'yes' : 'no'}.`,
    dataTypes ? `Data types: ${dataTypes}.` : '',
    system ? `System involved: ${system}.` : '',
    harmCriteria.length ? `Significant-harm criteria that apply: ${harmCriteria.map(k => HARM_LABEL.get(k) ?? k).join('; ')}.` : 'No significant-harm criteria apply.',
    notice('Notice to the Commissioner', commissioner, 'deadline unknown'),
    notice('Notice to the people affected', subjects, 'due within 7 days of notifying the Commissioner'),
    assetKey ? `Linked device: ${device || 'a device'}.` : '',
    eventKey ? `Linked alert: ${clip(r.event_type, 60)}.` : '',
  ].filter(Boolean).join(' ')

  const props = {
    breachId, title, awareAt, occurredAt, sensitive, peopleAffected, recordsAffected, harmCriteria,
    commissioner, subjects, noticeReasonRecorded, keepUntil, assetKey, eventKey,
  }
  const edges: GraphDelta['edges'] = []
  if (assetKey) edges.push({ from: key, to: assetKey, relation: 'BREACH_ON', tenantId: r.tenant_id })
  if (eventKey) edges.push({ from: key, to: eventKey, relation: 'BREACH_FOR', tenantId: r.tenant_id })
  return { nodes: [node(r.tenant_id, key, 'breach', `Breach: ${title}`, body, props, `breach_register:${breachId}`)], edges }
}

/** True when any string inside v (to depth 8) holds a secret: checked whole, before any cut. */
function holdsSecret(v: unknown, depth = 0): boolean {
  if (typeof v === 'string') return containsSecret(v)
  if (!v || typeof v !== 'object' || depth > 8) return false
  return (Array.isArray(v) ? v : Object.values(v as Record<string, unknown>)).some(x => holdsSecret(x, depth + 1))
}

const str = (v: unknown): string => (typeof v === 'string' ? v : '')

const valueText = (label: string, v: IdValue | null): string =>
  (v ? `${label} ${clip(v.value, 100)} (${v.confidence}${v.ai ? ', AI' : ''})` : '')

export function extractIdentification(r: Row): GraphDelta {
  if (!r.tenant_id || !r.asset_id) return EMPTY
  const key = `identification:${r.asset_id}`
  const assetKey = `asset:${r.asset_id}`
  const input = {
    hostname: r.hostname, mac: r.mac_address, macVendor: r.hardware_vendor, osInfo: obj(r.os_info),
    deviceType: r.device_type, deviceTypeSource: r.device_type_source, inventory: obj(r.id_inventory),
  }
  // Fail closed: a secret in any raw input of identify(), which may cut it into a fragment safeDelta cannot
  // match. The hint and the IP are not cut by identify(): clip keeps a secret in them whole for safeDelta.
  if (holdsSecret(input)) return EMPTY
  const idn = identify(input)
  // and in every raw evidence string, before capEvidence cuts it
  if (holdsSecret([idn.evidence, idn.type, idn.vendor, idn.model_name, idn.os])) return EMPTY
  const evidence = capEvidence(idn.evidence)
  const deviceType = clip(r.device_type, 40) || null
  const deviceTypeSource = clip(r.device_type_source, 40) || null
  const h = obj(r.device_type_hint)
  // a hint with no label is left out; only string values are read
  const hint = h && str(h.label).trim() ? {
    type: clip(str(h.type), 40) || null, label: clip(str(h.label), 100), rule: clip(str(h.rule), 60) || 'unknown',
    confidence: clip(str(h.confidence), 20) || 'unknown', auto: h.auto === true,
  } : null
  const identified = {
    type: idn.type?.value ?? null, vendor: idn.vendor?.value ?? null, model: idn.model_name?.value ?? null,
    os: idn.os?.value ?? null, confidence: idn.confidence ?? null,
  }
  const aiFields = (['type', 'vendor', 'model', 'os'] as const).filter(f => (f === 'model' ? idn.model_name : idn[f])?.ai)
  const values = [valueText('type', idn.type), valueText('maker', idn.vendor), valueText('model', idn.model_name), valueText('OS', idn.os)].filter(Boolean)
  const body = [
    deviceType ? `Device type ${deviceType}, set ${deviceTypeSource === 'manual' ? 'by hand' : deviceTypeSource === 'agent' ? "by the device's own agent" : 'automatically by scans'}.` : '',
    values.length ? `Identified ${values.join(', ')}.` : 'Nothing identified yet.',
    evidence.length ? `Evidence: ${evidence.map(e => clip(`${e.field} ${e.value} (${e.confidence}) from ${e.source}: ${e.detail}`, EVIDENCE_CHARS)).join('; ')}.` : '',
    hint ? `Classifier hint: ${hint.label}, rule ${hint.rule}, confidence ${hint.confidence}${hint.auto ? ', applied automatically' : ''}.` : '',
    idn.open.length ? `Still unknown: ${idn.open.join(', ')}.` : '',
  ].filter(Boolean).join(' ')
  const name = clip(r.hostname || r.ip_address, 100) || 'unknown device'
  return {
    nodes: [node(r.tenant_id, key, 'identification', `How ${name} was identified`, body, {
      assetKey, deviceType, deviceTypeSource, identified, evidence, hint, open: idn.open, aiFields,
    })],
    edges: [{ from: key, to: assetKey, relation: 'IDENTIFIES', tenantId: r.tenant_id }],
  }
}
