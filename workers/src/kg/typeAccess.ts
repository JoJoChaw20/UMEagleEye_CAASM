/**
 * kg/typeAccess.ts: which knowledge-graph records and problem rules a role may read in chat
 * (docs/superpowers/specs/2027-01-02-chatbot-rbac-scope-design.md). The rule: the chatbot tells a user only what
 * their own pages would show them, so each record type needs the action of the page that shows it, and a problem
 * needs every action its rule reads. An unknown type or rule is never listed, so it stays hidden (fail closed).
 * PURE: access.ts turns these lists into SQL and Vectorize filters; agent.ts uses the wording.
 */
import { ACTION_BY_KEY, ACTION_KEYS, decide, type ActionKey } from '../lib/actions'

export type AccessUser = { role: string; tenantId?: string | null; actions: readonly string[] }

/** Record type → the actions its page needs (all of them). `problem` goes by RULE_ACTIONS instead. */
export const TYPE_ACTIONS: Readonly<Record<string, readonly ActionKey[]>> = {
  asset: ['asset.view'], address: ['asset.view'], identifier: ['asset.view'], identification: ['asset.view'], drift: ['asset.view'], software: ['asset.view'],
  sbom: ['sbom.view'], dependency: ['sbom.view'],
  event: ['alert.view'], cve: ['alert.view'],
  // the threat-intel matches page needs both (routes/cti.ts matches)
  indicator: ['cti.view', 'alert.view'],
  advisory: ['advisory.view'], fix_check: ['advisory.view'],
  ti_event: ['ti_event.view'],
  agent: ['agent.view'], sensor: ['agent.view'],
  topology: ['network.view'], link: ['network.view'],
  relationship: ['relationship.view'],
  scan: ['scan.view'],
  breach: ['breach.view'],
  // their bodies carry the dashboard's figures
  posture: ['dashboard.view'], status: ['dashboard.view'],
}

/** Problem rule (kg/rules.ts) → every action the facts it reads need. */
export const RULE_ACTIONS: Readonly<Record<string, readonly ActionKey[]>> = {
  exposed_critical_with_advisory: ['asset.view', 'advisory.view'],
  exposed_risky_port: ['asset.view'],
  asset_without_sbom: ['asset.view', 'sbom.view'],
  open_alert_ageing: ['alert.view'],
  agent_offline: ['agent.view'],
  scans_failing: ['scan.view'],
  stale_posture: ['dashboard.view'],
}

export const TENANT_TYPES: readonly string[] = [...Object.keys(TYPE_ACTIONS), 'problem']
export const TENANT_RULES: readonly string[] = Object.keys(RULE_ACTIONS)
/** The shared (all_staff) node types scripts/kg/build-system-graph.mjs makes: reference and product docs. */
export const SHARED_TYPES: readonly string[] = ['doc', 'file', 'tactic', 'technique', 'cwe']

/** What each view action shows, in the words of the "areas this role lacks" line. */
export const AREA_OF: Readonly<Partial<Record<ActionKey, string>>> = {
  'dashboard.view': 'overall status and security score',
  'asset.view': 'devices, their software, addresses and changes',
  'sbom.view': 'device SBOMs and dependencies',
  'alert.view': 'alerts and the CVEs on them',
  'cti.view': 'threat indicators matched to alerts',
  'advisory.view': 'advisories and fix checks',
  'ti_event.view': 'threat events',
  'agent.view': 'endpoint agents and sensors',
  'network.view': 'the network map and topology',
  'relationship.view': 'asset relationships',
  'scan.view': 'scans',
  'breach.view': 'the PDPA breach register',
}
export const VIEW_ACTIONS: readonly ActionKey[] = ACTION_KEYS.filter(k => k in AREA_OF)

const passes = (user: AccessUser, keys: readonly ActionKey[]) => keys.every(k => decide(user, k).ok)

/** The problem rules whose every action passes decide(). */
export function allowedRules(user: AccessUser): string[] {
  return TENANT_RULES.filter(r => passes(user, RULE_ACTIONS[r]!))
}

/** The record types whose every action passes decide(), plus `problem` when any rule does; TENANT_TYPES order. */
export function allowedTypes(user: AccessUser): string[] {
  const anyRule = allowedRules(user).length > 0
  return TENANT_TYPES.filter(t => (t === 'problem' ? anyRule : passes(user, TYPE_ACTIONS[t]!)))
}

const ALIAS: Readonly<Record<string, string>> = { alert: 'event', device: 'asset', vulnerability: 'cve' }

/** A counted type as the model spelled it (plural, case, alias) → the tenant record type, or null. */
export function tenantTypeOf(type: string): string | null {
  const x = String(type ?? '').trim().toLowerCase()
  if (!x) return null
  const tries = [x, x.endsWith('ies') ? `${x.slice(0, -3)}y` : '', x.endsWith('es') ? x.slice(0, -2) : '', x.endsWith('s') ? x.slice(0, -1) : '']
  for (const c of tries) {
    if (!c) continue
    if (TENANT_TYPES.includes(c)) return c
    if (ALIAS[c]) return ALIAS[c]!
  }
  return null
}

/** The view actions this user does not hold (decide refuses). */
export function missingViewActions(user: AccessUser): ActionKey[] {
  return VIEW_ACTIONS.filter(k => !decide(user, k).ok)
}

/** The prompt line naming each area this role lacks, with the fixed reply to give; null when nothing is missing. */
export function missingAreasLine(user: AccessUser): string | null {
  const missing = missingViewActions(user)
  if (!missing.length) return null
  const list = missing.map(k => `${ACTION_BY_KEY[k].label} (${AREA_OF[k]})`).join(', ')
  return `This user's role does not include: ${list}. If asked about those areas, reply "Your role doesn't include <action>, so I can't see <area>. Ask your Tenant Superadmin." and give nothing else about them.`
}

/** The fixed refusal when every problem rule is out of reach. */
export function problemRefusal(verb: 'listed' | 'counted'): string {
  return `Your role doesn't include any of the views problems are found from, so problems can't be ${verb}. Ask your Tenant Superadmin.`
}

/**
 * Null unless `type` names a tenant record type missing from `types` (missing `types` counts as none). Then the
 * refusal naming the action labels it needs; it never says how many records there are.
 */
export function typeRefusal(type: string, types: readonly string[] | undefined): string | null {
  const t = tenantTypeOf(type)
  if (!t || (types ?? []).includes(t)) return null
  if (t === 'problem') return problemRefusal('counted')
  const labels = TYPE_ACTIONS[t]!.map(k => `"${ACTION_BY_KEY[k].label}"`).join(' and ')
  return `Your role doesn't include ${labels}, so ${t} records can't be counted. Ask your Tenant Superadmin.`
}
