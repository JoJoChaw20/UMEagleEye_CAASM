/**
 * Criticality v3 (1-10): how IMPORTANT an asset is, if it were compromised. Shown on screen as Importance
 * (lib/importance.ts: Low, Medium, High, Critical); the number stays in every formula.
 *
 * v2 (lib/criticalityV2.ts, kept for the comparison script) looked at the device type, a domain
 * controller, exposure, scanned ports and the hostname. v3 adds what the business depends on (plan Part 4.2):
 *  - Roles from what the agent reports (lib/assetRoles.ts): business software (accounting, payroll, point
 *    of sale, common in Malaysian SMEs) +2, a database, mail, web, file or backup server +1, at most +2 in
 *    all; a domain controller keeps its own +2.
 *  - Personal data a PERSON marked (PDPA): +1 personal, +2 sensitive. Suggestions do not count.
 *  - The agent's own listening ports, but only when no active scan has checked the ports: a managed server
 *    no longer scores low because no scan reached it, and a scanned one is judged on what is reachable.
 *  - An AI-inferred role (step 9, Part 8) counts +1 at most and lowers the confidence.
 * Same base, exposure, port and hostname weights as v2, so the two are comparable (scripts/compare-scorers.ts).
 * Pure; tested in criticalityV3.test.ts.
 */
import { inventoryRoles, ROLE_CAP, ROLES } from './assetRoles'
import { agentListeningPorts } from './driftFacts'
import { DATABASE_PORTS, HIGH_RISK_PORTS, KERBEROS, LDAP } from './portCatalog'
import { importanceLevel, type ImportanceLevel } from './importance'
import type { CriticalityFactor, FactorSource, ScoringInputV2 } from './criticalityV2'

export interface ScoringInputV3 extends ScoringInputV2 {
  /** assets.personal_data: set by a person only (none | personal | sensitive) */
  personalData?: string | null
  /** assets.endpoint_inventory: roles (software_roles, listening programs) and listening ports */
  inventory?: unknown
  /** A role the AI named for an asset nothing else identifies (Part 8), e.g. "point-of-sale terminal" */
  inferredRole?: string | null
}

export interface ScoringResultV3 {
  model: 3
  score: number
  level: ImportanceLevel
  confidence: 'high' | 'medium' | 'low'
  breakdown: { base: number; role: number; personalData: number; internetFacing: number; portRisk: number; hostnameHints: number }
  details: CriticalityFactor[]
  factors: string[]
  unknowns: string[]
}

const BASE_SCORE: Record<string, number> = { network: 6, server: 5, iot: 4, workstation: 3, mobile: 3, unknown: 3 }
const TYPE_LABEL: Record<string, string> = { network: 'Network device', server: 'Server', iot: 'IoT device', mobile: 'Mobile device', workstation: 'Workstation', unknown: 'Unidentified device' }

function extractPortNumbers(raw: unknown[]): number[] {
  return raw
    .map(p => (typeof p === 'object' && p !== null && 'port' in p ? Number((p as Record<string, unknown>).port) : parseInt(String(p), 10)))
    .filter(n => !isNaN(n) && n > 0)
}
const sign = (n: number) => (n > 0 ? `+${n}` : n < 0 ? `−${-n}` : '0')

export function computeCriticalityV3(input: ScoringInputV3): ScoringResultV3 {
  const details: CriticalityFactor[] = []
  const unknowns: string[] = []
  const add = (label: string, points: number, source: FactorSource) => details.push({ label, points, source })

  // ── Device type, with where it came from (as v2) ──
  const type = BASE_SCORE[input.deviceType] !== undefined ? input.deviceType : 'unknown'
  const typeSource: FactorSource = input.deviceTypeSource === 'manual' ? 'manual' : input.deviceTypeSource === 'agent' ? 'agent' : 'scan'
  const typeHint = input.deviceTypeHint
  const fromHint = typeSource === 'scan' && !!typeHint?.auto && typeHint.type === type
  const typeHow = type === 'unknown' ? 'type not identified'
    : typeSource === 'manual' ? 'set by hand' : typeSource === 'agent' ? 'confirmed by agent'
      : fromHint ? `inferred from ${typeHint!.evidence}` : 'inferred from scans'
  const base = BASE_SCORE[type]!
  add(`${TYPE_LABEL[type]} (${typeHow})`, base, typeSource)
  if (type === 'unknown') unknowns.push(typeHint ? `device type (suggested: ${typeHint.label}, ${typeHint.confidence} confidence)` : 'device type')

  // ── Reachable services: scanned ports; the agent's own when no active scan has looked ──
  const portsScanned = Array.isArray(input.osInfo?.['ports'])
  const agentPorts = agentListeningPorts(input.inventory)
  const portSource: FactorSource = portsScanned ? 'scan' : 'agent'
  const ports = portsScanned ? extractPortNumbers(input.osInfo['ports'] as unknown[]) : (agentPorts ?? [])
  const seen = portsScanned ? 'seen by scan' : 'listening, reported by agent'
  if (!portsScanned && !agentPorts) unknowns.push('open ports (no active scan or agent yet)')

  // ── Role ──
  let role = 0
  if (input.agentRole === 'domain_controller') {
    role = 2; add('Directory service: domain controller (reported by agent)', 2, 'agent')
  } else if (ports.includes(KERBEROS) && LDAP.some(p => ports.includes(p))) {
    role = 2; add(`Directory service: Kerberos and LDAP (${seen})`, 2, portSource)
  }
  let fromRoles = 0
  for (const r of inventoryRoles(input.inventory).sort((a, b) => ROLES[b].points - ROLES[a].points)) {
    const pts = Math.min(ROLES[r].points, ROLE_CAP - fromRoles)
    if (pts <= 0) { add(`${ROLES[r].label} (reported by agent; at most +${ROLE_CAP} from roles)`, 0, 'agent'); continue }
    fromRoles += pts; add(`${ROLES[r].label} (reported by agent)`, pts, 'agent')
  }
  let aiRole = false
  if (!fromRoles && role === 0 && input.inferredRole) {
    aiRole = true; fromRoles = 1; add(`Likely ${input.inferredRole} (AI-inferred)`, 1, 'inferred')
  }
  role += fromRoles

  // ── Personal data, as a person marked it ──
  const personalData = input.personalData === 'sensitive' ? 2 : input.personalData === 'personal' ? 1 : 0
  if (personalData) add(input.personalData === 'sensitive' ? 'Holds sensitive personal data (marked by a person)' : 'Holds personal data (marked by a person)', personalData, 'manual')

  // ── Exposure (as v2) ──
  let internetFacing = 0
  if (input.isInternetFacing) {
    internetFacing = 2
    const confirmed = input.internetFacingOverride != null
    add(`Internet-facing (${confirmed ? 'confirmed by analyst' : 'inferred: it is the gateway'})`, 2, confirmed ? 'analyst' : 'inferred')
  }
  let portRisk = 0
  const riskyAll = [...new Set(ports.filter(p => HIGH_RISK_PORTS[p]))]
  const risky = riskyAll.slice(0, 2)
  if (risky.length) {
    portRisk += risky.length
    const name = (p: number) => `${HIGH_RISK_PORTS[p]} ${p}`
    const extra = riskyAll.slice(2)
    add(`High-risk service ${risky.map(name).join(', ')} (${seen})` + (extra.length ? `; also ${extra.map(name).join(', ')}, not counted (at most +2)` : ''), risky.length, portSource)
  }
  if (ports.some(p => DATABASE_PORTS.has(p)) && !inventoryRoles(input.inventory).includes('database')) {
    portRisk += 1; add(`Database service (${seen})`, 1, portSource)
  }
  if (ports.length >= 10) { portRisk += 1; add(`${ports.length} ports open, wide surface (${seen})`, 1, portSource) }

  // ── Hostname hints (as v2) ──
  const h = (input.hostname ?? '').toLowerCase()
  let hostnameHints = 0
  const hint = (re: RegExp, label: string, pts: number) => { if (re.test(h)) { hostnameHints += pts; add(label, pts, 'hostname') } }
  hint(/\b(prod|production|live|critical)\b/, 'Production hostname', 1)
  hint(/\b(db|sql|database|mysql|postgres|oracle|redis|mongo)\b/, 'Database hostname', 1)
  hint(/\b(gw|gateway|fw|firewall|core|border|dmz|proxy)\b/, 'Network perimeter hostname', 1)
  hint(/\b(dev|develop|test|staging|lab|sandbox|qa)\b/, 'Non-production hostname', -1)

  const score = Math.max(1, Math.min(10, base + role + personalData + internetFacing + portRisk + hostnameHints))
  const confidence: ScoringResultV3['confidence'] = unknowns.length || aiRole ? 'low'
    : (typeSource === 'manual' || typeSource === 'agent') ? 'high' : 'medium'
  return {
    model: 3, score, level: importanceLevel(score), confidence,
    breakdown: { base, role, personalData, internetFacing, portRisk, hostnameHints },
    details, factors: details.map(d => `${d.label} (${sign(d.points)})`), unknowns,
  }
}
