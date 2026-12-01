// What the drift check reads from an agent's inventory, and how a change is written to the drift history
// (asset_drift). PURE. Used by services/drift.ts, routes/agents.ts (software) and routes/events.ts (accept).
// Tested in driftFacts.test.ts.
import { RISKY_PORTS } from './exposure'

/** Ports at or above this are left out: Windows hands out 49152+ to RPC services at each start and Linux
 *  32768+ as its ephemeral range, so they change at every reboot and are not services anyone opened. */
export const EPHEMERAL_FROM = 32768
const LOOPBACK = /^(127\.|::1$|::ffff:127\.|localhost$)/i

/**
 * The TCP ports the agent's own computer listens on from the network (not loopback-only, not ephemeral),
 * sorted; null when the inventory has no listening list (an older agent, a phone) so nothing is compared.
 */
export function agentListeningPorts(inventory: unknown): number[] | null {
  const listening = ((inventory ?? {}) as { network?: { listening?: unknown } }).network?.listening
  if (!Array.isArray(listening)) return null
  const ports = new Set<number>()
  for (const e of listening) {
    const r = (e ?? {}) as { protocol?: unknown; address?: unknown; port?: unknown; local_only?: unknown }
    if (String(r.protocol ?? '').toLowerCase() !== 'tcp') continue
    if (r.local_only === true || LOOPBACK.test(String(r.address ?? ''))) continue
    const port = Number(r.port)
    if (!Number.isInteger(port) || port <= 0 || port >= EPHEMERAL_FROM) continue
    ports.add(port)
  }
  return [...ports].sort((a, b) => a - b)
}

/** The computer's local administrators: their names when the agent may send them (privacy setting), and
 *  their number. null when the inventory says nothing about them. */
export function localAdminsOf(inventory: unknown): { names: string[] | null; count: number | null } | null {
  const s = ((inventory ?? {}) as { security?: Record<string, unknown> }).security
  if (!s) return null
  const raw = Array.isArray(s['local_admins']) ? s['local_admins'] as unknown[] : []
  const names = [...new Set(raw.map((a) => (typeof a === 'string' ? a : (a as { name?: unknown } | null)?.name))
    .filter((n): n is string => typeof n === 'string' && n.trim() !== '').map((n) => n.trim()))].sort()
  const count = typeof s['local_admin_count'] === 'number' ? s['local_admin_count'] as number : (names.length || null)
  if (!names.length && count == null) return null
  return { names: names.length ? names : null, count }
}

// Services people open on purpose above 1024 (web, remote administration, file sharing), on top of the
// risky ones (lib/exposure.ts RISKY_PORTS)
const SERVICE_PORTS = new Set([1080, 1194, 1723, 2049, 2222, 3000, 3128, 4444, 5000, 5601, 5800, 5985, 5986, 8000, 8008,
  8080, 8081, 8443, 8888, 9000, 9090, 9443, 10000])

/**
 * Whether a new port the agent reports raises an alert: a well-known service (below 1024), a risky one, or
 * a common web or remote-administration port. Other ports (an app picking a random port at each start:
 * 21617, 5468…) are recorded in the drift history only, or every restart would alert.
 */
export function agentPortAlerts(port: number): boolean {
  return port < 1024 || port in RISKY_PORTS || SERVICE_PORTS.has(port)
}

/** The history field of a drift alert (asset_drift.field). */
export function driftField(type: string, details: Record<string, unknown>): string {
  if (type === 'port_opened' || type === 'port_closed') return details['source'] === 'agent' ? 'agent_port' : 'port'
  if (type === 'version_downgrade' || type === 'version_upgrade') return 'os_version'
  return String(details['changed_attribute'] ?? type).slice(0, 24)
}

const text = (v: unknown): string | null => {
  if (v == null) return null
  if (Array.isArray(v)) return v.join(', ').slice(0, 500)
  return String(v).slice(0, 500)
}

/** The old and new value of a drift alert, as the history shows them. */
export function driftValues(type: string, details: Record<string, unknown>): { from: string | null; to: string | null } {
  if (type === 'port_opened') return { from: null, to: text(details['port']) }
  if (type === 'port_closed') return { from: text(details['port']), to: null }
  if (details['changed_attribute'] === 'local_admins' && Array.isArray(details['added'])) {
    return { from: text(details['from']), to: `added ${text(details['added'])}` }
  }
  return { from: text(details['from']), to: text(details['to']) }
}

export interface SoftwareRow { name: string; version?: string | null }
export interface SoftwareChange { from: string | null; to: string | null }
const label = (s: SoftwareRow) => (s.version ? `${s.name} ${s.version}` : s.name)

/**
 * Software installed, removed or changed version between two inventories (history only, decision D6), at
 * most `max` rows, the rest summed in a last row. A first inventory (nothing before) is not a change.
 */
export function softwareChanges(before: SoftwareRow[], after: SoftwareRow[], max = 50): SoftwareChange[] {
  if (!before.length) return []
  const key = (s: SoftwareRow) => s.name.toLowerCase()
  const old = new Map<string, SoftwareRow[]>(), now = new Map<string, SoftwareRow[]>()
  for (const s of before) old.set(key(s), [...(old.get(key(s)) ?? []), s])
  for (const s of after) now.set(key(s), [...(now.get(key(s)) ?? []), s])
  const out: SoftwareChange[] = []
  for (const [k, list] of now) {
    const was = old.get(k)
    const versions = (l: SoftwareRow[]) => l.map((s) => s.version ?? '').sort().join('|')
    if (!was) for (const s of list) out.push({ from: null, to: label(s) })
    else if (versions(was) !== versions(list)) out.push({ from: was.map(label).join(', '), to: list.map(label).join(', ') })
  }
  for (const [k, list] of old) if (!now.has(k)) for (const s of list) out.push({ from: label(s), to: null })
  if (out.length <= max) return out
  return [...out.slice(0, max - 1), { from: null, to: `and ${out.length - max + 1} more changes` }]
}
