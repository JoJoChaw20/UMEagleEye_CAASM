// The discovery sensor (plan Part 5.2, decision D5): for each network, one agent finds the devices that
// have no agent (it listens all the time, runs the weekly network scan and the new-device checks), and the
// other agents on that network only do the inventory of their own computer, so ten PCs do not all listen
// to and scan one network. PURE; the database side is services/discoverySensor.ts. Tested in
// discoverySensor.test.ts.
//
// Chosen automatically: a network agent first (a box set up for this, 8b), then a server, then a desktop
// or virtual machine, then anything else, a laptop last (it leaves with its owner); among equals the one online, then the one heard from last. The
// current choice is kept while it is still on the network and not offline (no switching back and forth).
// A person may choose instead (Change on the Discovery page); that choice holds while the agent is on
// the network and not offline, and the automatic one stands in meanwhile.
import { agentNetworks, type RouteAgent } from './agentRouting'

export interface SensorCandidate extends Pick<RouteAgent, 'agent_id' | 'name' | 'networks' | 'local_ip' | 'liveness' | 'scanner' | 'last_heartbeat' | 'kind'> {
  /** from its computer's inventory: hardware.form_factor (laptop, desktop, virtual…) and os.role */
  formFactor?: string | null
  osRole?: string | null
}
/** One network's sensor (discovery_sensors): the agent doing it now, and the agent a person chose, if
 *  any (kept while it cannot do it: offline or away; the automatic choice stands in meanwhile). */
export interface SensorChoice {
  network: string
  agent_id: string
  manual_agent_id: string | null
}

/** Networks bigger than this are not given a sensor (a /16 is not a LAN anyone listens to as one). */
const MIN_PREFIX = 16

/** How well suited an agent's computer is to stay on the network: 4 a network agent, 3 server, 2 desktop
 *  or VM, 1 unknown, 0 laptop. */
export function stayScore(c: Pick<SensorCandidate, 'formFactor' | 'osRole' | 'kind'>): number {
  if (c.kind === 'network') return 4
  if (c.osRole === 'server' || c.osRole === 'domain_controller' || c.formFactor === 'server') return 3
  if (c.formFactor === 'desktop' || c.formFactor === 'virtual' || c.formFactor === 'all_in_one') return 2
  if (c.formFactor === 'laptop' || c.formFactor === 'tablet' || c.formFactor === 'phone') return 0
  return 1
}

const usable = (c: SensorCandidate) => c.liveness !== 'offline' && c.scanner !== false
const onNetwork = (c: SensorCandidate, network: string) => agentNetworks(c).nets.some((n) => n.text === network)

/** The networks with at least one agent on them that could be a sensor. */
export function sensorNetworks(agents: SensorCandidate[]): string[] {
  const out = new Set<string>()
  for (const a of agents) for (const n of agentNetworks(a).nets) if (n.prefix >= MIN_PREFIX) out.add(n.text)
  return [...out].sort()
}

/** The sensor of every network, from the agents and the choices stored so far. */
export function chooseSensors(agents: SensorCandidate[], stored: SensorChoice[]): SensorChoice[] {
  const out: SensorChoice[] = []
  for (const network of sensorNetworks(agents)) {
    const here = agents.filter((a) => onNetwork(a, network) && usable(a))
    if (!here.length) continue
    const prev = stored.find((s) => s.network === network)
    const manual = prev?.manual_agent_id ?? null
    const can = (id: string | null | undefined) => !!id && here.some((a) => a.agent_id === id)
    if (can(manual)) { out.push({ network, agent_id: manual!, manual_agent_id: manual }); continue }
    if (can(prev?.agent_id)) { out.push({ network, agent_id: prev!.agent_id, manual_agent_id: manual }); continue }
    const best = [...here].sort((x, y) => stayScore(y) - stayScore(x)
      || Number(y.liveness !== 'degraded') - Number(x.liveness !== 'degraded')
      || String(y.last_heartbeat ?? '').localeCompare(String(x.last_heartbeat ?? ''))
      || x.agent_id.localeCompare(y.agent_id))[0]!
    out.push({ network, agent_id: best.agent_id, manual_agent_id: manual })
  }
  return out
}

/**
 * What discovery asks of one agent: 'sensor' (it listens), 'other' (another agent is the sensor of every
 * network it is on: inventory only), or null (no sensor anywhere it is: its own settings decide).
 */
export function discoveryRole(agent: Pick<SensorCandidate, 'agent_id' | 'networks' | 'local_ip'>, sensors: { network: string; agent_id: string }[]): 'sensor' | 'other' | null {
  if (sensors.some((s) => s.agent_id === agent.agent_id)) return 'sensor'
  // networks too large to have a sensor (sensorNetworks) do not count
  const nets = agentNetworks(agent).nets.filter((n) => n.prefix >= MIN_PREFIX).map((n) => n.text)
  if (nets.length && nets.every((n) => sensors.some((s) => s.network === n))) return 'other'
  return null
}
