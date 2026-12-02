/**
 * Discovery page: which network each scan record belongs to, what kind of scan it was,
 * and the per-network summary cards. PURE (no DB); tested by scripts/pages-redesign-demo.ts.
 *
 * scan_results.network_info (from the agent, see routes/scans.ts ingest) holds
 *   subnet      the LAN the agent listens on for a passive record; the scanned range for an active one
 *   lan_subnet  the LAN the agent listens on (agent 2.2.4+), on both
 *   gateway_ip  the LAN's router
 *   trigger     'new_device' on an automatic new-device check (services/autoInvestigate.ts)
 */

export type ScanKind = 'passive' | 'investigation' | 'network' | 'host' | 'snmp'

export interface ScanRecordFacts {
  scanType: string
  subnet: string | null
  networkInfo: unknown
}

const CIDR = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/

function info(r: ScanRecordFacts): Record<string, unknown> {
  return r.networkInfo && typeof r.networkInfo === 'object' ? (r.networkInfo as Record<string, unknown>) : {}
}
const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)

export function isCidr(v: string | null | undefined): boolean {
  const m = v ? CIDR.exec(v) : null
  return !!m && Number(m[2]) <= 32 && m[1]!.split('.').every((o) => Number(o) <= 255)
}

export function scanKind(r: ScanRecordFacts): ScanKind {
  if (r.scanType === 'passive') return 'passive'
  if (r.scanType === 'snmp') return 'snmp'            // a network agent's crawl of routers and switches
  if (info(r)['trigger'] === 'new_device') return 'investigation'
  return isCidr(r.subnet) && !r.subnet!.endsWith('/32') ? 'network' : 'host'
}

/**
 * The network a record belongs to: a full scan's own range; otherwise the LAN the agent
 * was on. Null when the record says nothing about it (agents before 2.2.4 on single-host
 * scans, old passive records).
 */
export function networkOf(r: ScanRecordFacts): { subnet: string; gateway: string | null } | null {
  const i = info(r)
  const gateway = str(i['gateway_ip'])
  const kind = scanKind(r)
  const subnet = kind === 'network'
    ? r.subnet
    : kind === 'passive'
      ? str(i['lan_subnet']) ?? str(i['subnet'])
      : str(i['lan_subnet'])
  if (!subnet || !isCidr(subnet)) return null
  // A full scan of another range than the agent's own LAN: the LAN's gateway is not this range's.
  const sameLan = kind !== 'network' || str(i['lan_subnet']) === subnet
  return { subnet, gateway: sameLan ? gateway : null }
}

/** The networks a network agent's crawl reached (routes/network.ts keeps them on its record). */
export function crawlSubnetsOf(r: ScanRecordFacts): { subnet: string; gateway: string | null }[] {
  const crawl = info(r)['crawl']
  const list = crawl && typeof crawl === 'object' ? (crawl as Record<string, unknown>)['subnets'] : null
  if (!Array.isArray(list)) return []
  return list.flatMap((s) => {
    const subnet = s && typeof s === 'object' ? str((s as Record<string, unknown>)['subnet']) : null
    return subnet && isCidr(subnet) ? [{ subnet, gateway: str((s as Record<string, unknown>)['gateway']) }] : []
  })
}

/** The passive network a record was heard on (folding key, see routes/scans.ts ingest). */
export function passiveNetworkOf(network: { subnet?: string | null; lan_subnet?: string | null } | null | undefined): string | null {
  return str(network?.lan_subnet) ?? str(network?.subnet)
}

function ipToInt(ip: string): number | null {
  if (!IPV4.test(ip)) return null
  const parts = ip.split('.').map(Number)
  if (parts.some((p) => p > 255)) return null
  return ((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!
}

export function ipInCidr(ip: string, cidr: string): boolean {
  const m = CIDR.exec(cidr)
  const addr = ipToInt(ip)
  if (!m || addr === null) return false
  const base = ipToInt(m[1]!)
  const bits = Number(m[2])
  if (base === null || bits > 32) return false
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0
  return ((addr & mask) >>> 0) === ((base & mask) >>> 0)
}

export interface NetworkRecord extends ScanRecordFacts {
  scanId: string
  agentId: string | null
  status: string
  hostsDiscovered: number
  startedAt: Date | string
  completedAt: Date | string | null
}

export interface NetworkSummary {
  subnet: string
  gateway: string | null
  /** Computer agents with records on it (a network agent's crawl is in mapped_by) */
  agent_ids: string[]
  /** Last passive upload heard on it, and that record (its hosts) */
  last_heard_at: string | null
  last_heard_scan_id: string | null
  /** Last completed full scan of the range, and how many hosts it found */
  last_full_scan: { scan_id: string; at: string; hosts: number } | null
  /** Distinct IPs seen on it (any scan) in the last 24 hours */
  hosts_24h: number
  /** Open new-device alerts whose IP is in the range */
  new_devices: number
  /** Computer agent that was on it most recently (the one "Scan this network" uses) */
  latest_agent_id: string | null
  latest_at: string
  /** Network agents whose crawl reached it */
  mapped_by: string[]
  /** Known only from network agents' crawls: Discovery shows it inside the crawl's card */
  crawl_only: boolean
}

/** One network agent's crawls: shown once on Discovery, with every network they reached. */
export interface CrawlSummary {
  agent_id: string | null
  /** Newest completed crawl: what it read */
  last_crawl: { scan_id: string; at: string; devices: number; links: number; located: number } | null
  /** Newest crawl of any outcome */
  latest: { scan_id: string; at: string; status: string }
  crawls: number
  /** Every network its crawls reached in the window, by address */
  subnets: { subnet: string; gateway: string | null }[]
}

const iso = (v: Date | string | null): string | null => (v == null ? null : new Date(v).toISOString())
const whenOf = (r: NetworkRecord) => new Date(r.completedAt ?? r.startedAt).getTime()
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0)

/**
 * One summary per network, most recently active first. ipsByScan: the IPs in each record
 * of the last 24 hours. newDeviceIps: the IPs of open new-device alerts. A crawl reads every
 * network its routers are on: it adds its hosts there and names its agent in mapped_by, but its
 * time and agent are not the network's own (one crawl would otherwise repeat on every card).
 */
export function buildNetworks(
  records: NetworkRecord[], ipsByScan: Map<string, string[]>, newDeviceIps: string[],
): NetworkSummary[] {
  type Acc = NetworkSummary & { ips: Set<string>; agents: Set<string>; mappers: Set<string>; ownTs: number; crawlTs: number }
  const nets = new Map<string, Acc>()
  for (const r of records) {
    const kind = scanKind(r)
    const own = kind === 'snmp' ? crawlSubnetsOf(r) : [networkOf(r)].filter((x) => x !== null)
    const when = whenOf(r)
    for (const net of own) {
      let n = nets.get(net.subnet)
      if (!n) {
        n = {
          subnet: net.subnet, gateway: net.gateway, agent_ids: [], last_heard_at: null, last_heard_scan_id: null, last_full_scan: null,
          hosts_24h: 0, new_devices: 0, latest_agent_id: null, latest_at: new Date(when).toISOString(), mapped_by: [], crawl_only: true,
          ips: new Set(), agents: new Set(), mappers: new Set(), ownTs: -Infinity, crawlTs: -Infinity,
        }
        nets.set(net.subnet, n)
      }
      if (!n.gateway && net.gateway) n.gateway = net.gateway
      for (const ip of ipsByScan.get(r.scanId) ?? []) if (ipInCidr(ip, net.subnet)) n.ips.add(ip)
      if (kind === 'snmp') {
        if (r.agentId) n.mappers.add(r.agentId)
        n.crawlTs = Math.max(n.crawlTs, when)
        continue
      }
      n.crawl_only = false
      // A full scan from another network (through a router: the agent's own LAN is not this range) is this
      // network's scan, but its agent was never on it (lab, 2 Dec: such cards said "Agent moved away")
      const lan = str(info(r)['lan_subnet'])
      const routed = kind === 'network' && lan !== null && lan !== net.subnet
      if (r.agentId && !routed) n.agents.add(r.agentId)
      if (when > n.ownTs) {
        n.ownTs = when
        if (r.agentId && !routed) n.latest_agent_id = r.agentId
      }
      if (kind === 'passive' && (!n.last_heard_at || when > Date.parse(n.last_heard_at))) {
        n.last_heard_at = iso(new Date(when))
        n.last_heard_scan_id = r.scanId
      }
      if (kind === 'network' && r.status === 'completed' && (!n.last_full_scan || when > Date.parse(n.last_full_scan.at))) {
        n.last_full_scan = { scan_id: r.scanId, at: new Date(when).toISOString(), hosts: r.hostsDiscovered }
      }
    }
  }
  return [...nets.values()]
    .map(({ ips, agents, mappers, ownTs, crawlTs, ...n }) => ({
      ...n,
      agent_ids: [...agents],
      mapped_by: [...mappers],
      latest_at: new Date(Number.isFinite(ownTs) ? ownTs : crawlTs).toISOString(),
      hosts_24h: ips.size,
      new_devices: newDeviceIps.filter((ip) => ipInCidr(ip, n.subnet)).length,
    }))
    .sort((a, b) => Date.parse(b.latest_at) - Date.parse(a.latest_at))
}

/** One summary per network agent from its crawl records, most recent first. */
export function buildCrawls(records: NetworkRecord[]): CrawlSummary[] {
  const byAgent = new Map<string, CrawlSummary & { ts: number; doneTs: number; nets: Map<string, string | null> }>()
  for (const r of records) {
    if (scanKind(r) !== 'snmp') continue
    const when = whenOf(r)
    const key = r.agentId ?? ''
    let c = byAgent.get(key)
    if (!c) {
      c = { agent_id: r.agentId, last_crawl: null, latest: { scan_id: r.scanId, at: new Date(when).toISOString(), status: r.status },
        crawls: 0, subnets: [], ts: -Infinity, doneTs: -Infinity, nets: new Map() }
      byAgent.set(key, c)
    }
    c.crawls++
    if (when > c.ts) { c.ts = when; c.latest = { scan_id: r.scanId, at: new Date(when).toISOString(), status: r.status } }
    if (r.status === 'completed' && when > c.doneTs) {
      c.doneTs = when
      const crawl = (info(r)['crawl'] ?? {}) as Record<string, unknown>
      c.last_crawl = { scan_id: r.scanId, at: new Date(when).toISOString(),
        devices: num(crawl['devices']), links: num(crawl['links']), located: num(crawl['located']) }
    }
    for (const s of crawlSubnetsOf(r)) if (!c.nets.get(s.subnet)) c.nets.set(s.subnet, s.gateway)
  }
  const order = (cidr: string) => ipToInt(cidr.split('/')[0]!) ?? 0
  return [...byAgent.values()]
    .sort((a, b) => b.ts - a.ts)
    .map(({ ts: _ts, doneTs: _done, nets, ...c }) => ({
      ...c,
      subnets: [...nets].map(([subnet, gateway]) => ({ subnet, gateway })).sort((a, b) => order(a.subnet) - order(b.subnet)),
    }))
}
