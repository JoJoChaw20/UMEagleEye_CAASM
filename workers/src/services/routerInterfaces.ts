// The addresses of the routers and switches a network agent reads (assets.network_device.addresses, from
// POST /network/topology): each is that device's own interface. A network scan that reaches one (the
// gateway .1 of every network scanned through a router) must not make it a new device: the device is
// already known over SNMP and scanned at its own address (lab, 2 Dec: 10.10.1.1, 10.10.10.1, 10.10.20.1
// and 10.10.99.1 each became a nameless "network" device). Tested in routerInterfaces.test.ts.
import { and, eq, isNotNull } from 'drizzle-orm'
import type { getDb } from '../db/client'
import { assets } from '../db/schema.d1'

type Db = ReturnType<typeof getDb>

/** Every interface address of these polled devices except the one each is known by (its own asset IP). */
export function routerInterfaceIps(devices: { ipAddress: string | null; networkDevice: unknown }[]): Set<string> {
  const out = new Set<string>()
  for (const d of devices) {
    const list = (d.networkDevice as { addresses?: unknown } | null)?.addresses
    if (!Array.isArray(list)) continue
    for (const a of list) {
      const ip = (a as { ip?: unknown } | null)?.ip
      if (typeof ip === 'string' && ip && ip !== d.ipAddress) out.add(ip)
    }
  }
  return out
}

/** The hosts of a scan without the polled routers' and switches' own interface addresses, and how many were left out. */
export async function withoutRouterInterfaces<H extends { ip: string }>(db: Db, tenantId: string, hosts: H[]): Promise<{ hosts: H[]; skipped: number }> {
  const devices = await db.select({ ipAddress: assets.ipAddress, networkDevice: assets.networkDevice })
    .from(assets).where(and(eq(assets.tenantId, tenantId), isNotNull(assets.networkDevice)))
  const skip = routerInterfaceIps(devices)
  if (!skip.size) return { hosts, skipped: 0 }
  const kept = hosts.filter((h) => !skip.has(h.ip))
  return { hosts: kept, skipped: hosts.length - kept.length }
}
