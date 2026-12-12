// SNMP v2c communities of a tenant (tenants.snmp_communities, sealed with lib/secretBox.ts): set on the
// Scan Policy card, never sent back to the browser, and opened only to go with an active scan job as it
// is handed to the agent (heartbeat answer, GET /scans/pending). The agent keeps them for that scan only
// (agent-gui/eagleeye/engine/discover.py snmp_system) and asks each device found for sysDescr,
// sysObjectID and sysName. A job row never stores them.

import { eq } from 'drizzle-orm'
import type { getDb } from '../db/client'
import { tenants } from '../db/schema.d1'
import { openSecret, sealSecret } from '../lib/secretBox'

type Db = ReturnType<typeof getDb>

export const MAX_COMMUNITIES = 4
export const MAX_COMMUNITY_LENGTH = 64

/** The communities as they are stored: trimmed, without repeats, at most MAX_COMMUNITIES. */
export function cleanCommunities(list: readonly string[]): string[] {
  const out: string[] = []
  for (const raw of list) {
    const c = raw.trim()
    if (c && c.length <= MAX_COMMUNITY_LENGTH && !out.includes(c)) out.push(c)
  }
  return out.slice(0, MAX_COMMUNITIES)
}

/** How many communities a sealed value holds (shown on the page instead of the values). */
export async function communityCount(sealed: string | null, keyB64: string | undefined): Promise<number> {
  return (await openCommunities(sealed, keyB64)).length
}

export async function openCommunities(sealed: string | null, keyB64: string | undefined): Promise<string[]> {
  if (!sealed) return []
  try {
    const list = JSON.parse(await openSecret(sealed, keyB64)) as unknown
    return Array.isArray(list) ? cleanCommunities(list.filter((c): c is string => typeof c === 'string')) : []
  } catch (err) {
    console.error('SNMP communities could not be opened:', err)
    return []
  }
}

/** The value to store: null for none. */
export async function sealCommunities(list: readonly string[], keyB64: string | undefined): Promise<string | null> {
  const clean = cleanCommunities(list)
  return clean.length ? sealSecret(JSON.stringify(clean), keyB64) : null
}

interface Job { scanType?: string | null }

/** The jobs as the agent gets them: an active scan job carries the tenant's communities, if any. */
export async function withScanSecrets<T extends Job>(
  db: Db, keyB64: string | undefined, tenantId: string | null | undefined, jobs: T[],
): Promise<Array<T & { snmp_communities?: string[] }>> {
  if (!tenantId || !jobs.some((j) => j.scanType === 'active')) return jobs
  const [row] = await db.select({ sealed: tenants.snmpCommunities }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
  const communities = await openCommunities(row?.sealed ?? null, keyB64)
  if (!communities.length) return jobs
  return jobs.map((j) => (j.scanType === 'active' ? { ...j, snmp_communities: communities } : j))
}
