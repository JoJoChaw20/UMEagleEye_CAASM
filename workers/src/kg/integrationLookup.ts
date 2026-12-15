/**
 * integrationLookup.ts - the chat's lookup_integration: ONE resource read live from the organisation's own
 * Azure, AWS or Snipe-IT ("is web-01 running right now?"). Only the Tenant Superadmin may use it (the Platform
 * Superadmin too is refused), the tenant comes from the signed-in user, and only the query that passed
 * liveQueryOf's allowlist goes out, only to that tenant's own enabled integrations. The result carries the
 * integration's name and kind and the records found: never its secret, its settings or a token.
 */
import { and, eq, isNull, sql } from 'drizzle-orm'
import { getDb } from '../db/client'
import { ascPg, descPg } from '../db/d1Sql'
import { integrations, sourceRecords } from '../db/schema.d1'
import { connectorOf } from '../lib/integrations/registry'
import { liveQueryOf, type LiveQuery } from '../lib/integrations/liveQuery'
import type { FetchResult, SourceRecord } from '../lib/integrations/types'
import type { ToolUser } from '../mcp/tools'
import { findRecords, type IntegrationRow } from '../services/integrationSync'
import type { Env } from '../types'

/** The most subrequests one lookup makes: STS + 4 AWS regions + the integration rows + the synced hint + 1 margin. */
export const LIVE_INTEGRATION_SUBREQUESTS = 8

export type LiveIntegrationKind = 'azure' | 'aws' | 'snipeit'
export type LookupArgs = { query: string; integration?: LiveIntegrationKind }

export interface LookupDeps {
  /** The tenant's enabled integrations. */
  integrations(tenantId: string): Promise<IntegrationRow[]>
  /** The synced record that matches the query (its name case-insensitively), if any: which integration has it,
   *  its region and its external id (for AWS the instance id). */
  hint(tenantId: string, q: LiveQuery): Promise<{ integrationId: string; region: string | null; externalId?: string | null } | null>
  find(row: IntegrationRow, q: LiveQuery, regionHint: string | null): Promise<FetchResult & { unchecked?: string[] }>
  now(): number // d1-lint-ok: JS now() clock, not SQL
}

const MAX_RECORDS = 5
const LIMIT = 10
const WINDOW_MS = 60_000
/** Live lookups per tenant in the last minute (per Worker isolate). */
const recent = new Map<string, number[]>()

const NOT_ALLOWED = "Only the organisation's Tenant Superadmin can look up integrations live."
const BAD_QUERY = 'Give one name, IP address or instance id (letters, digits, . _ : -).'
const NONE = 'No live integration is set up.'
const TOO_MANY = 'Too many live lookups this minute; use the synced data.'
const SYNCED_HINT = 'Answer from the synced inventory and say when it was synced.'

/** Whether one more lookup fits this tenant's minute; counts it when it does. */
function allow(tenantId: string, now: number): boolean {
  const kept = (recent.get(tenantId) ?? []).filter(t => now - t < WINDOW_MS)
  if (kept.length >= LIMIT) { recent.set(tenantId, kept); return false }
  kept.push(now)
  recent.set(tenantId, kept)
  return true
}

/** The same limiter, for the other live tool (list_integration): the 10 a minute are shared. */
export const allowLiveCall = allow

/** For AWS: the synced instance id of the hinted record, when the hint is for this integration and the id passes
 *  liveQueryOf's allowlist as an EC2 instance id. EC2's tag:Name filter is exact and case-sensitive, and a synced
 *  name may come from the private DNS name, so a name lookup by the instance id is what finds it. */
function awsInstanceQuery(row: IntegrationRow, hint: { integrationId: string; externalId?: string | null } | null): LiveQuery | null {
  if (row.kind !== 'aws' || !hint || hint.integrationId !== row.integrationId || !hint.externalId) return null
  const q = liveQueryOf(hint.externalId)
  return q && q.kind === 'id' && q.value === hint.externalId && q.value.startsWith('i-') ? q : null
}

/** An integration that is read live: enabled, a known connector, not an uploaded spreadsheet. */
const isLive = (r: IntegrationRow) => r.enabled && Boolean(connectorOf(r.kind)) && !connectorOf(r.kind)!.uploaded

function defaultDeps(env: Env): LookupDeps {
  const db = () => getDb(env)
  return {
    async integrations(tenantId) {
      // Only the columns findRecords needs; the secret and settings stay inside findRecords.
      const rows = await db().select({
        integrationId: integrations.integrationId, tenantId: integrations.tenantId, kind: integrations.kind, name: integrations.name,
        settings: integrations.settings, secret: integrations.secret, enabled: integrations.enabled,
      }).from(integrations).where(and(eq(integrations.tenantId, tenantId), eq(integrations.enabled, true))).orderBy(ascPg(integrations.createdAt)).limit(50)
      return rows as IntegrationRow[]
    },
    async hint(tenantId, q) {
      const [r] = await db().select({
        integrationId: sourceRecords.integrationId,
        region: sql<string | null>`${sourceRecords.data}->'cloud'->>'region'`,
        externalId: sourceRecords.externalId,
      }).from(sourceRecords)
        .innerJoin(integrations, eq(integrations.integrationId, sourceRecords.integrationId))
        .where(and(
          eq(sourceRecords.tenantId, tenantId), eq(integrations.tenantId, tenantId), eq(integrations.enabled, true), isNull(sourceRecords.removedAt),
          // The name matches ignoring case, an ip by equality with a member of the ips list (jsonb @> of a one-element
          // array), the external id exactly.
          sql`(lower(${sourceRecords.data}->>'name') = lower(${q.value})
            OR (json_type(${sourceRecords.data}, '$.ips') = 'array'
              AND EXISTS (SELECT 1 FROM json_each(${sourceRecords.data}, '$.ips') WHERE value = ${q.value}))
            OR ${sourceRecords.externalId} = ${q.value})`,
        )).orderBy(descPg(sourceRecords.changedAt)).limit(1)
      return r ? { integrationId: r.integrationId, region: r.region ?? null, externalId: r.externalId } : null
    },
    find: (row, q, regionHint) => findRecords(env, row, q, regionHint),
    now: () => Date.now(),
  }
}

/** The chat's lookup_integration runner. The tenant is the signed-in user's own; pickedTenant is never used
 *  (the Platform Superadmin, the only one who picks, is refused). */
export function integrationRunner(env: Env, user: ToolUser, pickedTenant: string | null | undefined, deps?: LookupDeps) {
  void pickedTenant
  return async (args: LookupArgs): Promise<unknown> => {
    if (user.role !== 'tenant_superadmin') return { error: NOT_ALLOWED }
    const tenantId = user.tenantId
    if (!tenantId) return { error: 'No organisation.' }
    const q = liveQueryOf(String(args?.query ?? ''))
    if (!q) return { error: BAD_QUERY }
    const d = deps ?? defaultDeps(env)
    const now = d.now()
    if (!allow(tenantId, now)) return { error: TOO_MANY }
    try {
      const live = (await d.integrations(tenantId)).filter(r => r.tenantId === tenantId && isLive(r))
      const hint = await d.hint(tenantId, q)
      let row: IntegrationRow | undefined
      // An explicit kind still prefers the integration of that kind that has synced the record (and its region).
      if (args.integration) row = live.find(r => r.kind === args.integration && r.integrationId === hint?.integrationId) ?? live.find(r => r.kind === args.integration)
      else row = (hint && live.find(r => r.integrationId === hint.integrationId)) || live[0]
      if (!row) return { error: NONE }
      const region = hint && hint.integrationId === row.integrationId ? hint.region : null
      const found = await d.find(row, awsInstanceQuery(row, hint) ?? q, region)
      if (!found.ok) return { error: String(found.error ?? 'The lookup failed').slice(0, 300), synced_hint: SYNCED_HINT }
      const records: SourceRecord[] = found.records.slice(0, MAX_RECORDS)
      const unchecked = found.unchecked ?? []
      const out: Record<string, unknown> = { source: 'live', integration: { name: row.name, kind: row.kind }, fetched_at: new Date(now).toISOString(), records }
      if (unchecked.length) out.unchecked_regions = unchecked
      if (!records.length && unchecked.length) out.note = `Not found in the regions read; these were not checked or could not be read: ${unchecked.join(', ')}`
      // Not found here says nothing about the other live integrations: name them (names and kinds only), so
      // "not found" is never claimed for them.
      const unread = records.length ? [] : live.filter(r => r.integrationId !== row!.integrationId).slice(0, 10)
      if (unread.length) {
        out.unread_integrations = unread.map(r => ({ name: r.name, kind: r.kind }))
        const list = `These integrations were not read: ${unread.map(r => `${r.name} (${r.kind})`).join(', ')}`
        out.note = out.note ? `${out.note}. ${list}` : `Not found in ${row.name}. ${list}`
      }
      return out
    } catch (err) {
      console.error('[kg-integration] lookup failed:', err instanceof Error ? err.name : 'error')
      return { error: 'The live lookup failed.', synced_hint: SYNCED_HINT }
    }
  }
}

/** What the route wires: the runner for the Tenant Superadmin, nothing for anyone else, so the tool is not
 *  offered to them and costs them no budget. The runner checks the role again. */
export function integrationRunnerFor(env: Env, user: ToolUser, pickedTenant: string | null | undefined) {
  return user.role === 'tenant_superadmin' ? integrationRunner(env, user, pickedTenant) : undefined
}
