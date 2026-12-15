/**
 * integrationList.ts - the chat's list_integration: the FIRST PAGE of the organisation's own Azure VMs, EC2
 * instances or Snipe-IT assets, read live ("which VMs are running right now?"). Read-only. Only the Tenant
 * Superadmin may use it (the Platform Superadmin too is refused), the tenant comes from the signed-in user (a
 * picked tenant is never used), and the 10 live calls a tenant may make a minute are shared with
 * lookup_integration. Every refusal (role, arguments, Snipe-IT with a filter, the limit) happens before any
 * database query or fetch.
 *
 * The result is bounded: at most LIST_MAX records, each a projection (toListRecord) without the owner, MACs,
 * serial, console URL or the Azure subscription id, and the whole result fitted under LIST_RESULT_CHARS so the
 * chat never cuts it into a preview. It never carries the integration's secret, settings, a token or the
 * provider's own error text (which can name the subscription, directory or base URL): a failure is a short
 * generic message with the HTTP status or a category. A list that is not complete says so, and says not to
 * claim that none exist. The chat tool (agent.ts) adds the ref the answer cites.
 *
 * Subrequests, worst case (LIVE_LIST_SUBREQUESTS = 7): 1 D1 query (the integration rows), then AWS =
 * STS + 4 regions = 5 (total 6), Azure = token + 3 pages = 4 (total 5), Snipe-IT = 1 (total 2). 1 spare.
 */
import { and, eq } from 'drizzle-orm'
import { getDb } from '../db/client'
import { ascPg } from '../db/d1Sql'
import { integrations } from '../db/schema.d1'
import { connectorOf } from '../lib/integrations/registry'
import { LIST_FILTERS, type ListFilter, type SourceRecord } from '../lib/integrations/types'
import type { ToolUser } from '../mcp/tools'
import { listRecords, type ListResult } from '../services/integrationList'
import type { IntegrationRow } from '../services/integrationSync'
import type { Env } from '../types'
import { allowLiveCall, type LiveIntegrationKind } from './integrationLookup'

export type { ListResult } from '../services/integrationList'

/** The most subrequests one list makes: see the header. */
export const LIVE_LIST_SUBREQUESTS = 7
/** The most records one list shows. */
export const LIST_MAX = 25
/** The result's JSON is fitted under this: agent.ts's RESULT_CHARS (6000), less room for the ref it adds. */
export const LIST_RESULT_CHARS = 5600

export type ListArgs = { integration: LiveIntegrationKind; filter?: ListFilter }

/** One listed resource, as the chat sees it. Each IP list holds at most 4. */
export interface LiveListRecord {
  external_id: string; name: string | null; status: string | null; status_label: string | null; region: string | null
  size: string | null; os: string | null; asset_tag: string | null; private_ips: string[]; public_ips: string[]
}

export interface ListDeps {
  /** The tenant's enabled integrations, oldest first. */
  integrations(tenantId: string): Promise<IntegrationRow[]>
  list(row: IntegrationRow, filter: ListFilter): Promise<ListResult>
  now(): number // d1-lint-ok: JS now() clock, not SQL
}

const KINDS: readonly LiveIntegrationKind[] = ['azure', 'aws', 'snipeit']
const LABEL: Record<LiveIntegrationKind, string> = { azure: 'Azure', aws: 'AWS', snipeit: 'Snipe-IT' }
const MAX_IPS = 4
const MAX_TEXT = 120

const NOT_ALLOWED = "Only the organisation's Tenant Superadmin can look up integrations live."
const BAD_ARGS = 'Choose azure, aws or snipeit, and a filter of all, running, stopped or public.'
const SNIPE_FILTER = 'Snipe-IT lists assets, not their power state or public addresses: ask without a filter.'
const NONE = 'No live integration is set up.'
const TOO_MANY = 'Too many live lookups this minute; use the synced data.'
const SYNCED_HINT = 'Answer from the synced inventory and say when it was synced.'
const PUBLIC_MEANS = 'has a public IP address; firewall rules (security groups, NSGs) were not checked'

/** What each kind's list covers and leaves out, so the answer does not claim more than was read. */
const SCOPE: Record<LiveIntegrationKind, string> = {
  aws: 'Only the regions saved for this integration were read (at most 4), one page each. Public addresses are each instance\'s primary public IPv4 address that this integration\'s identity can read; public addresses on secondary network interfaces (ENIs) and IPv6 addresses are not counted. Stopped includes stopping; pending instances are listed only under all.',
  azure: 'One page of each Azure Resource Graph query. Running and stopped come from Azure\'s power state, a preview field (properties.extended.instanceView.powerState); a VM without a power state is in neither the running nor the stopped list. Running means only PowerState/running; stopping and deallocating are in the stopped list along with stopped and deallocated; a VM that is starting (or in any other state) is listed only under all. Public addresses are public IP address resources on the VM\'s network interfaces that this integration\'s identity can read; addresses it cannot read are not counted.',
  snipeit: 'The first page of Snipe-IT\'s asset list, oldest id first. Archived assets are not included.',
}

const clip = (v: string | null | undefined): string | null => (v == null ? null : String(v).slice(0, MAX_TEXT))
const AZURE_VM_ID = /^\/subscriptions\/[^/]+\/resourcegroups\/([^/]+)\/providers\/microsoft\.compute\/virtualmachines\/([^/]+)$/i

/** The external id without the Azure subscription id: "<resource group>/<vm>" for an Azure VM id. */
function shortId(r: SourceRecord): string {
  const id = String(r.external_id)
  const vm = AZURE_VM_ID.exec(id)
  if (vm) return `${vm[1]}/${vm[2]}`
  return (id.replace(/^\/subscriptions\/[^/]+/i, '') || id).slice(0, MAX_TEXT * 2)
}

/** PURE. A record as the chat sees it: no owner, MACs, serial, URL or subscription id; at most 4 IPs a list. */
export function toListRecord(r: SourceRecord, publicIps: string[]): LiveListRecord {
  return {
    external_id: shortId(r),
    name: clip(r.name),
    status: clip(r.status),
    status_label: clip(r.status_label),
    region: clip(r.cloud?.region),
    size: clip(r.cloud?.size),
    os: clip(r.os),
    asset_tag: clip(r.asset_tag),
    private_ips: (r.ips ?? []).slice(0, MAX_IPS).map(String),
    public_ips: (publicIps ?? []).slice(0, MAX_IPS).map(String),
  }
}

/** PURE. A provider failure as a short generic message: the HTTP status when the text has one, else a category.
 *  The provider's text itself never leaves (it can name the subscription, the directory or the base URL). */
export function listError(kind: LiveIntegrationKind, raw: string): string {
  const text = String(raw ?? '')
  const category =
    /not set up|issuer missing|No API token|Run Test|turned off|spreadsheet|Unknown integration/i.test(text) ? 'not set up'
    : /could not be reached|could not reach|fetch failed|network/i.test(text) ? 'could not be reached'
    : /sign-in|sign in|token|AADSTS|\bSTS\b|federated|credential/i.test(text) ? 'sign-in failed'
    : /\b40[13]\b|permission|Reader role|AccessDenied|Unauthori[sz]ed|not authori[sz]ed|AuthorizationFailed/i.test(text) ? 'access denied'
    : /unreadable|too large|JSON|could not be read|redirect/i.test(text) ? 'unreadable answer'
    : /URL|host name|IP address/.test(text) ? 'not set up'
    : 'request failed'
  const status = /(?:HTTP |\(|answered )([1-5]\d\d)\b/.exec(text)?.[1]
  return `${LABEL[kind]} could not be listed live (${category}${status ? `, HTTP ${status}` : ''}).`
}

/** An integration that is read live: enabled, a known connector, not an uploaded spreadsheet. */
const isLive = (r: IntegrationRow) => r.enabled && Boolean(connectorOf(r.kind)) && !connectorOf(r.kind)!.uploaded

const jsonLength = (v: unknown) => JSON.stringify(v).replace(/</g, '\\u003c').length

function defaultDeps(env: Env): ListDeps {
  return {
    async integrations(tenantId) {
      // ONE D1 query. Only the columns listRecords needs; the secret and settings stay inside listRecords.
      const rows = await getDb(env).select({
        integrationId: integrations.integrationId, tenantId: integrations.tenantId, kind: integrations.kind, name: integrations.name,
        settings: integrations.settings, secret: integrations.secret, enabled: integrations.enabled,
      }).from(integrations).where(and(eq(integrations.tenantId, tenantId), eq(integrations.enabled, true))).orderBy(ascPg(integrations.createdAt)).limit(50)
      return rows as IntegrationRow[]
    },
    list: (row, filter) => listRecords(env, row, filter),
    now: () => Date.now(),
  }
}

/** The chat's list_integration runner. The tenant is the signed-in user's own; pickedTenant is never used
 *  (the Platform Superadmin, the only one who picks, is refused). */
export function integrationListRunner(env: Env, user: ToolUser, pickedTenant: string | null | undefined, deps?: ListDeps) {
  void pickedTenant
  return async (args: ListArgs): Promise<unknown> => {
    // 1. role, 2. tenant, 3. arguments, 4. Snipe-IT has no filters, 5. the shared limit: all before any query or fetch.
    if (user.role !== 'tenant_superadmin') return { error: NOT_ALLOWED }
    const tenantId = user.tenantId
    if (!tenantId) return { error: 'No organisation.' }
    const kind = args?.integration
    const filter = (args?.filter ?? 'all') as ListFilter
    if (!KINDS.includes(kind) || !(LIST_FILTERS as readonly unknown[]).includes(filter)) return { error: BAD_ARGS }
    if (kind === 'snipeit' && filter !== 'all') return { error: SNIPE_FILTER }
    const d = deps ?? defaultDeps(env)
    const now = d.now()
    if (!allowLiveCall(tenantId, now)) return { error: TOO_MANY }
    try {
      // 6. the tenant's first enabled live integration of that kind (oldest first)
      const row = (await d.integrations(tenantId)).find(r => r.tenantId === tenantId && r.kind === kind && isLive(r))
      if (!row) return { error: NONE }
      // 7. the list (listRecords catches its own errors too: this try is the second guard)
      const listed = await d.list(row, filter)
      if (!listed.ok) return { error: listError(kind, listed.error), synced_hint: SYNCED_HINT }

      const reasons = [...(listed.reasons ?? [])]
      if (!listed.complete && !reasons.length) reasons.push(`${LABEL[kind]} did not return everything`)
      if (listed.records.length > LIST_MAX) reasons.push(`${listed.records.length} were read and only the first ${LIST_MAX} are shown`)
      const records = listed.records.slice(0, LIST_MAX).map(r => toListRecord(r, listed.publicIps?.[r.external_id] ?? []))
      const unchecked = listed.unchecked ?? []

      const build = (shown: LiveListRecord[], why: string[]) => {
        const out: Record<string, unknown> = {
          source: 'live', integration: { name: row.name, kind: row.kind }, fetched_at: new Date(now).toISOString(), filter,
          records: shown, shown: shown.length, complete: why.length === 0,
        }
        if (unchecked.length) out.unchecked_regions = unchecked
        if (why.length) out.note = `This list is not complete (${why.join('; ')}). Do not say that none exist.`
        if (filter === 'public') out.public_means = PUBLIC_MEANS
        out.scope_note = SCOPE[kind]
        return out
      }
      let out = build(records, reasons)
      // Fit under the chat's result size: drop records from the end, and say the list was cut.
      if (jsonLength(out) > LIST_RESULT_CHARS) {
        let keep = records.length
        do {
          keep--
          out = build(records.slice(0, keep), [...reasons, `${records.length - keep} more were read but did not fit in this answer`])
        } while (keep > 0 && jsonLength(out) > LIST_RESULT_CHARS)
      }
      return out
    } catch (err) {
      console.error('[kg-integration] list failed:', err instanceof Error ? err.name : 'error')
      return { error: 'The live list failed.', synced_hint: SYNCED_HINT }
    }
  }
}

/** What the route wires: the runner for the Tenant Superadmin, nothing for anyone else, so the tool is not
 *  offered to them and costs them no budget. The runner checks the role again. */
export function integrationListRunnerFor(env: Env, user: ToolUser, pickedTenant: string | null | undefined) {
  return user.role === 'tenant_superadmin' ? integrationListRunner(env, user, pickedTenant) : undefined
}
