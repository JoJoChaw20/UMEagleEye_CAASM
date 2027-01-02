/**
 * intelRunner.ts - the chat's live lookups (lookup_cve, lookup_attack_technique, lookup_cwe), run with
 * the same tools as the MCP server (mcp/intel.ts). In chat they do not follow canUse's analyst rule:
 * any chatbot user may look up public CVE, ATT&CK and CWE facts, and lookup_cve's counts for this
 * organisation are kept only for a role holding both alert.view and asset.view. The MCP server is
 * unchanged. The tenant comes from the signed-in user, never from the model; arguments are validated again here.
 */
import { z } from 'zod'
import { getDb } from '../db/client'
import type { Env } from '../types'
import { INTEL_TOOLS } from '../mcp/intel'
import type { ToolContext, ToolDef, ToolUser } from '../mcp/tools'
import type { GraphCtx, IntelToolName } from './agent'
import { decide, refusalMessage } from '../lib/actions'
import { loadOverview, type OverviewScope } from './overview'
import { coverageFindings, type CoverageFindings } from '../services/coverageFindings'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** The tenant a lookup counts in: the user's own; for the superadmin the picked one or none (all, as counts). */
export function intelTenant(user: ToolUser, pickedTenant: string | null | undefined): string | undefined {
  if (user.role === 'superadmin') return pickedTenant && UUID.test(pickedTenant) ? pickedTenant : undefined
  return user.tenantId ?? undefined
}

export function intelRunner(env: Env, user: ToolUser, pickedTenant: string | null | undefined, tools: readonly ToolDef[] = INTEL_TOOLS): NonNullable<GraphCtx['intel']> {
  let ctx: ToolContext | null = null
  const orgCounts = decide(user, 'alert.view').ok && decide(user, 'asset.view').ok
  return async (name: IntelToolName, args: Record<string, unknown>) => {
    const tool = tools.find(t => t.name === name)
    if (!tool) return { error: 'Unknown lookup.' }
    // chat rule: chatbot.use plus the tool's own action, if any; the MCP 'analyst' access is not used here
    if (!decide(user, 'chatbot.use').ok || (tool.requires && !decide(user, tool.requires).ok)) return { error: 'This user\'s role cannot use that lookup.' }
    const parsed = z.object(tool.input).strict().safeParse(args)
    if (!parsed.success) return { error: `Invalid arguments: ${parsed.error.issues[0]?.message ?? 'wrong shape'}` }
    // A user other than the superadmin with no tenant reads nothing (scope.ts fails closed too).
    // The database client is made on first use: the bundled CWE and ATT&CK lookups never need it.
    let db: ToolContext['db'] | null = null
    ctx ??= { get db() { return (db ??= getDb(env)) }, env, user, tenantId: intelTenant(user, pickedTenant) }
    try {
      const r = await tool.run(ctx, parsed.data)
      // this organisation's alert and device counts belong to the Alerts and Assets pages
      if (name === 'lookup_cve' && !orgCounts && r && typeof r === 'object' && 'in_this_organisation' in r) {
        const { in_this_organisation: _drop, ...rest } = r as Record<string, unknown>
        return rest
      }
      return r
    } catch (err) {
      console.error(`[kg-intel] ${name} failed:`, err instanceof Error ? err.message : err)
      return { error: 'The lookup failed; answer without it.' }
    }
  }
}

export type OverviewLoad = (env: Env, scope: OverviewScope) => Promise<unknown>
const defaultOverview: OverviewLoad = (e, s) => loadOverview(getDb(e), s)

/**
 * The overall status for the chat (get_overview), as the dashboard: it needs dashboard.view. Scope from the
 * signed-in user: the user's own tenant, with detail (top priorities); the Platform Superadmin the picked
 * tenant or all, always counts only.
 */
export function overviewRunner(env: Env, user: ToolUser, pickedTenant: string | null | undefined, load: OverviewLoad = defaultOverview): NonNullable<GraphCtx['overview']> {
  return async () => {
    if (user.role !== 'superadmin' && !user.tenantId) return { error: 'No organisation.' }
    const d = decide(user, 'dashboard.view')
    if (!d.ok) return { error: refusalMessage(d.reason, 'dashboard.view') }
    try {
      return await load(env, { tenantId: intelTenant(user, pickedTenant), detail: user.role !== 'superadmin' })
    } catch (err) {
      console.error('[kg-overview] failed:', err instanceof Error ? err.message : err)
      return { error: 'The overview failed; answer without it.' }
    }
  }
}

type CoverageLoad = (env: Env, tenantId: string | undefined) => Promise<CoverageFindings>
const loadCoverage: CoverageLoad = (env, tenantId) => coverageFindings(getDb(env), tenantId)

/** The chat's get_coverage: the Inventory's coverage findings for the caller's company (a superadmin: the
 *  picked one, or all as counts). Needs asset.view, as the Inventory page; the superadmin gets counts only. */
export function coverageRunner(env: Env, user: ToolUser, pickedTenant: string | null | undefined, load: CoverageLoad = loadCoverage): NonNullable<GraphCtx['coverage']> {
  return async () => {
    if (user.role !== 'superadmin' && !user.tenantId) return { error: 'No organisation.' }
    const d = decide(user, 'asset.view')
    if (!d.ok) return { error: refusalMessage(d.reason, 'asset.view') }
    try {
      const r = await load(env, intelTenant(user, pickedTenant))
      const detail = user.role !== 'superadmin'
      return detail ? r : { counts: r.counts, confirmed: r.confirmed, register_connected: r.register_connected }
    } catch (err) {
      console.error('[kg-coverage] failed:', err instanceof Error ? err.message : err)
      return { error: 'Coverage failed; answer without it.' }
    }
  }
}
