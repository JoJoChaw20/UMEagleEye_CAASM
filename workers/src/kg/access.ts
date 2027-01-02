/**
 * kg/access.ts — who may see which nodes. Built on the server from the signed-in user; the
 * model never supplies any of it. Every graph read goes through accessSql.
 * A company node is shown only when its type needs actions the user holds (kg/typeAccess.ts,
 * docs/superpowers/specs/2027-01-02-chatbot-rbac-scope-design.md): role_group no longer decides access.
 */
import { decide } from '../lib/actions'
import { inList } from './kgSql'
import { TENANT_TYPES, allowedRules, allowedTypes, type AccessUser } from './typeAccess'

export interface Access {
  tenantId: string | null
  platform: boolean // UMEagleEye team only: code details and internal problems
  /** derived: true when `types` holds a type other than posture and status (some detail). accessSql does not read it. */
  analyst: boolean
  none: boolean
  /** true when the user holds breach.view, the rule of routes/breaches.ts. Missing means false. */
  breach?: boolean
  /** company record types this user may read (typeAccess.allowedTypes). Missing means none (fail closed). */
  types?: readonly string[]
  /** problem rules this user may read (typeAccess.allowedRules). Missing means none. */
  rules?: readonly string[]
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/**
 * True when the user may view assets, alerts, advisories, scans and relationships. Used by the MCP server's tools only
 * (mcp/tools.ts); the chat uses Access.types instead. scan.view and relationship.view are required as well because the set migrated from the old
 * business owner role (the viewer preset without those two) holds the other three and must stay on status and score only.
 */
export function analystAccess(user: AccessUser): boolean {
  return (['asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view'] as const).every(k => decide(user, k).ok)
}

/** True when the user holds breach.view: the rule of routes/breaches.ts. */
export function breachAccess(user: AccessUser): boolean {
  return decide(user, 'breach.view').ok
}

/**
 * The picked company is lower-cased once here: ids are lower-case text on D1 (Postgres compared uuids, so an upper-case pick matched too),
 * and every caller of this Access (accessSql, the advisory lookup, syncCompany) gets the same id.
 */
export function accessFor(user: AccessUser, pickedTenant?: string | null): Access {
  const types = allowedTypes(user)
  const rules = allowedRules(user)
  const analyst = types.some(t => t !== 'posture' && t !== 'status')
  if (user.role === 'superadmin') {
    return { tenantId: pickedTenant && UUID.test(pickedTenant) ? pickedTenant.toLowerCase() : null, platform: true, analyst, none: false, breach: breachAccess(user), types, rules }
  }
  if (!user.tenantId) return { tenantId: null, platform: false, analyst: false, none: true, breach: false, types: [], rules: [] }
  return { tenantId: user.tenantId, platform: false, analyst, none: false, breach: breachAccess(user), types, rules }
}

/** True when the Access covers every tenant record type (the Tenant Superadmin, the Platform Superadmin). */
export function coversAllTypes(a: Access): boolean {
  return TENANT_TYPES.every(t => a.types?.includes(t))
}

/**
 * The WHERE condition for nodes aliased `alias`. A company node must be of a type in `a.types`, and a problem node's
 * rule must be in `a.rules` (3 parameters: tenant, types, rules; none when no company scope). Breach nodes are hidden
 * unless `a.breach === true`. An Access without types, rules or the breach flag fails closed.
 */
export function accessSql(a: Access, alias: string, params: unknown[]): string {
  if (a.none) return 'false'
  const scopes = [`(${alias}.tenant_id IS NULL AND ${alias}.visibility = 'all_staff')`]
  if (a.platform) scopes.push(`(${alias}.tenant_id IS NULL AND ${alias}.visibility = 'platform')`)
  if (a.tenantId && a.types?.length) {
    params.push(a.tenantId)
    const tenant = params.length
    // JSON text, not arrays: a raw D1 bind refuses arrays (kgQuery would encode them, a direct prepare() would not)
    params.push(JSON.stringify(a.types))
    const types = params.length
    params.push(JSON.stringify(a.rules ?? []))
    const rules = params.length
    scopes.push(`(${alias}.tenant_id = ?${tenant} AND ${inList(`${alias}.type`, types)} AND (${alias}.type <> 'problem' OR ${inList(`json_extract(${alias}.props,'$.rule')`, rules)}))`)
  }
  const breach = a.breach === true ? '' : ` AND ${alias}.type <> 'breach'`
  return `((${scopes.join(' OR ')})${breach})`
}
