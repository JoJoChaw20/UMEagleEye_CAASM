/**
 * kg/access.ts — who may see which nodes. Built on the server from the signed-in user; the
 * model never supplies any of it. Every graph read goes through accessSql.
 */
import { decide } from '../lib/actions'

export interface Access {
  tenantId: string | null
  platform: boolean // UMEagleEye team only: code details and internal problems
  analyst: boolean  // false without asset, alert, advisory, scan and relationship view: status and security score only
  none: boolean
  /** true only when the user has analyst access and holds breach.view (routes/breaches.ts needs breach.view only). Missing means false. */
  breach?: boolean
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

type AccessUser = { role: string; tenantId?: string | null; actions: readonly string[] }

/**
 * True when the user may view assets, alerts, advisories, scans and relationships: the detail level the
 * assistant needs. scan.view and relationship.view are required as well because the set migrated from the old
 * business owner role (the viewer preset without those two) holds the other three and must stay on status and score only.
 */
export function analystAccess(user: AccessUser): boolean {
  return (['asset.view', 'alert.view', 'advisory.view', 'scan.view', 'relationship.view'] as const).every(k => decide(user, k).ok)
}

/** True when the user holds breach.view: the rule of routes/breaches.ts. accessFor also requires analyst access. */
export function breachAccess(user: AccessUser): boolean {
  return decide(user, 'breach.view').ok
}

/**
 * The picked company is lower-cased once here: ids are lower-case text on D1 (Postgres compared uuids, so an upper-case pick matched too),
 * and every caller of this Access (accessSql, the advisory lookup, syncCompany) gets the same id.
 */
export function accessFor(user: AccessUser, pickedTenant?: string | null): Access {
  if (user.role === 'superadmin') {
    return { tenantId: pickedTenant && UUID.test(pickedTenant) ? pickedTenant.toLowerCase() : null, platform: true, analyst: true, none: false, breach: breachAccess(user) }
  }
  if (!user.tenantId) return { tenantId: null, platform: false, analyst: false, none: true, breach: false }
  // The chatbot shows breach nodes only to analysts who also hold breach.view (stricter than the breach page).
  const analyst = analystAccess(user)
  return { tenantId: user.tenantId, platform: false, analyst, none: false, breach: analyst && breachAccess(user) }
}

/**
 * The WHERE condition for nodes aliased `alias`. Adds its one parameter to `params`. Breach nodes are hidden
 * unless `a.breach === true`, so an Access built without the flag fails closed.
 */
export function accessSql(a: Access, alias: string, params: unknown[]): string {
  if (a.none) return 'false'
  const scopes = [`(${alias}.tenant_id IS NULL AND ${alias}.visibility = 'all_staff')`]
  if (a.platform) scopes.push(`(${alias}.tenant_id IS NULL AND ${alias}.visibility = 'platform')`)
  if (a.tenantId) {
    params.push(a.tenantId)
    scopes.push(`${alias}.tenant_id = ?${params.length}`)
  }
  const breach = a.breach === true ? '' : ` AND ${alias}.type <> 'breach'`
  return `((${scopes.join(' OR ')})${a.analyst ? '' : ` AND ${alias}.role_group = 'all'`}${breach})`
}
