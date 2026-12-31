// A suspended organisation (tenants.is_active false: the platform superadmin's Deactivate on the Tenants page).
// Its data is kept and it can be reactivated; until then its users, its agents and its install codes are refused
// (middleware/auth.ts, middleware/agentTenantGate.ts, routes/auth.ts, routes/enrolment.ts) and the nightly jobs
// skip it (cron/nightly.ts).
import { eq } from 'drizzle-orm'
import type { DB } from '../db/client'
import { tenants } from '../db/schema.d1'

export const TENANT_SUSPENDED = 'Your organisation is suspended. Contact the platform administrator.'

/** True when the account's organisation is suspended; never for no organisation (the platform superadmin). */
export async function isTenantSuspended(db: DB, tenantId: string | null): Promise<boolean> {
  if (!tenantId) return false
  const [t] = await db.select({ active: tenants.isActive }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
  return t?.active === false
}
