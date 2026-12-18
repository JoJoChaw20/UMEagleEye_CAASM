// The per-tenant Solve switch (tenants.solve_enabled, off by default). The MCP fix tools check it before they act.
import { eq } from 'drizzle-orm'
import type { DB } from '../db/client'
import { tenants } from '../db/schema.d1'

export async function solveEnabled(db: DB, tenantId: string): Promise<boolean> {
  const [row] = await db.select({ on: tenants.solveEnabled }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
  return row?.on === true
}
