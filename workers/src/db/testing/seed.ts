// Test seeds: each inserts one row through the builder (schema.d1 names) and returns its id.
// Areas add their own seeds here.
import type { DB } from '../client'
import { assets, events, tenants, users } from '../schema.d1'
import { newId } from '../d1Sql'

type Over<T extends { $inferInsert: unknown }> = Partial<T['$inferInsert']>

export async function seedTenant(db: DB, over: Over<typeof tenants> = {}): Promise<string> {
  const tenantId = over.tenantId ?? newId()
  await db.insert(tenants).values({ name: `Tenant ${tenantId.slice(0, 8)}`, slug: `t-${tenantId.slice(0, 8)}`, ...over, tenantId })
  return tenantId
}

export async function seedUser(
  db: DB, over: Over<typeof users> & { tenantId: string | null; role: NonNullable<Over<typeof users>['role']> },
): Promise<string> {
  const userId = over.userId ?? newId()
  await db.insert(users).values({
    username: `user-${userId.slice(0, 8)}`, passwordHash: 'x', mfaEnabled: true, ...over, userId,
  })
  return userId
}

export async function seedAsset(db: DB, over: Over<typeof assets> & { tenantId: string }): Promise<string> {
  const assetId = over.assetId ?? newId()
  await db.insert(assets).values({ ...over, assetId })
  return assetId
}

export async function seedEvent(db: DB, over: Over<typeof events> & { assetId: string }): Promise<string> {
  const eventId = over.eventId ?? newId()
  await db.insert(events).values({ eventType: 'cve_detected', severity: 'high', ...over, eventId })
  return eventId
}
