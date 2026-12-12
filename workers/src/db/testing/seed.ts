// Test seeds: each inserts one row through the builder (schema.d1 names) and returns its id.
// Areas add their own seeds here.
import type { DB } from '../client'
import { assets, events, tenants, users } from '../schema.d1'
import { eq } from 'drizzle-orm'
import { authenticator } from 'otplib'
import { newId } from '../d1Sql'
import { hashPassword } from '../../lib/auth'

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

// ── Accounts (stage 2b task 2) ──────────────────────────────────────────────────────────────────
export const TEST_PASSWORD = 'Correct-Horse-9'
let passwordHash: Promise<string> | undefined

/** One PBKDF2 hash shared by every seeded account, so a test file pays for it once. */
export function testPasswordHash(): Promise<string> {
  return (passwordHash ??= hashPassword(TEST_PASSWORD))
}

/** A user who can sign in with TEST_PASSWORD and the TOTP of `secret` (MFA on). */
export async function seedLogin(
  db: DB, over: Over<typeof users> & { tenantId: string | null; role: NonNullable<Over<typeof users>['role']> },
): Promise<{ userId: string; username: string; secret: string }> {
  const secret = over.totpSecret ?? authenticator.generateSecret()
  const userId = await seedUser(db, { passwordHash: await testPasswordHash(), mfaEnabled: true, totpSecret: secret, ...over })
  const [row] = await db.select({ username: users.username }).from(users).where(eq(users.userId, userId))
  return { userId, username: row!.username, secret }
}

/** The current TOTP code, with the replay guard reset so the code is accepted once more. */
export async function freshCode(db: DB, userId: string, secret: string): Promise<string> {
  await db.update(users).set({ totpLastStep: null }).where(eq(users.userId, userId))
  return authenticator.generate(secret)
}
