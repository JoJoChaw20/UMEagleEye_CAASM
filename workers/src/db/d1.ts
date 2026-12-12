// The D1 database client, the D1 counterpart of getDb() (src/db/client.ts). Unused until the query
// port (sub-plan 2b); the app keeps running on Neon until the switch.
import { drizzle, type DrizzleD1Database } from 'drizzle-orm/d1'
import * as schemaD1 from './schema.d1'

export type D1DB = DrizzleD1Database<typeof schemaD1>

export function getD1(env: { DB: D1Database }): D1DB {
  return drizzle(env.DB, { schema: schemaD1 })
}
