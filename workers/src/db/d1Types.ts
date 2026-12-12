// Column types shared by the D1 schema (src/db/schema.d1.ts).
import { customType } from 'drizzle-orm/sqlite-core'

/**
 * A Postgres timestamptz carried as ISO-8601 UTC TEXT with milliseconds ('2026-12-12T08:00:00.000Z'),
 * read back as a Date, so code written for pg-core `timestamp({ mode: 'date' })` keeps working.
 * TEXT in this one format sorts in time order, and matches SQLite's strftime('%Y-%m-%dT%H:%M:%fZ').
 */
const isoTimestampType = customType<{ data: Date; driverData: string }>({
  dataType: () => 'text',
  toDriver: (d) => d.toISOString(),
  fromDriver: (s) => new Date(s),
})

export const isoTimestamp = (name: string) => isoTimestampType(name)
