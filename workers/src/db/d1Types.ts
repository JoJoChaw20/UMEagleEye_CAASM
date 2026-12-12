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

/**
 * A Postgres numeric(p,s) carried as REAL, so it sorts and compares as a number (TEXT would put 10.0
 * after 9.8), and read back as the string Postgres gives (s decimals: '10.0', '0.97530'), so code
 * written for pg-core numeric() keeps working. Every such column has p <= 8, well inside a double.
 */
export const decimalText = (name: string, scale: number) =>
  customType<{ data: string; driverData: number | string }>({
    dataType: () => 'real',
    toDriver: (s) => s,
    fromDriver: (v) => (typeof v === 'number' ? v.toFixed(scale) : v),
  })(name)
