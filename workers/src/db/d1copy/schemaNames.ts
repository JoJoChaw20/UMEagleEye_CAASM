// Reads the export names and JS keys of the app's Postgres schema (src/db/schema.ts), so the
// generated D1 schema can expose the same names (spec 7.10) and the query port changes imports only.
import { getTableColumns, is } from 'drizzle-orm'
import { PgTable, getTableConfig, isPgEnum } from 'drizzle-orm/pg-core'

export interface SchemaNames {
  /** db table name -> export name and db column -> JS key */
  tables: Record<string, { exportName: string; keys: Record<string, string> }>
  /** pg enum type name -> export name */
  enums: Record<string, string>
}

export function schemaNames(mod: Record<string, unknown>): SchemaNames {
  const out: SchemaNames = { tables: {}, enums: {} }
  for (const [exportName, x] of Object.entries(mod)) {
    if (is(x, PgTable)) {
      const keys: Record<string, string> = {}
      for (const [key, col] of Object.entries(getTableColumns(x))) keys[col.name] = key
      out.tables[getTableConfig(x).name] = { exportName, keys }
    } else if (isPgEnum(x)) {
      out.enums[x.enumName] = exportName
    }
  }
  return out
}
