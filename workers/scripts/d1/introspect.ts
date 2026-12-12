// Reads the structure (never the rows) of the staging Neon database into scripts/d1/catalog.staging.json.
//   npm run d1:introspect                    read the catalog (one READ ONLY transaction)
//   npm run d1:introspect -- --write-schema  catalog.staging.json -> src/db/schema.d1.ts (no DB access)
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import type pg from 'pg'
import { kindOf, sqlitePredicate, type Catalog, type CatalogFk, type CatalogIndex, type CatalogTable } from '../../src/db/d1copy/catalog'
import { generateSchema } from '../../src/db/d1copy/schemaGen'
import { CATALOG_FILE, WORKERS, assertStagingMarker, openSnapshot, stagingDatabaseUrl } from './common'

const ON_DELETE: Record<string, CatalogFk['onDelete']> = { a: 'no action', r: 'restrict', c: 'cascade', n: 'set null' }
export async function readCatalog(client: pg.Client): Promise<Catalog> {
  const cols = await client.query(`
    SELECT c.table_name, c.column_name, c.udt_name, c.data_type, c.is_nullable, c.is_generated
    FROM information_schema.columns c
    JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
    WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE'
    ORDER BY c.table_name, c.ordinal_position`)
  const enums = await client.query(`
    SELECT t.typname, e.enumlabel FROM pg_type t JOIN pg_enum e ON e.enumtypid = t.oid
    JOIN pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname = 'public'
    ORDER BY t.typname, e.enumsortorder`)
  const cons = await client.query(`
    SELECT con.contype, rel.relname AS table_name, frel.relname AS ref_table, con.confdeltype,
      ARRAY(SELECT a.attname FROM unnest(con.conkey) WITH ORDINALITY k(n, o)
            JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.n ORDER BY k.o)::text[] AS cols,
      ARRAY(SELECT a.attname FROM unnest(con.confkey) WITH ORDINALITY k(n, o)
            JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.n ORDER BY k.o)::text[] AS ref_cols
    FROM pg_constraint con
    JOIN pg_class rel ON rel.oid = con.conrelid
    JOIN pg_namespace ns ON ns.oid = rel.relnamespace
    LEFT JOIN pg_class frel ON frel.oid = con.confrelid
    WHERE ns.nspname = 'public' AND con.contype IN ('p', 'f')
    ORDER BY rel.relname, con.conname`)
  const idx = await client.query(`
    SELECT i.relname AS name, t.relname AS table_name, ix.indisunique AS is_unique, ix.indisprimary AS is_primary,
      am.amname AS method, pg_get_indexdef(ix.indexrelid) AS def,
      pg_get_expr(ix.indpred, ix.indrelid) AS pred, ix.indexprs IS NOT NULL AS has_expr,
      ARRAY(SELECT a.attname FROM unnest(ix.indkey::int2[]) WITH ORDINALITY k(n, o)
            JOIN pg_attribute a ON a.attrelid = ix.indrelid AND a.attnum = k.n
            WHERE k.o <= ix.indnkeyatts ORDER BY k.o)::text[] AS cols
    FROM pg_index ix
    JOIN pg_class i ON i.oid = ix.indexrelid
    JOIN pg_class t ON t.oid = ix.indrelid
    JOIN pg_namespace n ON n.oid = t.relnamespace
    JOIN pg_am am ON am.oid = i.relam
    WHERE n.nspname = 'public' AND t.relkind = 'r'
    ORDER BY t.relname, i.relname`)

  const enumValues = new Map<string, string[]>()
  for (const r of enums.rows) enumValues.set(r.typname, [...(enumValues.get(r.typname) ?? []), r.enumlabel])

  const tables = new Map<string, CatalogTable>()
  for (const r of cols.rows) {
    const t = tables.get(r.table_name) ?? { name: r.table_name, columns: [], primaryKey: [], foreignKeys: [], indexes: [] }
    tables.set(r.table_name, t)
    const generated = r.is_generated === 'ALWAYS'
    const ev = r.data_type === 'USER-DEFINED' ? enumValues.get(r.udt_name) : undefined
    t.columns.push({
      name: r.column_name, udt: r.udt_name, dataType: r.data_type, notNull: r.is_nullable === 'NO', generated,
      kind: kindOf(r.udt_name, r.data_type, generated), ...(ev ? { enumValues: ev } : {}),
    })
  }
  for (const r of cons.rows) {
    const t = tables.get(r.table_name)
    if (!t) continue
    if (r.contype === 'p') t.primaryKey = r.cols
    else {
      const onDelete = ON_DELETE[r.confdeltype]
      if (!onDelete) throw new Error(`unmapped ON DELETE rule on ${r.table_name}`)
      t.foreignKeys.push({ columns: r.cols, refTable: r.ref_table, refColumns: r.ref_cols, onDelete })
    }
  }
  for (const r of idx.rows) {
    const t = tables.get(r.table_name)
    if (!t || r.is_primary) continue
    const where = r.pred ? sqlitePredicate(r.pred) : undefined
    const coversPk = t.primaryKey.length > 0 && r.cols.join(',') === t.primaryKey.join(',') && !r.pred
    const supported = r.method === 'btree' && !r.has_expr && where !== null && !coversPk && r.cols.length > 0
    const ix: CatalogIndex = { name: r.name, unique: r.is_unique, columns: r.cols, def: r.def, supported }
    if (where) ix.where = where
    t.indexes.push(ix)
  }
  return { capturedAt: new Date().toISOString(), tables: [...tables.values()] }
}

async function main() {
  if (process.argv.includes('--write-schema')) {
    const catalog = JSON.parse(readFileSync(CATALOG_FILE, 'utf8')) as Catalog
    const out = path.join(WORKERS, 'src', 'db', 'schema.d1.ts')
    writeFileSync(out, generateSchema(catalog))
    console.log(`schema: ${catalog.tables.length} tables -> ${path.relative(WORKERS, out)}`)
    return
  }
  const client = await openSnapshot(stagingDatabaseUrl())
  try {
    await assertStagingMarker(client)
    const catalog = await readCatalog(client)
    await client.query('COMMIT')
    writeFileSync(CATALOG_FILE, JSON.stringify(catalog, null, 2) + '\n')
    const fks = catalog.tables.reduce((n, t) => n + t.foreignKeys.length, 0)
    const ixs = catalog.tables.flatMap((t) => t.indexes)
    console.log(`catalog: ${catalog.tables.length} tables, ${fks} foreign keys, ${ixs.length} indexes (${ixs.filter((i) => !i.supported).length} skipped)`)
  } finally {
    await client.end()
  }
}

main().catch((e) => { console.error(`ERROR: ${e instanceof Error ? e.message : String(e)}`); process.exit(1) })
