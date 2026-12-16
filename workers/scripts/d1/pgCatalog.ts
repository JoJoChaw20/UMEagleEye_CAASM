// Reads the structure (never the rows) of a Neon database's public schema, for the D1 copy tools.
import type pg from 'pg'
import { kindOf, sqlitePredicate, type Catalog, type CatalogFk, type CatalogIndex, type CatalogTable, type CatalogTrigger } from '../../src/db/d1copy/catalog'

const ON_DELETE: Record<string, CatalogFk['onDelete']> = { a: 'no action', r: 'restrict', c: 'cascade', n: 'set null' }

export async function readCatalog(client: pg.Client): Promise<Catalog> {
  const cols = await client.query(`
    SELECT c.table_name, c.column_name, c.udt_name, c.data_type, c.is_nullable, c.is_generated, c.column_default, c.numeric_scale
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
  const checks = await client.query(`
    SELECT rel.relname AS table_name, con.conname AS name, pg_get_constraintdef(con.oid) AS def
    FROM pg_constraint con
    JOIN pg_class rel ON rel.oid = con.conrelid
    JOIN pg_namespace ns ON ns.oid = rel.relnamespace
    WHERE ns.nspname = 'public' AND con.contype = 'c'
    ORDER BY rel.relname, con.conname`)
  const trg = await client.query(`
    SELECT t.tgname AS name, c.relname AS table_name, pg_get_triggerdef(t.oid) AS def
    FROM pg_trigger t
    JOIN pg_class c ON c.oid = t.tgrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND NOT t.tgisinternal
    ORDER BY c.relname, t.tgname`)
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
      ...(r.column_default != null && !generated ? { default: r.column_default } : {}),
      ...(r.udt_name === 'numeric' && r.numeric_scale != null ? { numericScale: Number(r.numeric_scale) } : {}),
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
  for (const r of checks.rows) {
    const t = tables.get(r.table_name)
    if (t) (t.checks ??= []).push({ name: r.name, expr: String(r.def).replace(/^CHECK \((.*)\)$/s, '$1') })
  }
  const triggers: CatalogTrigger[] = trg.rows.map((r) => {
    const def = String(r.def)
    const m = def.match(/ (BEFORE|AFTER) (.+?) ON /)
    if (!m) throw new Error(`unparsed trigger ${r.name}`)
    const events = m[2]!.split(' OR ').map((e) => e.trim().split(' ')[0]!)
    return { name: r.name, table: r.table_name, timing: m[1] as 'BEFORE' | 'AFTER', events, def }
  })
  return { capturedAt: new Date().toISOString(), tables: [...tables.values()], triggers }
}

const qi = (name: string) => `"${name.replace(/"/g, '""')}"`

/** Timestamps to_char cannot write as an ISO string (infinity, BC) stop the export. */
export async function assertFiniteTimestamps(client: pg.Client, t: CatalogTable): Promise<void> {
  const ts = t.columns.filter((c) => c.kind === 'timestamptz').map((c) => qi(c.name))
  if (!ts.length) return
  const cond = ts.map((c) => `NOT isfinite(${c}) OR ${c} < '0001-01-01T00:00:00Z'`).join(' OR ')
  const { rows: [r] } = await client.query(`SELECT count(*)::int AS n FROM ${qi(t.name)} WHERE ${cond}`)
  if (r.n > 0) throw new Error(`${t.name} has ${r.n} rows with an infinite or BC timestamp; not mapped`)
}
