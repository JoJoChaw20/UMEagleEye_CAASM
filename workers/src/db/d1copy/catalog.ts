// The structure of the Postgres database being copied to D1, as read from its catalog
// (scripts/d1/introspect.ts), and the pure helpers the copy tools build on.

/** How a Postgres column is carried into D1. `skip` columns are not copied (they are derived). */
export type ColKind = 'text' | 'int' | 'bool' | 'json' | 'timestamptz' | 'array' | 'vector' | 'skip'

export interface CatalogColumn {
  name: string
  udt: string
  dataType: string
  notNull: boolean
  generated: boolean
  kind: ColKind
  enumValues?: string[]
}

export interface CatalogFk {
  columns: string[]
  refTable: string
  refColumns: string[]
  onDelete: 'cascade' | 'set null' | 'restrict' | 'no action'
}

export interface CatalogIndex {
  name: string
  unique: boolean
  columns: string[]
  where?: string
  def: string
  supported: boolean
}

export interface CatalogTable {
  name: string
  columns: CatalogColumn[]
  primaryKey: string[]
  foreignKeys: CatalogFk[]
  indexes: CatalogIndex[]
}

export interface Catalog {
  capturedAt: string
  tables: CatalogTable[]
}

const TEXT_UDTS = new Set(['uuid', 'varchar', 'text', 'bpchar', 'numeric', 'date'])
const INT_UDTS = new Set(['int2', 'int4', 'int8'])

/**
 * Maps a column's Postgres type to how it is stored in D1. Enums (USER-DEFINED other than
 * vector) are TEXT. Any type not seen on staging throws, so a new type is never copied by guess.
 */
export function kindOf(udt: string, dataType: string, generated: boolean): ColKind {
  if (generated) {
    if (udt === 'tsvector') return 'skip'
    throw new Error(`generated column of type ${udt} is not mapped`)
  }
  if (TEXT_UDTS.has(udt)) return 'text'
  if (INT_UDTS.has(udt)) return 'int'
  if (udt === 'bool') return 'bool'
  if (udt === 'timestamptz') return 'timestamptz'
  if (udt === 'jsonb') return 'json'
  if (udt === '_text' || udt === '_uuid') return 'array'
  if (udt === 'vector') return 'vector'
  if (dataType === 'USER-DEFINED') return 'text'
  throw new Error(`unmapped type ${udt}`)
}

export function copiedColumns(t: CatalogTable): CatalogColumn[] {
  return t.columns.filter((c) => c.kind !== 'skip')
}

/** Table names with every FK parent before its children (Kahn). Self-references are ignored. */
export function loadOrder(c: Catalog): string[] {
  const names = c.tables.map((t) => t.name)
  const parents = new Map<string, Set<string>>()
  for (const t of c.tables) {
    parents.set(t.name, new Set(t.foreignKeys.map((f) => f.refTable).filter((r) => r !== t.name && names.includes(r))))
  }
  const order: string[] = []
  const done = new Set<string>()
  while (order.length < names.length) {
    const ready = names.filter((n) => !done.has(n) && [...parents.get(n)!].every((p) => done.has(p)))
    if (ready.length === 0) throw new Error(`FK cycle: ${describeCycle(names.filter((n) => !done.has(n)), parents)}`)
    for (const n of ready) { order.push(n); done.add(n) }
  }
  return order
}

function describeCycle(left: string[], parents: Map<string, Set<string>>): string {
  const path: string[] = []
  let at = left[0]!
  while (!path.includes(at)) {
    path.push(at)
    at = [...parents.get(at)!].find((p) => left.includes(p))!
  }
  return [...path.slice(path.indexOf(at)), at].join(' -> ')
}

// Postgres-only syntax left in a partial-index predicate after translation; such an index is not carried.
const PG_ONLY = /\bANY\b|\bARRAY\b|~~|@>|<@|->|::|\bILIKE\b|\bSIMILAR\b/i
const PG_TYPE = String.raw`(?:character varying|[a-z_][a-z0-9_]*)(?:\[\])?`

/**
 * A partial-index predicate (pg_get_expr output) as SQLite can read it, or null when it keeps
 * Postgres-only syntax. Drops casts and turns `= ANY ((ARRAY[...])::type[])` into `IN (...)`.
 */
export function sqlitePredicate(pred: string): string | null {
  let p = stripParens(pred)
  p = p.replace(new RegExp(String.raw`('(?:[^']|'')*')::${PG_TYPE}`, 'gi'), '$1')          // 'x'::type
  p = p.replace(new RegExp(String.raw`\(([a-z_][a-z0-9_]*)\)::${PG_TYPE}`, 'gi'), '$1')    // (col)::type
  p = p.replace(new RegExp(String.raw`= ANY \(\(ARRAY\[([^\]]*)\]\)::${PG_TYPE}\)`, 'gi'), 'IN ($1)')
  p = stripParens(p)
  return PG_ONLY.test(p) ? null : p
}

function stripParens(s: string): string {
  let p = s.trim()
  while (p.startsWith('(') && p.endsWith(')') && balanced(p.slice(1, -1))) p = p.slice(1, -1).trim()
  return p
}

function balanced(s: string): boolean {
  let d = 0
  for (const ch of s) { if (ch === '(') d++; else if (ch === ')' && --d < 0) return false }
  return d === 0
}

/**
 * Names (sorted) of tables whose copied structure differs between two catalogs: added, dropped, or
 * with different columns (name, type, kind, NOT NULL, generated) or primary key. Indexes and FKs
 * do not change what is copied, so they are not compared.
 */
const shape = (t: CatalogTable) => JSON.stringify([
  t.columns.map((c) => [c.name, c.udt, c.kind, c.notNull, c.generated]), t.primaryKey,
])

export function catalogDiff(a: Catalog, b: Catalog): string[] {
  const as = new Map(a.tables.map((t) => [t.name, shape(t)]))
  const bs = new Map(b.tables.map((t) => [t.name, shape(t)]))
  return [...new Set([...as.keys(), ...bs.keys()])].filter((n) => as.get(n) !== bs.get(n)).sort()
}

/**
 * Names (sorted) of the source's tables that the schema catalog lacks or shapes differently. Empty
 * means every source row fits the D1 schema generated from `schema` (it may have extra tables,
 * which then stay empty).
 */
export function subsetDiff(schema: Catalog, source: Catalog): string[] {
  const ss = new Map(schema.tables.map((t) => [t.name, shape(t)]))
  return source.tables.filter((t) => ss.get(t.name) !== shape(t)).map((t) => t.name).sort()
}
