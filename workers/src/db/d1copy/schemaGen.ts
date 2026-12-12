// Turns a catalog of the Postgres database into the source of a Drizzle sqlite-core schema for D1.
// v2 (sub-plan 2a): tables, columns, NOT NULL, keys, foreign keys, SQLite-compatible indexes, column
// defaults, CHECKs (catalog CHECKs plus one per enum column) and Date timestamps, under the export
// names and JS keys of src/db/schema.ts when `names` is given. Triggers and FTS5 are postload SQL.
import type { Catalog, CatalogColumn, CatalogTable } from './catalog'
import { copiedColumns, sqliteDefault, sqlitePredicate } from './catalog'
import type { SchemaNames } from './schemaNames'

const IDENT = /^[A-Za-z_$][A-Za-z0-9_$]*$/
const q = (s: string) => `'${s.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`
const prop = (name: string) => IDENT.test(name) ? name : q(name)
const ref = (obj: string, name: string) => IDENT.test(name) ? `${obj}.${name}` : `${obj}[${q(name)}]`

const camel = (s: string) => s.replace(/_+([a-z0-9])/g, (_, ch: string) => ch.toUpperCase())
const sqlStr = (s: string) => `'${s.replace(/'/g, "''")}'`
/** Escapes text for the body of a generated template literal. */
const tpl = (s: string) => s.replace(/[`\\]/g, '\\$&').replace(/\$\{/g, '\\${')

export function tableConst(table: string): string {
  return camel(table) + 'D1'
}

export const enumConst = (udt: string) => camel(udt) + 'Enum'

class Names {
  constructor(private readonly n?: SchemaNames) {}
  table(t: string): string { return this.n?.tables[t]?.exportName ?? tableConst(t) }
  key(t: string, col: string): string { return this.n?.tables[t]?.keys[col] ?? col }
  enum(udt: string): string { return this.n?.enums[udt] ?? enumConst(udt) }
}

function columnBuilder(c: CatalogColumn): string {
  switch (c.kind) {
    case 'int': return `integer(${q(c.name)})`
    case 'bool': return `integer(${q(c.name)}, { mode: 'boolean' })`
    case 'json':
    case 'array': return `text(${q(c.name)}, { mode: 'json' })`
    case 'timestamptz': return `isoTimestamp(${q(c.name)})`
    case 'decimal':
      if (c.numericScale === undefined) throw new Error(`decimal column ${c.name} has no numericScale`)
      return `decimalText(${q(c.name)}, ${c.numericScale})`
    default:
      return c.enumValues?.length
        ? `text(${q(c.name)}, { enum: [${c.enumValues.map(q).join(', ')}] })`
        : `text(${q(c.name)})`
  }
}

function tableSource(t: CatalogTable, n: Names): string {
  const k = (col: string) => n.key(t.name, col)
  const singlePk = t.primaryKey.length === 1 ? t.primaryKey[0] : undefined
  const singleFks = new Map(t.foreignKeys.filter((f) => f.columns.length === 1).map((f) => [f.columns[0]!, f]))
  const cols = copiedColumns(t).map((c) => {
    let s = columnBuilder(c)
    if (c.notNull) s += '.notNull()'
    if (c.default !== undefined) s += `.default(sql\`${tpl(sqliteDefault(c.default, c.kind))}\`)`
    if (c.name === singlePk) s += '.primaryKey()'
    const fk = singleFks.get(c.name)
    if (fk) {
      const opts = fk.onDelete === 'no action' ? '' : `, { onDelete: ${q(fk.onDelete)} }`
      s += `.references(() => ${ref(n.table(fk.refTable), n.key(fk.refTable, fk.refColumns[0]!))}${opts})`
    }
    return `  ${prop(k(c.name))}: ${s},`
  })

  const extras: string[] = []
  if (t.primaryKey.length > 1) {
    extras.push(`    pk: primaryKey({ columns: [${t.primaryKey.map((c) => ref('t', k(c))).join(', ')}] }),`)
  }
  t.foreignKeys.filter((f) => f.columns.length > 1).forEach((f, i) => {
    const on = f.onDelete === 'no action' ? '' : `.onDelete(${q(f.onDelete)})`
    extras.push(`    fk${i}: foreignKey({ columns: [${f.columns.map((c) => ref('t', k(c))).join(', ')}], ` +
      `foreignColumns: [${f.refColumns.map((c) => ref(n.table(f.refTable), n.key(f.refTable, c))).join(', ')}] })${on},`)
  })
  for (const ix of t.indexes.filter((i) => i.supported)) {
    const fn = ix.unique ? 'uniqueIndex' : 'index'
    const where = ix.where ? `.where(sql\`${tpl(ix.where)}\`)` : ''
    extras.push(`    ${prop(ix.name)}: ${fn}(${q(ix.name)}).on(${ix.columns.map((c) => ref('t', k(c))).join(', ')})${where},`)
  }
  for (const c of copiedColumns(t).filter((c) => c.enumValues?.length)) {
    const name = `${t.name}_${c.name}_enum`
    extras.push(`    ${prop(name)}: check(${q(name)}, sql\`\${${ref('t', k(c.name))}} IN (${c.enumValues!.map(sqlStr).join(', ')})\`),`)
  }
  for (const ch of t.checks ?? []) {
    const pred = sqlitePredicate(ch.expr)
    if (pred === null) throw new Error(`CHECK ${ch.name} on ${t.name} has no SQLite form: ${ch.expr}`)
    extras.push(`    ${prop(ch.name)}: check(${q(ch.name)}, sql\`${tpl(pred)}\`),`)
  }

  const head = `export const ${n.table(t.name)} = sqliteTable(${q(t.name)}, {\n${cols.join('\n')}\n}`
  return extras.length ? `${head}, (t) => ({\n${extras.join('\n')}\n}))\n` : `${head})\n`
}

export function generateSchema(c: Catalog, names?: SchemaNames): string {
  const n = new Names(names)
  const skipped = c.tables.reduce((s, t) => s + t.indexes.filter((i) => !i.supported).length, 0)
  const enums = new Map<string, string[]>()
  for (const t of c.tables) for (const col of copiedColumns(t)) if (col.enumValues?.length) enums.set(col.udt, col.enumValues)
  return [
    `// GENERATED by \`npm run d1:introspect -- --write-schema\` from the catalog JSON in scripts/d1/`,
    `// (captured ${c.capturedAt}) and the names in src/db/schema.ts. Do not edit by hand.`,
    `// Triggers and FTS5 are created by scripts/d1/postload.sql, not here. ${skipped} Postgres indexes have`,
    `// no SQLite equivalent and are not carried; the catalog JSON lists them (supported: false).`,
    `import { sql } from 'drizzle-orm'`,
    `import { check, foreignKey, index, integer, primaryKey, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core'`,
    `import { decimalText, isoTimestamp } from './d1Types'`,
    '',
    ...[...enums].map(([udt, vals]) => `export const ${n.enum(udt)} = { enumValues: [${vals.map(q).join(', ')}] as const }`),
    '',
    ...c.tables.map((t) => tableSource(t, n)),
  ].join('\n')
}
