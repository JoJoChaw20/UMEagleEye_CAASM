// Row values for the Neon -> D1 copy: the export SELECT, SQLite literals that equal what SQLite's
// quote() returns for the stored value, row hashes and order-independent per-table digests.
import { createHash } from 'node:crypto'
import type { CatalogColumn, CatalogTable, ColKind } from './catalog'
import { copiedColumns } from './catalog'

const qi = (name: string) => `"${name.replace(/"/g, '""')}"`
const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex')

function exportExpr(c: CatalogColumn): string {
  const col = qi(c.name)
  switch (c.kind) {
    case 'int': return `${col}::text`
    case 'bool': return `CASE WHEN ${col} IS NULL THEN NULL WHEN ${col} THEN '1' ELSE '0' END`
    case 'timestamptz': return `to_char(${col} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`
    case 'array': return `to_jsonb(${col})::text`
    case 'json':
    case 'vector': return `${col}::text`
    default:
      // bpchar::text drops the padding, while its own text output keeps it; pg returns it as a string.
      return c.udt === 'bpchar' ? col : `${col}::text`
  }
}

/** One text value per copied column, aliased by name. No ORDER BY: the cursor reads in any order. */
export function exportSelect(t: CatalogTable): string {
  return `SELECT ${copiedColumns(t).map((c) => `${exportExpr(c)} AS ${qi(c.name)}`).join(', ')} FROM ${qi(t.name)}`
}

export function toLiteral(kind: ColKind, v: string | null): string {
  if (v === null) return 'NULL'
  if (kind === 'int' || kind === 'bool') {
    if (!/^-?\d+$/.test(v)) throw new Error(`${kind} value is not an integer`)
    return v
  }
  return `'${v.replaceAll("'", "''")}'`
}

export function rowLiteral(t: CatalogTable, row: Record<string, string | null>): string {
  return copiedColumns(t).map((c) => toLiteral(c.kind, row[c.name] ?? null)).join(',')
}

export function pkLiteral(t: CatalogTable, row: Record<string, string | null>): string {
  if (t.primaryKey.length === 0) return rowLiteral(t, row)
  const byName = new Map(t.columns.map((c) => [c.name, c]))
  return t.primaryKey.map((n) => toLiteral(byName.get(n)!.kind, row[n] ?? null)).join(',')
}

export const rowHash = (lit: string): string => sha256(lit)

export const bucketOf = (pkLit: string): number => createHash('sha256').update(pkLit, 'utf8').digest()[0]!

/**
 * Order-independent digest of a table: each row's hash goes to the bucket of its primary key; a bucket
 * digest is SHA-256 of its sorted row hashes joined by \n; the table digest is SHA-256 of the 256
 * bucket digests joined by \n. A mismatch names the buckets that differ, never the rows.
 */
export class TableDigest {
  private readonly hashes: string[][] = Array.from({ length: 256 }, () => [])
  count = 0

  add(pkLit: string, lit: string): void {
    this.hashes[bucketOf(pkLit)]!.push(rowHash(lit))
    this.count++
  }

  buckets(): string[] {
    return this.hashes.map((h) => sha256([...h].sort().join('\n')))
  }

  digest(): string {
    return sha256(this.buckets().join('\n'))
  }
}

/** Reads D1 back a page at a time, as the literals the export wrote. ?1 = last rowid, ?2 = page size. */
/** How D1 reads a column back for the digest: as quote() of the value the export wrote. */
export function d1Expr(c: CatalogColumn): string {
  if (c.kind !== 'decimal') return qi(c.name)
  // Stored as REAL; Postgres prints numeric(p,s) with exactly s decimals ('10.0', '0.97530').
  if (c.numericScale === undefined) throw new Error(`decimal column ${c.name} has no numericScale`)
  return `CASE WHEN ${qi(c.name)} IS NULL THEN NULL ELSE printf('%.${c.numericScale}f', ${qi(c.name)}) END`
}

export function d1QuoteSelect(t: CatalogTable): string {
  const quoted = (names: string[]) => names.map((n) => `quote(${qi(n)})`).join(`||','||`)
  const lit = copiedColumns(t).map((c) => `quote(${d1Expr(c)})`).join(`||','||`)
  const pk = t.primaryKey.length ? quoted(t.primaryKey) : lit
  return `SELECT rowid AS _r, ${pk} AS pk, ${lit} AS lit FROM ${qi(t.name)} WHERE rowid > ?1 ORDER BY rowid LIMIT ?2`
}
