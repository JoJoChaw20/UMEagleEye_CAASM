// Pure SQL rendering for the Neon -> D1 catch-up copy: upsert, delete and replace files, the D1
// read-back SELECT with its row mapper, and the 2 MB row check. Output stays within MAX_STMT_BYTES per
// statement, literals only. Nothing here prints or throws a cell value.
import type { CatalogTable } from './catalog'
import { copiedColumns } from './catalog'
import type { KeyedRow } from './catchupBlocks'
import { d1Expr, rowHash } from './rows'
import { MAX_STMT_BYTES, fileHeader, fitsOneStatement, insertStatements, splitRowStatements } from './sqlFile'
import { D1_VALUE_LIMIT, utf8Bytes } from '../../lib/valueSize'

const qi = (name: string) => `"${name.replace(/"/g, '""')}"`

export interface NeonRow { row: Record<string, string | null>; lit: string; pk: string }

/** The ON CONFLICT end of an upsert INSERT: every non-pk copied column is overwritten. */
export function upsertTail(t: CatalogTable): string {
  if (!t.primaryKey.length) throw new Error(`${t.name} has no primary key and cannot be upserted`)
  const target = `ON CONFLICT(${t.primaryKey.map(qi).join(',')})`
  const sets = copiedColumns(t).filter((c) => !t.primaryKey.includes(c.name)).map((c) => `${qi(c.name)}=excluded.${qi(c.name)}`)
  return sets.length ? ` ${target} DO UPDATE SET ${sets.join(',')};` : ` ${target} DO NOTHING;`
}

/** A pk table's upsert file. A row too large for one statement is split (no DELETE, so no FK cascade). */
export function upsertFile(t: CatalogTable, rows: NeonRow[]): string {
  const tail = upsertTail(t)
  const out: string[] = []
  let pending: NeonRow[] = []
  const flush = () => { if (pending.length) out.push(...insertStatements(t, pending, tail)); pending = [] }
  for (const r of rows) {
    if (fitsOneStatement(t, r.lit, tail)) { pending.push(r); continue }
    flush()
    out.push(...splitRowStatements(t, r.row, tail))
  }
  flush()
  return fileHeader(t, 0) + out.join('\n') + (out.length ? '\n' : '')
}

/** The no-pk table's file: emptied, then refilled. Throws OversizeRowError when a row does not fit. */
export function replaceFile(t: CatalogTable, rows: NeonRow[]): string {
  if (t.primaryKey.length) throw new Error(`${t.name} has a primary key and is upserted, not replaced`)
  const st = insertStatements(t, rows)
  return fileHeader(t, 0) + st.join('\n') + (st.length ? '\n' : '')
}

/** A statement holds at most this many keys. D1 refuses an expression tree deeper than 100, so a composite key
 *  is matched with a flat row-value list, never a long OR chain. */
const MAX_TERMS = 400

/** DELETE statements for keys given as D1 quote() literals, one array per key, in pk column order. */
export function deleteFile(t: CatalogTable, parts: string[][]): string {
  if (!t.primaryKey.length) throw new Error(`${t.name} has no primary key and cannot be deleted by key`)
  if (!parts.length) return ''
  const head = `DELETE FROM ${qi(t.name)} WHERE `
  const single = t.primaryKey.length === 1
  const cond = (p: string[]) => single ? p[0]! : `(${p.join(',')})`
  const open = single ? `${qi(t.primaryKey[0]!)} IN (` : `(${t.primaryKey.map(qi).join(',')}) IN (VALUES `
  const sep = ','
  const close = ');'
  const fixed = utf8Bytes(head + open + close)
  const out: string[] = []
  let cur: string[] = []
  let size = fixed
  for (const p of parts) {
    if (p.length !== t.primaryKey.length) throw new Error(`a key for ${t.name} has the wrong number of columns`)
    const c = cond(p)
    const n = utf8Bytes(c)
    if (fixed + n > MAX_STMT_BYTES) throw new Error(`a key for ${t.name} does not fit one statement`)
    if (cur.length && (cur.length >= MAX_TERMS || size + sep.length + n > MAX_STMT_BYTES)) {
      out.push(head + open + cur.join(sep) + close)
      cur = []
      size = fixed
    }
    size += (cur.length ? sep.length : 0) + n
    cur.push(c)
  }
  if (cur.length) out.push(head + open + cur.join(sep) + close)
  return fileHeader(t, 0) + out.join('\n') + (out.length ? '\n' : '')
}

/** Reads D1 a page at a time: ?1 = last rowid, ?2 = page size. k0.. are the pk columns as quote() text. */
export function d1KeyedSelect(t: CatalogTable): string {
  const lit = copiedColumns(t).map((c) => `quote(${d1Expr(c)})`).join(`||','||`)
  const keys = t.primaryKey.map((n, i) => `quote(${qi(n)}) AS k${i}, `).join('')
  return `SELECT rowid AS _r, ${keys}${lit} AS lit FROM ${qi(t.name)} WHERE rowid > ?1 ORDER BY rowid LIMIT ?2`
}

export function d1RowOf(t: CatalogTable, r: Record<string, unknown>): KeyedRow {
  const lit = String(r.lit)
  const parts = t.primaryKey.map((_, i) => String(r[`k${i}`]))
  return { pk: t.primaryKey.length ? parts.join(',') : lit, hash: rowHash(lit), parts }
}

/** Whether a Neon row's copied cells total more than D1 takes in one row (2 MB of UTF-8). */
export function overLimit(t: CatalogTable, row: Record<string, string | null>): boolean {
  let total = 0
  for (const c of copiedColumns(t)) {
    const v = row[c.name]
    if (v != null) total += utf8Bytes(v)
  }
  return total > D1_VALUE_LIMIT
}
