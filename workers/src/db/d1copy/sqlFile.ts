// Multi-row INSERT statements for loading D1 with `wrangler d1 execute --file`. D1 refuses a statement
// over 100 KB, so each stays at or under MAX_STMT_BYTES. insertStatements refuses a row too large for
// one statement; the export carries such a row (D1 allows rows up to 2 MB) with splitRowStatements.
// Errors name the table and (outside sensitive tables) the primary key, never a value.
import type { CatalogTable } from './catalog'
import { copiedColumns } from './catalog'
import { toLiteral } from './rows'

export const MAX_STMT_BYTES = 90_000
export const ROWS_PER_FILE = 5_000

/** Tables whose primary-key values are never printed. */
export const SENSITIVE_TABLES = new Set([
  'integrations', 'users', 'mfa_recovery_codes', 'enrolment_tokens', 'platform_mfa_resets', 'backup_users_pre_0036',
])

export class OversizeRowError extends Error {
  readonly table: string
  readonly pk: string | null
  constructor(table: string, bytes: number, pk: string | null) {
    super(`row in ${table} is ${bytes} bytes (limit ${MAX_STMT_BYTES}), ${pk === null ? 'pk hidden' : `pk ${pk}`}`)
    this.name = 'OversizeRowError'
    this.table = table
    this.pk = pk
  }
}

const utf8 = new TextEncoder()
const bytes = (s: string) => utf8.encode(s).length
const qi = (name: string) => `"${name.replace(/"/g, '""')}"`

const insertHead = (t: CatalogTable) => `INSERT INTO ${qi(t.name)} (${copiedColumns(t).map((c) => qi(c.name)).join(',')}) VALUES `
/** The default end of an INSERT: the export and load never overwrite a row. The catch-up passes an upsert tail. */
export const DO_NOTHING_TAIL = ' ON CONFLICT DO NOTHING;'

/** Whether a row literal fits in one INSERT statement of its own. */
export function fitsOneStatement(t: CatalogTable, lit: string, tail = DO_NOTHING_TAIL): boolean {
  return bytes(insertHead(t)) + bytes(`(${lit})`) + bytes(tail) <= MAX_STMT_BYTES
}

export function insertStatements(t: CatalogTable, rowLits: { lit: string; pk: string }[], tail = DO_NOTHING_TAIL): string[] {
  const head = insertHead(t)
  const fixed = bytes(head) + bytes(tail)
  const out: string[] = []
  let tuples: string[] = []
  let size = fixed
  for (const r of rowLits) {
    const tuple = `(${r.lit})`
    const n = bytes(tuple)
    if (fixed + n > MAX_STMT_BYTES) {
      throw new OversizeRowError(t.name, fixed + n, SENSITIVE_TABLES.has(t.name) ? null : r.pk)
    }
    if (tuples.length > 0 && size + 1 + n > MAX_STMT_BYTES) {
      out.push(head + tuples.join(',') + tail)
      tuples = []
      size = fixed
    }
    size += (tuples.length > 0 ? 1 : 0) + n
    tuples.push(tuple)
  }
  if (tuples.length > 0) out.push(head + tuples.join(',') + tail)
  return out
}

/** Splits text into pieces whose SQL literals ('...' with '' for ') are at most `budget` bytes. */
function literalChunks(v: string, budget: number): string[] {
  const out: string[] = []
  let cur = ''
  let size = 2
  for (const ch of v) {
    const n = ch === "'" ? 2 : bytes(ch)
    if (size + n > budget && cur) { out.push(cur); cur = ''; size = 2 }
    cur += ch
    size += n
  }
  if (cur || !out.length) out.push(cur)
  return out.map((c) => `'${c.replaceAll("'", "''")}'`)
}

/**
 * Statements that carry one row too large for a single INSERT: the INSERT holds its largest text
 * columns as '', then per column an UPDATE that sets the first piece and UPDATEs that append the
 * rest, matched by primary key. Applying them again in order gives the same value (the first
 * UPDATE assigns). A table without a primary key cannot be matched, so it throws.
 */
export function splitRowStatements(t: CatalogTable, row: Record<string, string | null>, tail = DO_NOTHING_TAIL): string[] {
  const cols = copiedColumns(t)
  const lits = cols.map((c) => toLiteral(c.kind, row[c.name] ?? null))
  const fullBytes = bytes(insertHead(t)) + bytes(`(${lits.join(',')})`) + bytes(tail)
  const hidden = SENSITIVE_TABLES.has(t.name)
  if (!t.primaryKey.length) throw new OversizeRowError(t.name, fullBytes, hidden ? null : '(no primary key)')
  const pkLits = t.primaryKey.map((n) => toLiteral(cols.find((c) => c.name === n)!.kind, row[n] ?? null))
  const where = ` WHERE ${t.primaryKey.map((n, i) => `${qi(n)} = ${pkLits[i]}`).join(' AND ')};`

  const candidates = cols
    .map((c, i) => ({ c, i, n: bytes(lits[i]!) }))
    .filter(({ c }) => !t.primaryKey.includes(c.name) && c.kind !== 'int' && c.kind !== 'bool' && c.kind !== 'decimal' && row[c.name] != null)
    .sort((a, b) => b.n - a.n)
  const insertLits = [...lits]
  const moved: typeof candidates = []
  const insert = () => insertHead(t) + `(${insertLits.join(',')})` + tail
  while (bytes(insert()) > MAX_STMT_BYTES) {
    const next = candidates.shift()
    if (!next) throw new OversizeRowError(t.name, fullBytes, hidden ? null : pkLits.join(','))
    insertLits[next.i] = "''"
    moved.push(next)
  }

  const out = [insert()]
  for (const { c } of moved) {
    const col = qi(c.name)
    const budget = MAX_STMT_BYTES - bytes(`UPDATE ${qi(t.name)} SET ${col} = ${col} || ${where}`)
    literalChunks(row[c.name]!, budget).forEach((lit, k) => {
      out.push(`UPDATE ${qi(t.name)} SET ${col} = ${k === 0 ? '' : `${col} || `}${lit}${where}`)
    })
  }
  return out
}

/**
 * The first lines of an export SQL file. A table without a primary key is emptied first, because
 * ON CONFLICT DO NOTHING cannot stop a re-applied file duplicating its rows; it must fit one file.
 */
export function fileHeader(t: CatalogTable, fileIndex: number): string {
  const pragma = 'PRAGMA defer_foreign_keys = true;\n'
  if (t.primaryKey.length) return pragma
  if (fileIndex > 0) throw new Error(`${t.name} has no primary key and needs more than one file`)
  return `${pragma}DELETE FROM ${qi(t.name)};\n`
}
