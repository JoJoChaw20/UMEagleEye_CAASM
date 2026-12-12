// Multi-row INSERT statements for loading D1 with `wrangler d1 execute --file`. D1 refuses a statement
// over 100 KB, so each stays at or under MAX_STMT_BYTES. A single row too large for that stops the
// export: the error names the table and (outside sensitive tables) the primary key, never the value.
import type { CatalogTable } from './catalog'
import { copiedColumns } from './catalog'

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

export function insertStatements(t: CatalogTable, rowLits: { lit: string; pk: string }[]): string[] {
  const head = `INSERT INTO ${qi(t.name)} (${copiedColumns(t).map((c) => qi(c.name)).join(',')}) VALUES `
  const tail = ' ON CONFLICT DO NOTHING;'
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
