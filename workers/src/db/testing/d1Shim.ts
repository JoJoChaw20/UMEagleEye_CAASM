// A D1Database over node:sqlite, so tests drive the same drizzle-orm/d1 driver the Worker uses.
// Every statement goes through guardD1 and the D1 bind rules (booleans 1/0, no undefined, no Date).
import type { DatabaseSync, SQLInputValue } from 'node:sqlite'
import { guardD1 } from './sqliteDb'

/**
 * D1 binds booleans as 1/0 and byte arrays as blobs, and refuses undefined and any other object
 * (a Date included). node:sqlite would read an object as a named-parameter map and bind NULL.
 */
export function bindable(params: unknown[]): SQLInputValue[] {
  return params.map((p) => {
    if (p === undefined) throw new Error('D1_TYPE_ERROR: Type \'undefined\' not supported')
    if (typeof p === 'boolean') return p ? 1 : 0
    if (p !== null && typeof p === 'object' && !ArrayBuffer.isView(p)) {
      throw new Error(`D1_TYPE_ERROR: Type '${p.constructor?.name ?? 'object'}' not supported`)
    }
    return p as SQLInputValue
  })
}

type Stats = { statements: number }

function meta(changes = 0, lastRowId = 0) {
  return { duration: 0, changes, last_row_id: lastRowId, changed_db: changes > 0, size_after: 0, rows_read: 0, rows_written: changes }
}

class Stmt {
  constructor(private db: DatabaseSync, private sql: string, private stats: Stats, private params: unknown[] = []) {}

  bind(...values: unknown[]): Stmt { return new Stmt(this.db, this.sql, this.stats, values) }

  /** Runs the statement once: guard, count, bind, execute. */
  private exec(): { names: string[]; rows: unknown[][]; changes: number; lastRowId: number } {
    guardD1(this.sql, this.params)
    this.stats.statements++
    const args = bindable(this.params)
    const stmt = this.db.prepare(this.sql)
    const names = stmt.columns().map((c) => c.name)
    if (names.length === 0) {
      const r = stmt.run(...args)
      return { names, rows: [], changes: Number(r.changes), lastRowId: Number(r.lastInsertRowid) }
    }
    stmt.setReturnArrays(true)
    // setReturnArrays makes each row an array; @types/node still types it as an object.
    const rows = stmt.all(...args) as unknown as unknown[][]
    return { names, rows, changes: 0, lastRowId: 0 }
  }

  /** Name-keyed rows; a repeated column name keeps its last value, as D1 does. */
  private objects(r: { names: string[]; rows: unknown[][] }): Record<string, unknown>[] {
    return r.rows.map((row) => Object.fromEntries(r.names.map((n, i) => [n, row[i]])))
  }

  async run() {
    const r = this.exec()
    return { success: true, results: [] as unknown[], meta: meta(r.changes, r.lastRowId) }
  }

  async all() { return this.allSync() }

  /** The synchronous body of all(): batch() runs its statements with no await between BEGIN and COMMIT. */
  allSync() {
    const r = this.exec()
    return { success: true, results: this.objects(r), meta: meta(r.changes, r.lastRowId) }
  }

  async first(column?: string) {
    const r = this.exec()
    const row = this.objects(r)[0]
    if (!row) return null
    return column === undefined ? row : row[column] ?? null
  }

  async raw(opts?: { columnNames?: boolean }) {
    const r = this.exec()
    return opts?.columnNames ? [r.names, ...r.rows] : r.rows
  }
}

export function d1Shim(raw: DatabaseSync, stats: Stats = { statements: 0 }): D1Database {
  const shim = {
    prepare: (sql: string) => new Stmt(raw, sql, stats),
    // D1 runs a batch as one implicit transaction: all statements or none. It runs synchronously, with
    // no await between BEGIN and COMMIT, so other queries never run inside it (as on D1).
    async batch(statements: Stmt[]) {
      raw.exec('BEGIN')
      try {
        const out = statements.map((s) => s.allSync())
        raw.exec('COMMIT')
        return out
      } catch (e) {
        raw.exec('ROLLBACK')
        throw e
      }
    },
    async exec(sql: string) {
      raw.exec(sql)
      return { count: 1, duration: 0 }
    },
    withSession() { return shim },
    dump() { throw new Error('dump is not supported by the test shim') },
  }
  return shim as unknown as D1Database
}
