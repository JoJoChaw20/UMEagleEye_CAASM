// Small safety helpers for the d1:catchup command: an error whose message is safe to print, the
// top-level error line, and temp-folder cleanup that survives process.exit() and Ctrl+C.
import { rmSync } from 'node:fs'

/** An error whose message holds only table names, column names, counts and fixed text. Safe to print. */
export class SafeCatchupError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'SafeCatchupError'
  }
}

const PG_HINTS: Record<string, string> = {
  '25P03': 'idle-in-transaction timeout on Neon',
  '57014': 'statement timeout',
  '57P01': 'Neon restarted or shut the connection', '57P02': 'Neon restarted or shut the connection', '57P03': 'Neon restarted or shut the connection',
  '08000': 'connection lost', '08003': 'connection lost', '08006': 'connection lost',
  '40001': 'serialization failure',
  '53300': 'too many connections',
}

/** ` 25P03 (hint)` for a pg error's validated SQLSTATE, else ''. Only the code and a fixed hint, never the message. */
export function sqlstateSuffix(e: unknown): string {
  const code = (e as { code?: unknown } | null)?.code
  const sqlstate = typeof code === 'string' && /^[0-9A-Z]{5}$/.test(code) ? code : ''
  if (!sqlstate) return ''
  const hint = PG_HINTS[sqlstate]
  return ` ${sqlstate}${hint ? ` (${hint})` : ''}`
}

/** The line printed for a stopped run: a SafeCatchupError's message, a postgres error's SQLSTATE and hint, else only the name. */
export function errorLine(e: unknown): string {
  if (e instanceof SafeCatchupError) return `ERROR: catchup stopped: ${e.message}`
  // pg's DatabaseError is named 'error'; its message can hold row data, so only the code and a fixed hint are printed.
  if (e instanceof Error && e.name === 'error') {
    return `ERROR: catchup stopped: postgres error${sqlstateSuffix(e)}`
  }
  return `ERROR: catchup stopped (${e instanceof Error ? e.name : 'unknown'})`
}

export interface ProcLike {
  on(event: string, cb: (...a: unknown[]) => void): unknown
  exit(code?: number): unknown
}

/** Removes `dir` on process exit (any exit code, including refuse()'s process.exit) and on SIGINT/SIGTERM. */
export function registerCleanup(dir: string, proc: ProcLike = process as unknown as ProcLike): void {
  const clean = () => { try { rmSync(dir, { recursive: true, force: true }) } catch { /* best effort */ } }
  proc.on('exit', clean)
  for (const sig of ['SIGINT', 'SIGTERM']) proc.on(sig, () => { clean(); proc.exit(130) })
}

/** The marker table the switch runbook creates (CREATE TABLE d1_switch_done (at TEXT NOT NULL)). */
export const switchedTableQuery = `SELECT count(*) AS n FROM sqlite_schema WHERE type='table' AND name='d1_switch_done'`

/** True when the D1 is marked switched. A failed (null) or unreadable result counts as switched: fail closed. */
export function isSwitched(rows: Record<string, unknown>[] | null): boolean {
  if (!rows?.length) return true
  const n = Number(rows[0]!.n)
  return !Number.isFinite(n) || n > 0
}

const CONSTRAINTS = ['UNIQUE', 'FOREIGN KEY', 'CHECK', 'NOT NULL'] as const

/** A whitelisted class of a failed file's wrangler output (a constant, never the text itself). */
export function failureClass(out: string): string {
  const m = /(UNIQUE|FOREIGN KEY|CHECK|NOT NULL) constraint failed/i.exec(out)
  if (m) return CONSTRAINTS.find((c) => c === m[1]!.toUpperCase())!
  if (/SQLITE_TOOBIG|too large|too long|too big/i.test(out)) return 'TOOBIG'
  if (/syntax error/i.test(out)) return 'SYNTAX'
  if (/no such/i.test(out)) return 'NOSUCH'
  if (/timeout|timed out|time limit/i.test(out)) return 'TIMEOUT'
  if (/too many|exceeded|limit/i.test(out)) return 'LIMIT'
  return 'OTHER'
}
