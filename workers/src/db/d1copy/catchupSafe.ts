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

/** The line printed for a stopped run: the message only for SafeCatchupError, else only the error name. */
export function errorLine(e: unknown): string {
  if (e instanceof SafeCatchupError) return `ERROR: catchup stopped: ${e.message}`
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
