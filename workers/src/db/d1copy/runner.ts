// Runs wrangler as a child process for the tools: node + wrangler.js, an argv array, no shell, no log files.
import path from 'node:path'
import { redactSql } from './redact'
import { wranglerEnv } from './wrangler'

export interface SpawnResult { status: number | null; stdout: string | null; stderr: string | null; error?: Error }
export type SpawnLike = (cmd: string, args: string[], opts: Record<string, unknown>) => SpawnResult

/**
 * `wrangler <args> --config <config>`. `out` is stdout and stderr after redactSql (safe to print); `raw` is the unredacted
 * stdout for parsing --json results only, never printed or written. The spawn function is a parameter so tests inject a fake.
 */
export function runWranglerWith(spawn: SpawnLike, workers: string, config: string, args: string[], baseEnv: Record<string, string | undefined> = process.env): { ok: boolean; out: string; raw: string } {
  const bin = path.join(workers, 'node_modules', 'wrangler', 'bin', 'wrangler.js')
  const r = spawn(process.execPath, [bin, ...args, '--config', config], {
    cwd: workers, encoding: 'utf8', maxBuffer: 1024 * 1024 * 1024, env: wranglerEnv(baseEnv), shell: false,
  })
  const raw = r.stdout ?? ''
  return { ok: !r.error && r.status === 0, out: redactSql(`${raw}\n${r.stderr ?? ''}${r.error ? `\n${r.error.message}` : ''}`), raw }
}
