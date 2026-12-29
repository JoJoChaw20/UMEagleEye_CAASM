// The arguments of scripts/kg/build-system-graph.mjs. Pure, so the "no flag means no write" default is unit-tested.
// Target is "staging" or "production"; one write mode at most.
export type SystemTarget = 'staging' | 'production'
export type SystemArgs =
  | { ok: true; target: SystemTarget; mode: 'build-only' | 'dry-run' | 'remote'; show?: string }
  | { ok: true; target: SystemTarget; mode: 'local'; persistDir: string; show?: string }
  | { ok: false; error: string }

/** The D1 database each target writes. Nothing else is ever written (systemApply.ts refuses other names). */
export const SYSTEM_D1: Record<SystemTarget, string> = { staging: 'umeagleeye-staging', production: 'umeagleeye-prod' }

const USAGE = 'usage: node scripts/kg/build-system-graph.mjs <staging|production> [--dry-run | --local --persist-to <dir> | --remote-write]'
const KNOWN = ['--dry-run', '--local', '--remote-write', '--persist-to']

export function parseSystemArgs(argv: string[]): SystemArgs {
  const at = argv.indexOf('--persist-to')
  const persistDir = at >= 0 ? argv[at + 1] : undefined
  const target = argv.find(a => !a.startsWith('--') && a !== persistDir)
  const show = argv.find(a => a.startsWith('--show='))?.slice(7)
  const unknown = argv.filter(a => a.startsWith('--') && !KNOWN.includes(a) && !a.startsWith('--show='))
  const fail = (m: string): SystemArgs => ({ ok: false, error: `${m} ${USAGE}` })
  if ((target !== 'staging' && target !== 'production') || unknown.length) return fail(`Only "staging" or "production" is accepted${target ? ` (got "${target}")` : ''}.`)
  const local = argv.includes('--local')
  const dry = argv.includes('--dry-run')
  const remote = argv.includes('--remote-write')
  if (at >= 0 && (!persistDir || persistDir.startsWith('--'))) return fail('--persist-to needs a directory.')
  if (local !== (at >= 0)) return fail('--local and --persist-to <dir> go together.')
  if ([dry, local, remote].filter(Boolean).length > 1) return fail('choose one of --dry-run, --local, --remote-write.')
  const base = show === undefined ? { target } : { target, show }
  if (local) return { ok: true, mode: 'local', persistDir: persistDir!, ...base }
  return { ok: true, mode: dry ? 'dry-run' : remote ? 'remote' : 'build-only', ...base }
}
