/**
 * executor.ts - runs ONE already-verified grant on this machine. Nothing the grant says is trusted:
 * the action must be a round-1 catalog action, the parameters are re-validated by commandForAction
 * (which refuses protected services/ports and any value with shell metacharacters), and the target
 * hostname must be this machine.
 *
 * What `run` receives: commandForAction yields fixed command LINES (PowerShell / sh syntax, some with
 * `;` or `&&`). Those lines are built only from the catalog templates plus parameters that passed
 * strict allow-list regexes, so no grant text reaches a shell unvalidated. Each line is handed to the
 * OS shell as ONE argv element (`/bin/sh -c <line>`, `powershell.exe ... -Command <line>`); no string is
 * assembled from the grant here.
 */
import { commandForAction, PROJECT_FOLDER, ROUND1_ACTIONS, runsInProjectFolder, type Os } from '../../../workers/src/lib/remediationCommands'
import type { RemediationActionKey } from '../../../workers/src/lib/remediationCatalog'
import type { Grant } from '../../../workers/src/lib/solveGrant'
import { scrub } from './scrub'

export interface ExecCtx {
  hostname: string
  os: Os
  /** True when this process already has root (linux) / Administrator (windows). The tool never raises its own privileges. */
  isElevated: boolean
  run: (file: string, args: string[]) => Promise<{ code: number; text: string }>
}
export interface ExecResult { status: 'done' | 'failed' | 'refused'; detail: string }

const shortName = (h: string) => String(h ?? '').trim().toLowerCase().split('.')[0] ?? ''
const refused = (detail: string): ExecResult => ({ status: 'refused', detail: scrub(detail) })

function powershellPath(): string {
  const root = process.env.SystemRoot || process.env.SYSTEMROOT || 'C:\\Windows'
  return `${root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`
}

function shellArgv(line: string, os: Os): [string, string[]] {
  return os === 'windows'
    ? [powershellPath(), ['-NoProfile', '-NonInteractive', '-Command', line]]
    : ['/bin/sh', ['-c', line]]
}

const NEEDS_SUDO = 'This step needs administrator rights: start the local tool with sudo.'
const NEEDS_ADMIN = 'This step needs administrator rights: start the local tool as Administrator.'
const WINDOWS_ADMIN_ACTIONS = new Set(['firewall.block_port', 'service.stop_disable'])
const SUDO = /(^|&&\s*)sudo\s+/g

/** Runs the given lines in order through the OS shell; stops at the first non-zero exit. Lines must come from commandForAction. */
export async function runLines(_grant: Grant, ctx: ExecCtx, lines: string[]): Promise<ExecResult> {
  let last = ''
  for (const line of lines) {
    const [file, args] = shellArgv(line, ctx.os)
    try {
      const r = await ctx.run(file, args)
      last = r.text
      if (r.code !== 0) return { status: 'failed', detail: scrub(`Exit ${r.code}. ${r.text}`) }
    } catch {
      return { status: 'failed', detail: 'The command could not be started.' }
    }
  }
  return { status: 'done', detail: scrub(last) }
}

export async function executeGrant(grant: Grant, ctx: ExecCtx): Promise<ExecResult> {
  const want = shortName(grant.target?.hostname)
  if (!want || want !== shortName(ctx.hostname)) return refused('Refused: this is not your device, the grant is for another machine.')
  if (ctx.os === 'unknown') return refused('Refused: the OS of this machine is not known.')
  if (!ROUND1_ACTIONS.includes(grant.action_key as RemediationActionKey)) return refused('Refused: that action is not in the supported catalog.')
  // npm, pip ... act on the folder and interpreter they run in; this tool has neither, so the engineer runs them
  if (runsInProjectFolder(grant.action_key, grant.params)) return refused(PROJECT_FOLDER)
  const cmd = commandForAction(grant.action_key as RemediationActionKey, grant.params ?? {}, ctx.os)
  if ('refused' in cmd) return refused(`Refused: ${cmd.refused}`)

  let lines = cmd.run
  if (ctx.os === 'windows') {
    if (WINDOWS_ADMIN_ACTIONS.has(grant.action_key) && !ctx.isElevated) return refused(NEEDS_ADMIN)
  } else if (lines.some((l) => /(^|&&\s*)sudo\s/.test(l))) {
    if (!ctx.isElevated) return refused(NEEDS_SUDO)
    lines = lines.map((l) => l.replace(SUDO, '$1'))
  }
  return runLines(grant, ctx, lines)
}
