/**
 * remediationCommands.ts - PURE. The fixed command lines for the six round-1 catalog actions, per OS.
 * Every parameter is validated BEFORE it is put into a command; anything refused yields
 * { refused: reason } and never a command. The model's text and the advisory text never reach here
 * except as validated catalog parameters. Package commands come only from advisoryKit.commandsFor.
 */
import { cleanVersion, commandsFor, safeToken } from './advisoryKit'
import { isProtectedPort, isProtectedService, type RemediationActionKey } from './remediationCatalog'

export type Os = 'windows' | 'linux' | 'unknown'
export type CommandResult = { run: string[]; rollback: string | null } | { refused: string }

export const ROUND1_ACTIONS: readonly RemediationActionKey[] = [
  'check.port', 'check.service', 'check.version', 'pkg.upgrade', 'firewall.block_port', 'service.stop_disable',
]

/** Only system package managers act on the machine as a whole; the rest act on whatever folder and interpreter they run in. */
const SYSTEM_PACKAGE_MANAGERS = new Set(['apt', 'dnf', 'apk'])
const SYSTEM_PACKAGE_TYPES = new Set(['deb', 'rpm', 'apk'])
export const PROJECT_FOLDER = 'Run this in the project folder by hand.'

/**
 * True for a package step that acts on a project folder (npm install, npm ls, pip ...): the local tool has no project
 * folder or chosen Python, so such a step is never local (the Worker marks it not local, the local tool refuses it).
 * apt, dnf and apk steps stay local. The command itself is unchanged for an engineer's own client (Phase 1).
 */
export function runsInProjectFolder(key: string, params: Record<string, string | number> | null | undefined): boolean {
  const p = params ?? {}
  if (key === 'pkg.upgrade') return !SYSTEM_PACKAGE_MANAGERS.has(String(p.manager ?? ''))
  if (key === 'check.version') return !SYSTEM_PACKAGE_TYPES.has(String(p.package_type ?? '').toLowerCase())
  return false
}

const refuse = (refused: string): { refused: string } => ({ refused })
const UNKNOWN_OS = 'The device OS is not known, so EagleEye will not guess the command.'

const SERVICE_NAME = /^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$/
const MANAGER_TYPE: Record<string, string> = { apt: 'deb', dnf: 'rpm', apk: 'apk', pip: 'python', npm: 'npm' }
const LINUX_ONLY_TYPES = new Set(['deb', 'rpm', 'apk'])

// Package names per ecosystem: no ':' or '/' (so never a URL, path or git spec). Scoped npm names (@scope/name)
// were already refused by safeToken (first char must be alphanumeric) and stay refused.
// A name is a plain identifier, never something a package manager would fetch from elsewhere.
const PLAIN_NAME = /^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$/
const NPM_NAME = /^[A-Za-z0-9~][A-Za-z0-9._~-]{0,127}$/
function packageName(type: string, v: unknown): string | null {
  const s = safeToken(v)
  if (!s) return null
  if (type === 'npm') return NPM_NAME.test(s) ? s : null
  if (type === 'deb' || type === 'rpm' || type === 'apk' || type === 'python') return PLAIN_NAME.test(s) ? s : null
  return s.includes(':') ? null : s
}
// A real version after cleanVersion: starts with a digit, no ':' or '/'.
const VERSION = /^\d[A-Za-z0-9._+~-]{0,63}$/
function versionOf(v: unknown): string | null {
  const s = safeToken(v)
  if (!s) return null
  const c = cleanVersion(s)
  return VERSION.test(c) ? c : null
}

function portOf(v: unknown): number | null {
  const n = typeof v === 'number' ? v : typeof v === 'string' && /^\d{1,5}$/.test(v) ? Number(v) : NaN
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null
}
// Linux: a bare unit name or <name>.service only. No other unit type (.socket, .target ...), no @ instance,
// no second dot, no trailing dot, so the protected check below sees the real service name.
const LINUX_UNIT = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}(\.service)?$/i
function serviceOf(v: unknown, os: Os): string | null {
  const s = safeToken(v)
  if (!s) return null
  return (os === 'windows' ? SERVICE_NAME : LINUX_UNIT).test(s) ? s : null
}

/**
 * G3: Windows `Get-Service -Name X` (and Stop-Service/Set-Service -Name) also match a service's DISPLAY name, so a
 * display name without spaces could reach a service the exact-name protected list never saw (verified 23 Dec 2026:
 * `Get-Service -Name 'Workstation'` resolves to LanmanWorkstation). The line resolves X once, refuses unless the
 * resolved service name is X (case-insensitive -ne, like the protected check), and then acts only on that object.
 * X passed SERVICE_NAME (no quote, space or wildcard), so it is safe inside single quotes.
 */
const winService = (service: string) =>
  `$s = Get-Service -Name '${service}' -ErrorAction Stop; if ($s.Name -ne '${service}') { throw 'Service name did not match exactly.' }`

export function commandForAction(key: RemediationActionKey, params: Record<string, string | number>, os: Os): CommandResult {
  if (!ROUND1_ACTIONS.includes(key)) {
    return refuse(key === 'os.updates.apply'
      ? 'Installing Windows updates is not automated in this round; install them through Windows Update.'
      : key === 'app.uninstall' ? 'Uninstalling applications is not automated in this round; do it by hand.'
      : `The action ${String(key)} is not part of the supported catalog.`)
  }
  const p = params ?? {}

  // parameters first, so a bad value is refused whatever the OS is
  let port = 0; let service = ''; let proto: 'tcp' | 'udp' = 'tcp'
  if (key === 'check.port' || key === 'firewall.block_port') {
    const n = portOf(p.port)
    if (n == null) return refuse('The port must be a whole number from 1 to 65535.')
    if (key === 'firewall.block_port' && isProtectedPort(n)) return refuse(`Port ${n} is protected and cannot be blocked automatically.`)
    port = n
    if (key === 'firewall.block_port' && p.protocol !== undefined) {
      const v = typeof p.protocol === 'string' ? p.protocol.toLowerCase() : ''
      if (v !== 'tcp' && v !== 'udp') return refuse('The protocol must be tcp or udp.')
      proto = v
    }
  }
  if (key === 'check.service' || key === 'service.stop_disable') {
    const s = serviceOf(p.service, os)
    if (!s) return refuse('The service name is not valid: use a plain service name or name.service (no other unit types, no @ instances).')
    if (key === 'service.stop_disable' && isProtectedService(s)) return refuse(`Service ${s} is protected and cannot be stopped automatically.`)
    service = s
  }

  if (os === 'unknown') return refuse(UNKNOWN_OS)
  const win = os === 'windows'

  switch (key) {
    case 'check.port':
      return { run: [win ? `Get-NetTCPConnection -LocalPort ${port} -State Listen` : `ss -ltn "sport = :${port}"`], rollback: null }
    case 'check.service':
      return { run: [win ? `${winService(service)}; $s` : `systemctl is-active ${service}`], rollback: null }
    case 'firewall.block_port': {
      const name = proto === 'udp' ? `EagleEye block ${port} udp` : `EagleEye block ${port}`
      return win
        ? { run: [`New-NetFirewallRule -DisplayName "${name}" -Direction Inbound -Protocol ${proto.toUpperCase()} -LocalPort ${port} -Action Block`],
            rollback: `Remove-NetFirewallRule -DisplayName "${name}"` }
        : { run: [`sudo ufw deny in ${port}/${proto}`], rollback: `sudo ufw delete deny in ${port}/${proto}` }
    }
    case 'service.stop_disable':
      return win
        // -ErrorAction Stop on both: a failed stop ends the line (exit 1) before the disable, so the step fails.
        // G3: the name is resolved and matched first (winService); stop and disable act on that one object.
        ? { run: [`${winService(service)}; Stop-Service -InputObject $s -ErrorAction Stop; Set-Service -InputObject $s -StartupType Disabled -ErrorAction Stop`],
            rollback: `${winService(service)}; Set-Service -InputObject $s -StartupType Automatic -ErrorAction Stop; Start-Service -InputObject $s -ErrorAction Stop` }
        : { run: [`sudo systemctl stop ${service} && sudo systemctl disable ${service}`],
            rollback: `sudo systemctl enable ${service} && sudo systemctl start ${service}` }
    case 'check.version': {
      const type = String(p.package_type ?? '').toLowerCase()
      const pkg = packageName(type, p.package)
      if (!pkg) return refuse('The package name is not valid.')
      if (win && LINUX_ONLY_TYPES.has(type)) return refuse(`A ${type} package cannot be checked on Windows.`)
      const set = commandsFor({ packageType: type, pkg, installed: null, to: null, windows: win })
      return set.verify ? { run: [set.verify], rollback: null } : refuse('No version check is known for this package type.')
    }
    case 'pkg.upgrade': {
      const manager = String(p.manager ?? '')
      const type = Object.hasOwn(MANAGER_TYPE, manager) ? MANAGER_TYPE[manager]! : null
      if (!type) return refuse('Upgrades with this package manager are not automated.')
      const pkg = packageName(type, p.package)
      const version = versionOf(p.version)
      if (!pkg || !version) return refuse('The package name or version is not valid.')
      if (pkg.toLowerCase().includes('eagleeye')) return refuse('EagleEye does not upgrade itself.')
      if (win && LINUX_ONLY_TYPES.has(type)) return refuse(`${manager} packages cannot be upgraded on Windows.`)
      const set = commandsFor({ packageType: type, pkg, installed: null, to: version, windows: win })
      return set.upgrade.length ? { run: set.upgrade, rollback: set.rollback } : refuse('No upgrade command is known for this package.')
    }
    default:
      return refuse(`The action ${String(key)} is not part of the supported catalog.`)
  }
}
