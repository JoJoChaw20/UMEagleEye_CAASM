// What an asset does, from what its agent reports (criticality v3, lib/criticalityV3.ts): the programs
// listening on the network (stored with the inventory) and the installed software (read at upload; the
// roles found are stored as endpoint_inventory.software_roles, since the software list has its own table).
// PURE. Tested in criticalityV3.test.ts.

export type RoleId = 'business' | 'database' | 'mail' | 'web' | 'file' | 'backup'

/** Points and words per role. Business systems (accounting, payroll, point of sale) count most: losing
 *  them stops the business, and they hold its money and its staff's personal data. */
export const ROLES: Record<RoleId, { label: string; points: number }> = {
  business: { label: 'Business system (accounting, payroll or point of sale)', points: 2 },
  database: { label: 'Database server', points: 1 },
  mail:     { label: 'Mail server', points: 1 },
  web:      { label: 'Web server', points: 1 },
  file:     { label: 'File server', points: 1 },
  backup:   { label: 'Backup server', points: 1 },
}
/** At most this much from roles found in software and services (a domain controller adds its own). */
export const ROLE_CAP = 2

// Installed software, by name. Business software common in Malaysian SMEs first.
const SOFTWARE: [RegExp, RoleId][] = [
  [/\b(autocount|sql\s*account(ing)?|sage\s*ubs|\bubs\s*(accounting|payroll)|million\s*accounting|qne|myob|quickbooks|xero|bizcare|abss|financio|peachtree)\b/i, 'business'],
  [/\b(kakitangan|payroll|hrms|info-?tech\s*payroll|sql\s*payroll|actpay|mypayroll)\b/i, 'business'],
  [/\b(point[\s-]*of[\s-]*sale|\bpos\b|storehub|loyverse|qashier|eposnow|slurp|retail\s*pos)\b/i, 'business'],
  [/\b(microsoft sql server(?! management| compact|.*(native client|odbc|tools|setup|shared))|mysql server|mariadb|postgresql\b(?!.*odbc)|oracle database|mongodb server|redis)\b/i, 'database'],
  [/\b(microsoft exchange server|hmailserver|mdaemon|zimbra|postfix)\b/i, 'mail'],
  [/\b(internet information services|apache http server|apache tomcat|nginx)\b/i, 'web'],
  [/\b(veeam|acronis|backup exec|commvault|urbackup|bacula|nakivo|active backup for business)\b/i, 'backup'],
]
// Programs listening on the network, by process name
const PROCESS: [RegExp, RoleId][] = [
  [/^(sqlservr|mysqld|mariadbd|postgres|postmaster|mongod|redis-server|oracle|tnslsnr)(\.exe)?$/i, 'database'],
  [/^(msexchange.*|edgetransport|master|postfix|exim4?|dovecot|hmailserver|sendmail)(\.exe)?$/i, 'mail'],
  [/^(nginx|httpd|apache2?|w3wp|tomcat\d*|java|caddy|lighttpd)(\.exe)?$/i, 'web'],
  [/^(smbd|nfsd)$/i, 'file'],
  [/^(veeam.*|acronis.*|urbackup.*|bacula-fd|bpcd)(\.exe)?$/i, 'backup'],
]

/** Roles named by the installed software (read at upload, stored as software_roles). */
export function softwareRoles(software: { name?: string | null }[]): RoleId[] {
  const out = new Set<RoleId>()
  for (const s of software) {
    const n = s.name ?? ''
    for (const [re, role] of SOFTWARE) if (re.test(n)) out.add(role)
  }
  return [...out].sort()
}

/** Roles that count from installed software alone: business programs and backup tools often never listen
 *  on the network. A database, mail or web server counts only while it listens on the network: one merely
 *  installed (PostgreSQL on a developer's laptop, 3 Dec) or listening on this computer only is not a server. */
const INSTALLED_IS_ENOUGH = new Set<RoleId>(['business', 'backup'])

/** Every role found in a stored inventory: software_roles, and the processes listening on the network. */
export function inventoryRoles(inventory: unknown): RoleId[] {
  const inv = (inventory ?? {}) as { software_roles?: unknown; network?: { listening?: unknown } }
  const out = new Set<RoleId>()
  if (Array.isArray(inv.software_roles)) {
    for (const r of inv.software_roles) if (typeof r === 'string' && INSTALLED_IS_ENOUGH.has(r as RoleId)) out.add(r as RoleId)
  }
  const listening = Array.isArray(inv.network?.listening) ? inv.network!.listening as { process?: unknown; local_only?: unknown; address?: unknown }[] : []
  for (const l of listening) {
    if (l?.local_only === true || typeof l?.process !== 'string') continue
    if (/^(127\.|::1$|\[::1\])/.test(String(l.address ?? ''))) continue      // this computer only
    // "java" alone is any Java program: only a web role when it listens on a web port
    const name = l.process.trim()
    for (const [re, role] of PROCESS) {
      if (!re.test(name)) continue
      if (/^java/i.test(name) && ![80, 443, 8080, 8443].includes(Number((l as { port?: unknown }).port))) continue
      out.add(role)
    }
  }
  return [...out].sort()
}
