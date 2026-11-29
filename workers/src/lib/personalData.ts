/**
 * Which assets probably hold personal data (PDPA 2010): PURE suggestions for a person to confirm.
 *
 * UMEagleEye never marks an asset itself (assets.personal_data is set by a person, audited): a database
 * server may hold only product prices, and a laptop may hold the whole customer list. It points at the usual
 * places from what scans and agents already know: database and mail services, file servers and storage
 * boxes, and names such as "hr", "payroll" or "crm". Tested by personalData.test.ts.
 */

export const PERSONAL_DATA_VALUES = ['none', 'personal', 'sensitive'] as const
export type PersonalData = typeof PERSONAL_DATA_VALUES[number]

const DATABASE_PORTS: Record<number, string> = {
  1433: 'SQL Server', 1521: 'Oracle', 3306: 'MySQL', 5432: 'PostgreSQL', 27017: 'MongoDB', 9200: 'Elasticsearch', 5984: 'CouchDB',
}
const MAIL_PORTS = new Set([25, 110, 143, 465, 587, 993, 995])
const FILE_PORTS = new Set([139, 445, 2049])
const STORAGE_VENDORS = /\b(synology|qnap|western digital|wd|netgear readynas|asustor|buffalo|terramaster)\b/i
// a name part, not inside a word: "hr-01", "payroll", "crm.local"; not "christine"
const NAME_HINT = /(^|[^a-z])(hr|hris|payroll|crm|erp|finance|accounts?|billing|patients?|clinic|members?|customers?|students?|db|sql|mail|exchange|files?|nas|backup)([^a-z]|$)/i

export interface PersonalDataFacts {
  hostname: string | null
  deviceType: string
  vendor: string | null
  ports: number[]
}

/** Why this asset may hold personal data; empty when nothing points at it. */
export function personalDataReasons(a: PersonalDataFacts): string[] {
  const reasons: string[] = []
  const dbs = [...new Set(a.ports.map((p) => DATABASE_PORTS[p]).filter(Boolean))]
  if (dbs.length) reasons.push(`Runs a database (${dbs.join(', ')})`)
  if (a.ports.some((p) => MAIL_PORTS.has(p))) reasons.push('Runs a mail service')
  // every Windows PC answers on 445: only servers and storage boxes count as file servers
  if (a.deviceType === 'server' && a.ports.some((p) => FILE_PORTS.has(p))) reasons.push('Shares files on the network')
  if (a.vendor && STORAGE_VENDORS.test(a.vendor)) reasons.push(`Network storage (${a.vendor})`)
  const name = a.hostname?.match(NAME_HINT)?.[2]
  if (name) reasons.push(`Its name suggests it ("${name.toLowerCase()}")`)
  return reasons
}

/** Ports as stored on the asset (os_info.ports: numbers, or "443/tcp" strings). */
export function portsOf(raw: unknown): number[] {
  return (Array.isArray(raw) ? raw : [])
    .map((p) => (typeof p === 'number' ? p : typeof p === 'object' && p ? Number((p as { port?: unknown }).port) : parseInt(String(p), 10)))
    .filter((n) => Number.isInteger(n) && n > 0)
}
