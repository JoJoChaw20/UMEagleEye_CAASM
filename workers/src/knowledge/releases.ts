/**
 * knowledge/releases.ts: Plan B (docs/superpowers/specs/2027-01-01-learning-knowledge-design.md). Is a newer MITRE
 * ATT&CK or CWE release out than the copies bundled in src/data (attack.json, cwe.json)? Checked on the 1st of each
 * month and on request; the answer is kept in KV (kb_releases) for the Knowledge review page. Updating the bundled
 * copies stays a reviewed change (scripts/attack/build-attack.mjs, scripts/cwe/build-cwe.mjs): nothing is swapped here.
 */
import attackData from '../data/attack.json'
import cweData from '../data/cwe.json'

export const ATTACK_INDEX_URL = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json'
export const CWE_DOWNLOADS_URL = 'https://cwe.mitre.org/data/downloads.html'
export const RELEASES_KEY = 'kb_releases'
const TIMEOUT_MS = 10_000

export const BUNDLED = {
  attack: String((attackData as unknown as { version: string }).version),
  cwe: String((cweData as unknown as { version: string }).version),
}

export interface Releases {
  attack: string | null
  cwe: string | null
  bundled: { attack: string; cwe: string }
  newer: { attack: boolean; cwe: boolean }
  checked_at: string
}
export interface ReleasesKv {
  get(key: string): Promise<string | null>
  put(key: string, value: string): Promise<void>
}

const num = (v: string) => v.split('.').map((n) => Number(n) || 0)
/** PURE. a > b, version by version ("20.1" > "20.0", "4.10" > "4.9"). */
export function isNewer(a: string | null, b: string): boolean {
  if (!a) return false
  const x = num(a); const y = num(b)
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) > (y[i] ?? 0)
  return false
}

/** PURE. The highest Enterprise ATT&CK version in the STIX data index, or null. */
export function parseAttackIndex(body: unknown): string | null {
  const cols = (body as { collections?: { name?: string; versions?: { version?: string }[] }[] })?.collections
  const ent = Array.isArray(cols) ? cols.find((c) => /enterprise/i.test(c.name ?? '')) : undefined
  const versions = (ent?.versions ?? []).map((v) => String(v.version ?? '')).filter((v) => /^\d+(\.\d+)*$/.test(v))
  return versions.reduce<string | null>((best, v) => (best === null || isNewer(v, best) ? v : best), null)
}

/** PURE. The current CWE list version on the downloads page (the first "CWE List Version x.y"), or null. */
export function parseCweDownloads(html: string): string | null {
  return /CWE List Version\s+(\d+\.\d+)/i.exec(html)?.[1] ?? null
}

async function get(fetchFn: typeof fetch, url: string, as: 'json' | 'text'): Promise<unknown> {
  try {
    const res = await fetchFn(url, { signal: AbortSignal.timeout(TIMEOUT_MS) })
    if (!res.ok) return null
    return as === 'json' ? await res.json() : await res.text()
  } catch { return null }
}

/** Looks both releases up (a failed look is null, never "newer") and keeps the answer. */
export async function checkReleases(fetchFn: typeof fetch, kv: ReleasesKv): Promise<Releases> {
  const [index, page] = await Promise.all([get(fetchFn, ATTACK_INDEX_URL, 'json'), get(fetchFn, CWE_DOWNLOADS_URL, 'text')])
  const attack = index ? parseAttackIndex(index) : null
  const cwe = typeof page === 'string' ? parseCweDownloads(page) : null
  const r: Releases = { attack, cwe, bundled: BUNDLED, newer: { attack: isNewer(attack, BUNDLED.attack), cwe: isNewer(cwe, BUNDLED.cwe) }, checked_at: new Date().toISOString() }
  await kv.put(RELEASES_KEY, JSON.stringify(r)).catch(() => {})
  return r
}

/** The last check, or the bundled versions alone when none has run. */
export async function readReleases(kv: ReleasesKv): Promise<Releases | { bundled: typeof BUNDLED }> {
  const raw = await kv.get(RELEASES_KEY).catch(() => null)
  if (raw) { try { return JSON.parse(raw) as Releases } catch { /* fall through */ } }
  return { bundled: BUNDLED }
}

/** PURE. Which knowledge steps the daily 6 AM Malaysia run (22:00 UTC) does: learning on Mondays, the release check on the 1st. */
export function knowledgeStepsDue(scheduledMs: number): { draft: boolean; releases: boolean } {
  const myt = new Date(scheduledMs + 8 * 3600_000)
  return { draft: myt.getUTCDay() === 1, releases: myt.getUTCDate() === 1 }
}
