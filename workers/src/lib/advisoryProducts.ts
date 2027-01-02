/**
 * R12: software an advisory names in a vulnerable version is installed (docs/plans/2026-12-21-ai-alert-triage.md, step 7).
 * PURE: reading the advisory's affected-product lines, the product knowledge, and the match.
 *
 * Many MyCERT advisories name products, not CVE IDs ("Google Chrome versions prior to 149.0.7827.102 - Linux"), so
 * the CVE path never flags a device for them. Here an advisory's affected lines become entries (product text plus
 * "fixed in" or "up to" a version), src/data/advisoryProducts.json says which installed programs a product is, and
 * a device whose installed version is below the fix gets one alert per advisory and product.
 *
 * Only what is safe to compare:
 *  - only products in the knowledge file, by their installed display names (Windows / macOS programs). A
 *    distribution package (Ubuntu's nginx 1.28.3-2ubuntu1.16) gets security fixes without a new upstream version,
 *    so comparing it with an upstream "fixed in" would be wrong: those stay on the CVE path (Grype knows backports);
 *  - a product with several release lines (JDK 17 and 21) is compared only with the entry of the installed line; a
 *    line the advisory does not name (Java 8 there) is not judged;
 *  - with several fixed versions for one line (per platform), the lowest: below it the device is surely affected.
 * Tested in advisoryProducts.test.ts.
 */
import KNOWLEDGE from '../data/advisoryProducts.json'
import { compareVersions } from './exposure'

export interface AffectedEntry {
  /** the product as the advisory writes it */
  product: string
  /** the first fixed version: installed versions below it are affected */
  fixed: string | null
  /** the last affected version: installed versions up to it are affected */
  upTo: string | null
  /** the first affected version of a range ("17.0.6 through 17.0.21"): older ones are not affected */
  from: string | null
  line: string
}

export interface ProductEntry {
  /** how an advisory names it, lower case: a line starting with one of these is this product (the longest wins) */
  advisory: string[]
  /** installed display names (asset_software.name), any case; a trailing * matches any rest */
  installed: string[]
  /** the package names an SBOM gives this program (lower case, e.g. Syft's binary cataloger: "firefox"): an open
   *  package alert of the same version carries the advisory instead of a second R12 alert (packageCovering) */
  sbom?: string[]
  note: string
  source: string
}
export type ProductKnowledge = Record<string, ProductEntry>
export const PRODUCT_KNOWLEDGE: ProductKnowledge = (KNOWLEDGE as { products: ProductKnowledge }).products

const V = String.raw`(\d+(?:\.\d+){1,4})`
// "versions prior to X", "before X", "below X", "earlier than X", "older than X", "< X"
const FIXED_RE = new RegExp(String.raw`\b(?:versions?\s+)?(?:prior\s+to|before|below|earlier\s+than|older\s+than|lower\s+than)\s+(?:version\s+|v)?${V}|<\s*${V}`, 'i')
// "X and earlier", "X and prior", "X or earlier", "through X", "up to X", "<= X", "X - Y" / "X to Y" (the last affected)
const UPTO_RE = new RegExp(String.raw`${V}\s+(?:and|or)\s+(?:earlier|prior|below|older)\b|\b(?:through|up\s+to(?:\s+and\s+including)?|until)\s+(?:version\s+)?${V}|<=\s*${V}|${V}\s*(?:-|–|to)\s*${V}`, 'i')

/**
 * Every entry of one affected line: a line can give one fixed version per release line ("Zoom Workplace VDI Client
 * before version 7.0.0 and 6.6.15 and 6.5.18 in their respective lines"), which is one entry each.
 */
export function parseAffectedAll(raw: string): AffectedEntry[] {
  const e = parseAffected(raw)
  if (!e) return []
  const bound = (e.fixed ?? e.upTo)!
  // the follow-on versions, one after another from where the first ended
  const extra: string[] = []
  let tail = e.line.slice(e.line.indexOf(bound) + bound.length)
  for (;;) {
    const m = /^\s*(?:,|and|or|&)\s*(?:version\s+)?(\d+(?:\.\d+){1,4})/i.exec(tail)
    if (!m) break
    extra.push(m[1]!)
    tail = tail.slice(m[0].length)
  }
  // and every further "< X" / "prior to X" of a fixed-version line ("22.x < 22.23.4, 24.x < 24.22.1, 26.x < 26.12.1")
  if (e.fixed) for (const m of e.line.matchAll(new RegExp(FIXED_RE.source, 'gi'))) extra.push(m[1] ?? m[2]!)
  const seen = new Set([bound])
  const more = extra.filter((v) => !seen.has(v) && seen.add(v))
  return [e, ...more.map((v) => ({ ...e, fixed: e.fixed ? v : null, upTo: e.upTo ? v : null, from: null }))]
}

/** The product, and the fixed or last affected version, of one affected line; null when it gives no version bound. */
export function parseAffected(raw: string): AffectedEntry | null {
  const line = raw.replace(/\t/g, ' | ').replace(/\s+/g, ' ').trim().slice(0, 300)
  if (!line) return null
  const f = FIXED_RE.exec(line)
  const u = f ? null : UPTO_RE.exec(line)
  if (!f && !u) return null
  const fixed = f ? (f[1] ?? f[2]!) : null
  const upTo = u ? (u[1] ?? u[2] ?? u[3] ?? u[5]!) : null
  // a range's first affected version: "A - B" itself, or the version right before "through B" ("17.0.6 through 17.0.21")
  let cut = (f ?? u)!.index
  let from: string | null = u?.[4] ?? null
  if (u?.[2]) {
    const before = /(\d+(?:\.\d+){1,4})\s*$/.exec(line.slice(0, cut))
    if (before) { from = before[1]!; cut = before.index }
  }
  // the product: the text before the bound, without a "CVE-…:" lead, "versions", a trailing colon or dash
  const product = line.slice(0, cut).replace(/^CVE-\d{4}-\d+\s*(\([^)]*\))?\s*[:-]\s*/i, '').replace(/\b(all\s+)?versions?\b.*$/i, '')
    .replace(/[\s:|,–-]+$/, '').trim()
  if (product.length < 2) return null
  return { product, fixed, upTo, from, line }
}

const lead = (s: string) => s.toLowerCase().replace(/^(the|all)\s+/, '').trim()

/** The knowledge id of a product text: the longest advisory name it starts with. */
export function productOf(text: string, k: ProductKnowledge = PRODUCT_KNOWLEDGE): string | null {
  const t = lead(text)
  let best: { id: string; len: number } | null = null
  for (const [id, e] of Object.entries(k)) {
    for (const name of e.advisory) {
      if ((t === name || t.startsWith(`${name} `) || t.startsWith(`${name}(`) || t.startsWith(`${name},`)) && (!best || name.length > best.len)) best = { id, len: name.length }
    }
  }
  return best?.id ?? null
}

/** The installed program is this product (its display name). */
export function isInstalledAs(name: string, e: ProductEntry): boolean {
  const n = name.toLowerCase()
  return e.installed.some((p) => (p.endsWith('*') ? n.startsWith(p.slice(0, -1).toLowerCase()) : n === p.toLowerCase()))
}

/** The installed product that `name` is: the most specific pattern wins ("Mozilla Firefox ESR*" over "Mozilla Firefox*"). */
export function installedProductOf(name: string, k: ProductKnowledge = PRODUCT_KNOWLEDGE): string | null {
  let best: { id: string; len: number } | null = null
  const n = name.toLowerCase()
  for (const [id, e] of Object.entries(k)) {
    for (const p of e.installed) {
      const hit = p.endsWith('*') ? n.startsWith(p.slice(0, -1).toLowerCase()) : n === p.toLowerCase()
      const len = p.endsWith('*') ? p.length - 1 : p.length + 1000          // an exact name beats any prefix
      if (hit && (!best || len > best.len)) best = { id, len }
    }
  }
  return best?.id ?? null
}

/** A distribution package's version (epoch, Debian / Ubuntu / Red Hat revision): never compared with an upstream fix. */
export const isDistroVersion = (v: string) => /:|ubuntu|debian|\+deb|\+dfsg|\.el\d|\.fc\d|~/i.test(v)

const major = (v: string) => v.split('.')[0]!

/**
 * Whether `installed` is affected by the entries of one product: the entries of its release line when the advisory
 * names several lines, all of them when it names one; below the lowest fix, or up to the lowest "up to". Null: not judged.
 */
export function isAffected(installed: string, entries: AffectedEntry[]): { affected: boolean; bound: string; kind: 'fixed' | 'upTo' } | null {
  const v = /^\d+(?:\.\d+)*/.exec(installed)?.[0]
  if (!v || isDistroVersion(installed)) return null
  const bounded = entries.filter((e) => e.fixed || e.upTo)
  if (!bounded.length) return null
  const lines = new Set(bounded.map((e) => major((e.fixed ?? e.upTo)!)))
  const mine = bounded.filter((e) => major((e.fixed ?? e.upTo)!) === major(v))
  // release lines by minor version too (Zoom VDI: fixed in 6.6.15 and 6.5.18): the installed one's when it is named
  const minor = (x: string) => x.split('.').slice(0, 2).join('.')
  const sameMinor = mine.filter((e) => minor((e.fixed ?? e.upTo)!) === minor(v))
  let use = sameMinor.length ? sameMinor : mine
  if (!mine.length) {
    // one release line named: older majors are affected, newer ones not; several lines: a line not named is not judged
    if (lines.size > 1) return null
    const only = [...lines][0]!
    if (Number(major(v)) > Number(only)) return { affected: false, bound: only, kind: 'fixed' }
    use = bounded
  }
  // older than a range's first affected version: not affected by that entry ("17.0.0 through 17.0.5 are not affected")
  const reached = (e: AffectedEntry) => !e.from || compareVersions(v, e.from) >= 0
  const fixes = use.filter((e) => e.fixed).sort((a, b) => compareVersions(a.fixed!, b.fixed!))
  if (fixes.length) {
    const e = fixes[0]!
    return { affected: reached(e) && compareVersions(v, e.fixed!) < 0, bound: e.fixed!, kind: 'fixed' }
  }
  const ups = use.filter((e) => e.upTo).sort((a, b) => compareVersions(a.upTo!, b.upTo!))
  const hit = ups.find((e) => reached(e) && compareVersions(v, e.upTo!) <= 0)
  return { affected: !!hit, bound: (hit ?? ups[0]!).upTo!, kind: 'upTo' }
}

export interface Installed { assetId: string; name: string; version: string | null }
export interface AdvisoryHit { assetId: string; productId: string; installedName: string; installedVersion: string; bound: string; kind: 'fixed' | 'upTo'; line: string }

/** The headline without MyCERT's own lead ("MyCERT MA-1515: PostgreSQL Security Release ..." -> "PostgreSQL Security Release ..."). */
const headlineText = (title: string) => title.replace(/^MyCERT\s+MA-\d+(\.\d+)?\s*:\s*/i, '').replace(/^(MyCERT\s+)?(Advisory|Alert)\s*[-–—:]\s*/i, '')

/** The advisory's entries by product. A row whose product cell is only a release line ("18 | Before 18.7 | 18.7", a
 *  table keyed by major branch) is the product the headline names, when it names a known one. */
function entriesByProduct(lines: string[], k: ProductKnowledge, headline?: string): Map<string, AffectedEntry[]> {
  const byProduct = new Map<string, AffectedEntry[]>()
  const fromHeadline = headline ? productOf(headlineText(headline), k) : null
  for (const l of lines) {
    for (const e of parseAffectedAll(l)) {
      const id = /^\d+(\.\d+)*$/.test(e.product) ? fromHeadline : productOf(e.product, k)
      if (id) byProduct.set(id, [...(byProduct.get(id) ?? []), e])
    }
  }
  return byProduct
}

/** Every installed program the advisory's affected lines make vulnerable. */
export function advisoryHits(lines: string[], installed: Installed[], k: ProductKnowledge = PRODUCT_KNOWLEDGE, headline?: string): AdvisoryHit[] {
  const byProduct = entriesByProduct(lines, k, headline)
  const out: AdvisoryHit[] = []
  for (const sw of installed) {
    if (!sw.version) continue
    const id = installedProductOf(sw.name, k)
    const entries = id ? byProduct.get(id) : undefined
    if (!id || !entries) continue
    const r = isAffected(sw.version, entries)
    if (!r?.affected) continue
    const line = entries.find((e) => (e.fixed ?? e.upTo) === r.bound)?.line ?? entries[0]!.line
    out.push({ assetId: sw.assetId, productId: id, installedName: sw.name, installedVersion: sw.version, bound: r.bound, kind: r.kind, line })
  }
  return out
}

/** An advisory that can flag no device: no CVE IDs and no affected line naming a known product with a version bound. */
export function isUnmatchable(cveCount: number, lines: string[], k: ProductKnowledge = PRODUCT_KNOWLEDGE, headline?: string): boolean {
  if (cveCount > 0) return false
  return entriesByProduct(lines, k, headline).size === 0
}

// ── the alert ──
export interface R12Want { assetId: string; value: string; severity: string; details: Record<string, unknown> }
export interface R12Have { eventId: string; assetId: string; value: string; status: string; severity: string; details: Record<string, unknown> }

const sameJson = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)

/**
 * What to write: a new match is a new alert; an open one is refreshed when it changed; a resolved one reopens (the
 * device went back to a vulnerable version, or a new advisory names it again); one a person closed as a false positive
 * or accepted risk stays closed; an open alert whose match is gone (upgraded, uninstalled) is resolved.
 */
export function planR12(want: R12Want[], have: R12Have[]): { create: R12Want[]; refresh: { eventId: string; want: R12Want; reopen: boolean }[]; resolve: string[] } {
  const key = (assetId: string, value: string) => `${assetId}\u0000${value}`
  const wanted = new Map(want.map((w) => [key(w.assetId, w.value), w]))
  const seen = new Set<string>()
  const out = { create: [] as R12Want[], refresh: [] as { eventId: string; want: R12Want; reopen: boolean }[], resolve: [] as string[] }
  for (const h of have) {
    const k = key(h.assetId, h.value)
    const w = wanted.get(k)
    if (seen.has(k)) continue                                  // a second row for one key: the first (newest open) decides
    seen.add(k)
    if (!w) { if (h.status === 'open' || h.status === 'in_progress') out.resolve.push(h.eventId); continue }
    if (h.status === 'resolved') out.refresh.push({ eventId: h.eventId, want: w, reopen: true })
    else if ((h.status === 'open' || h.status === 'in_progress') && (h.severity !== w.severity || !sameJson({ ...h.details, ...w.details }, h.details))) {
      out.refresh.push({ eventId: h.eventId, want: w, reopen: false })
    }
  }
  for (const [k, w] of wanted) if (!seen.has(k)) out.create.push(w)
  return out
}

/** The alert's severity: the advisory's threat level, at least high when it says the flaw is exploited. */
export const r12Severity = (threatLevel: string | null, exploited: boolean) =>
  exploited ? 'high' : threatLevel === 'high' ? 'high' : threatLevel === 'low' ? 'low' : 'medium'

export const R12_RULE = 'R12'
/** One alert per (asset, advisory, product): the alert's key value. */
export const r12Value = (advisoryId: string, productId: string) => `${advisoryId}:${productId}`

/**
 * The hits as alerts: one per (asset, advisory, product), every installed copy of that product inside (JOJOCHAW has
 * JDK 17.0.8 and 21.0.1 under one JDK advisory: one alert naming both, as one package alert names its versions).
 */
export function groupHits(hits: AdvisoryHit[]): AdvisoryHit[][] {
  const by = new Map<string, AdvisoryHit[]>()
  for (const h of hits) {
    const k = `${h.assetId}\u0000${h.productId}`
    by.set(k, [...(by.get(k) ?? []), h])
  }
  return [...by.values()].map((g) => [...g].sort((a, b) => compareVersions(a.installedVersion, b.installedVersion)))
}

/** An open SBOM package alert, as packageCovering needs it. */
export interface PackageAlertRef { eventId: string; assetId: string; name: string; version: string }
/** An advisory carried by a package alert (events.details.advisories): what the alert and the MyCERT counts show. */
export interface CarriedAdvisory {
  id: string; external_id: string; title: string; exploited: boolean; url: string | null
  fixed_version?: string; last_affected_version?: string
}

/** A version for comparing an installed program with an SBOM package: its dotted numbers, trailing zeros dropped
 *  ("150.0" and "150" agree, "17.0.8.0" and "17.0.8" agree, "1.8.0_503" stays "1.8"). */
export function sameVersionKey(v: string): string {
  const parts = (/^\d+(?:\.\d+)*/.exec(v.trim())?.[0] ?? '').split('.').filter(Boolean)
  while (parts.length > 1 && Number(parts[parts.length - 1]) === 0) parts.pop()
  return parts.map((p) => String(Number(p))).join('.')
}

/**
 * The open package alerts that already report this R12 hit's program: the same device, a package the SBOM names this
 * product (ProductEntry.sbom), and the same version as EVERY installed copy in the hit (Firefox 150.0 from the inventory
 * and the firefox 150.0 binary the SBOM found are one program; JDK 17.0.8 is not the jdk 1.8.0 package). Empty when
 * any copy is not covered: the R12 alert then stays, so nothing an advisory names goes unreported.
 */
export function packageCovering(details: Record<string, unknown>, assetId: string, pkgs: PackageAlertRef[],
                                k: ProductKnowledge = PRODUCT_KNOWLEDGE): string[] {
  const names = k[String(details.product ?? '')]?.sbom ?? []
  if (!names.length) return []
  const mine = pkgs.filter((p) => p.assetId === assetId && names.includes(p.name.toLowerCase()) && sameVersionKey(p.version))
  const copies = Array.isArray(details.installed) ? details.installed as { version?: unknown }[] : []
  if (!copies.length || !mine.length) return []
  const found = new Set<string>()
  for (const c of copies) {
    const want = sameVersionKey(String(c.version ?? ''))
    const hit = want ? mine.filter((p) => sameVersionKey(p.version) === want) : []
    if (!hit.length) return []
    for (const p of hit) found.add(p.eventId)
  }
  return [...found]
}

/** What a package alert carries for one advisory, from the R12 details it replaces. */
export function carriedAdvisory(details: Record<string, unknown>, externalId: string): CarriedAdvisory {
  const ids = Array.isArray(details.ti_event_ids) ? details.ti_event_ids as string[] : []
  const titles = Array.isArray(details.ti_event_titles) ? details.ti_event_titles as string[] : []
  return {
    id: String(ids[0] ?? ''), external_id: externalId, title: String(titles[0] ?? externalId),
    exploited: details.exploited === true, url: (details.advisory_url as string | null) ?? null,
    ...(details.fixed_version ? { fixed_version: String(details.fixed_version) } : {}),
    ...(details.last_affected_version ? { last_affected_version: String(details.last_affected_version) } : {}),
  }
}

/** The advisories a stored package alert carries (kept across rescans, as the offline AI verdict is). */
export const storedAdvisories = (details: Record<string, unknown>): CarriedAdvisory[] | null =>
  Array.isArray(details.advisories) && details.advisories.length ? details.advisories as CarriedAdvisory[] : null

export function r12Details(hits: AdvisoryHit[], ev: { id: string; externalId: string; title: string; exploited: boolean; url: string | null }): Record<string, unknown> {
  const h = hits[0]!                                         // the oldest installed copy
  return {
    installed: hits.map((x) => ({ name: x.installedName, version: x.installedVersion, ...(x.kind === 'fixed' ? { fixed_version: x.bound } : { last_affected_version: x.bound }) })),
    // a watchlist hit (exposure, not compromise: lib/alertSignals.ts), kept by services/advisoryProducts.ts, not by R6
    match_kind: 'watchlist', rule: R12_RULE, indicator_type: 'advisory_product', indicator_value: r12Value(ev.externalId, h.productId),
    matched_on: 'software', observed: hits.map((x) => `${x.installedName} ${x.installedVersion}`).join(', ').slice(0, 300),
    product: h.productId, installed_name: h.installedName, installed_version: h.installedVersion,
    ...(h.kind === 'fixed' ? { fixed_version: h.bound } : { last_affected_version: h.bound }),
    advisory_line: h.line.slice(0, 300), exploited: ev.exploited, advisory_url: ev.url,
    sources: ['MyCERT'], ti_event_titles: [ev.title], ti_event_ids: [ev.id],
  }
}
