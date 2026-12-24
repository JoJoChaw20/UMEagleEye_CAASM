/**
 * licenceClass.ts - PURE. Sorts a package's licences (dependencies.licenses: SPDX ids, SPDX expressions, or the
 * names Syft writes) into strong copyleft (GPL, AGPL), weak copyleft (LGPL, MPL, EPL, CDDL), unknown (none, or
 * only NOASSERTION / NONE) or other. For the chat's licences section; it states no legal obligation itself.
 */
export type LicenceClass = 'copyleft_strong' | 'copyleft_weak' | 'unknown' | 'other'

type Json = Record<string, unknown>

/** The licence names of one stored or CycloneDX licence list: strings kept, `license.id`, `license.name` or
 *  `expression` read from objects, anything else dropped. Not an array: none. */
export function licenceNames(raw: unknown): string[] {
  if (!Array.isArray(raw)) return []
  return raw.map((e) => {
    if (typeof e === 'string') return e.trim()
    if (!e || typeof e !== 'object') return ''
    const lic = ((e as Json).license ?? {}) as Json
    return String(lic.id ?? lic.name ?? (e as Json).expression ?? '').trim()
  }).filter(Boolean)
}

const NO_ASSERTION = /^(?:NOASSERTION|NONE|UNKNOWN)$/i
// GPL and AGPL, not LGPL ("GPL" not after an L; the long name not after "Lesser" or "Library")
const STRONG = /(?:^|[^L])GPL\b|(?:^|[^L])GPL-|(?<!(?:Lesser|Library)\s)General Public Licen[cs]e|Affero/i
const WEAK = /\bLGPL|Lesser General Public|Library General Public|\bMPL\b|MPL-|Mozilla Public|\bEPL\b|EPL-|Eclipse Public|\bCDDL|Common Development and Distribution/i

/** The class of a package from all its licence names: the strongest wins (strong, then weak, then other). */
export function licenceClass(names: string[]): LicenceClass {
  const real = names.filter((n) => n && !NO_ASSERTION.test(n.trim()))
  if (real.length === 0) return 'unknown'
  if (real.some((n) => STRONG.test(n))) return 'copyleft_strong'
  if (real.some((n) => WEAK.test(n))) return 'copyleft_weak'
  return 'other'
}
