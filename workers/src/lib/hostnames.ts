/**
 * Which hostname an asset keeps when a scan reports one.
 *
 * Stored names are fill-only, so a name typed by an analyst is never overwritten by
 * a scan. That also froze default names: an Oppo phone that announced itself over
 * mDNS as "Android" kept that name even after its DHCP request said "OPPO-A31". A
 * generic name (a platform default nobody chose) is now replaced by the first
 * specific name a scan reports; a specific name is still never replaced.
 *
 * Learning the real name is classification, not drift: the caller moves an
 * automatic baseline that still holds the generic name, so no "hostname changed"
 * alert is raised for it.
 */

// The ONE list of platform default names (lib/identityEvidence.ts): the scans' name choice, duplicate
// review and the identity resolver's host key (lib/identity.ts sanitizeHostKey) all use it.
const GENERIC_NAME_PATTERNS: RegExp[] = [
  /^android(-\d{1,2})?$/,                                           // Android's mDNS default; -2 after a name clash
  /^android-[0-9a-f]{6,}$/,                                           // android-83f59958ba7e18a1
  /^android_[0-9a-z]{6,}$/,                                           // Android_8F3A2C1D (newer Android's DHCP default)
  /^localhost(\.localdomain)?$/,
  /^(iphone|ipad|macbook(-pro|-air)?)(-\d{1,2})?$/,               // Apple defaults; -2 after a name clash
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,   // UUID-style
]

/** True for a platform default that says nothing about which device it is. */
export function isGenericHostname(name: string | null | undefined): boolean {
  if (typeof name !== 'string') return false
  const v = name.trim().toLowerCase().replace(/\.local$/, '')
  return v !== '' && GENERIC_NAME_PATTERNS.some(re => re.test(v))
}

/**
 * Severity of a "new device" alert. Internet-facing: high. A private (randomised) MAC
 * with no name, or only a platform default, is almost always a visitor's or employee's
 * phone, and on a busy network those alerts drown the rest: low. Everything else: medium.
 */
export function newDeviceSeverity(h: { internetFacing: boolean; mac: string | null | undefined; hostname: string | null | undefined }): 'high' | 'medium' | 'low' {
  if (h.internetFacing) return 'high'
  const hex = (h.mac ?? '').replace(/[^0-9a-fA-F]/g, '')
  const privateMac = hex.length === 12 && (parseInt(hex.slice(0, 2), 16) & 0x02) !== 0
  const named = !!h.hostname?.trim() && !isGenericHostname(h.hostname)
  return privateMac && !named ? 'low' : 'medium'
}

/** The hostname to store: fill-only, except that a generic stored name gives way to a
 *  specific one from the scan. */
export function pickHostname(stored: string | null | undefined, incoming: string | null | undefined): string | null {
  const have = stored?.trim() ? stored : null
  const got = incoming?.trim() ? incoming : null
  if (!have) return got
  if (got && isGenericHostname(have) && !isGenericHostname(got)) return got
  return have
}
