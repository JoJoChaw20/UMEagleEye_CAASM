// A live lookup of ONE resource in a connected tool (the chatbot asks "is web-01 in Azure now?").
// The value goes into a KQL where clause, an EC2 filter or a Snipe-IT URL, so it is checked here first
// against a strict allowlist: letters, digits and . _ : - only, at most 64 characters. Nothing that can
// close a quote, start a new KQL statement or add a URL parameter gets through.

export type LiveQuery = { kind: 'ip' | 'id' | 'name'; value: string }

const ALLOWED = /^[A-Za-z0-9._:-]{1,64}$/
const OCTET = '(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)'
const IPV4 = new RegExp(`^${OCTET}(\\.${OCTET}){3}$`)
const EC2_ID = /^i-[0-9a-f]{8,17}$/
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** The trimmed value and what it looks like (IPv4 → ip; an EC2 instance id or a UUID → id; else name),
 *  or null when it holds any character outside the allowlist. */
export function liveQueryOf(raw: string): LiveQuery | null {
  const value = String(raw ?? '').trim()
  if (!ALLOWED.test(value)) return null
  if (IPV4.test(value)) return { kind: 'ip', value }
  if (EC2_ID.test(value) || UUID.test(value)) return { kind: 'id', value }
  return { kind: 'name', value }
}

/** The AWS regions a lookup reads (at most `max`): the hint first when it is one of the stored regions,
 *  then the stored order, without duplicates. The rest are returned as unchecked. */
export function regionOrder(regions: string[], hint: string | null, max = 4): { read: string[]; unchecked: string[] } {
  const all = [...new Set(regions)]
  const ordered = hint && all.includes(hint) ? [hint, ...all.filter((r) => r !== hint)] : all
  return { read: ordered.slice(0, max), unchecked: ordered.slice(max) }
}
