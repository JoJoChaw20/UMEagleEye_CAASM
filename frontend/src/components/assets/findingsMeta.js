// Coverage findings (backend lib/coverageFindings.ts, GET /assets/findings): one label and one definition
// each, used by the Inventory bar and the dashboard card. scope: the Inventory tab the list opens in (the
// finding's own SQL holds the My Assets part); network opens the Network page instead of a list of assets.
export const FINDING_META = {
  retired_active:  { label: 'Retired but active', definition: 'Marked retired, lost or disposed (here or in a register), yet seen on the network in the last 7 days', tone: 'text-red-400', scope: 'any' },
  not_seen:        { label: 'Not seen for 30 days', definition: 'In My Assets and in use, but no agent, scan or listening saw it in 30 days', tone: 'text-amber-400', scope: 'mine' },
  no_agent:        { label: 'No agent', definition: 'Computers and servers in My Assets without the EagleEye agent: their settings and software are not checked', tone: 'text-amber-400', scope: 'mine' },
  not_in_register: { label: 'Not in any register', definition: 'Computers, servers and phones UMEagleEye sees that no connected register or spreadsheet lists (possible shadow IT)', tone: 'text-amber-400', scope: 'any' },
  no_owner:        { label: 'No owner', definition: 'In My Assets with nobody named as owner, so its alerts reach no one', tone: 'text-amber-400', scope: 'mine' },
  waiting:         { label: 'Waiting in Discovered', definition: 'Found more than 7 days ago, still seen, not yet added to My Assets', tone: 'text-dark-200', scope: 'discovered' },
  unidentified:    { label: 'Unidentified', definition: 'Seen in the last 30 days, device type still unknown', tone: 'text-dark-200', scope: 'any' },
  network:         { label: 'Network not covered', definition: 'A network with your assets where no agent listens or scans now, or with no full scan in 90 days', tone: 'text-amber-400' },
}
export const FINDING_KEYS = Object.keys(FINDING_META)
export const isAssetFinding = (k) => !!FINDING_META[k]?.scope

/** Where a finding's count opens: an Inventory list in its tab, or the Network page for the networks. */
export function findingHref(key, tenantId) {
  if (key === 'network') return tenantId ? `/network-map?tenant_id=${encodeURIComponent(tenantId)}` : '/network-map'
  const p = new URLSearchParams({ scope: FINDING_META[key].scope, finding: key })
  if (tenantId) p.set('tenant_id', tenantId)
  return `/inventory?${p}`
}

// The networks' reasons, in words
export const NETWORK_GAP = { no_sensor: 'no agent there now', no_full_scan: 'no full scan in 90 days' }
