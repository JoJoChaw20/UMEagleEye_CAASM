// Shared display metadata and helpers for the Inventory page and Asset detail page.

export const DEVICE_TYPE_META = {
  server:      { icon: '🖥️', label: 'Server' },
  workstation: { icon: '💻', label: 'Workstation' },
  network:     { icon: '🌐', label: 'Network' },
  iot:         { icon: '📡', label: 'IoT' },
  mobile:      { icon: '📱', label: 'Mobile' },
  unknown:     { icon: '❓', label: 'Unknown' },
}

// "Seen by" (asset_sources): our sensors see the device; the rest list it. Same kinds as
// workers/src/lib/assetSources.ts.
export const SEEN_BY_META = {
  agent:         { label: 'Agent',              sensor: true,  cls: 'bg-eagle-500/15 text-eagle-400 border-eagle-500/30' },
  active_scan:   { label: 'Network scan',       sensor: true,  cls: 'bg-blue-500/15 text-blue-400 border-blue-500/30' },
  passive:       { label: 'Listening',          sensor: true,  cls: 'bg-dark-600/40 text-dark-300 border-dark-500/30' },
  network_agent: { label: 'Router and switch reading', sensor: true, cls: 'bg-dark-600/40 text-dark-300 border-dark-500/30' },
  integration:   { label: 'Connected tool',     sensor: false, cls: 'bg-amber-500/10 text-amber-300 border-amber-500/30' },
  spreadsheet:   { label: 'Spreadsheet',        sensor: false, cls: 'bg-amber-500/10 text-amber-300 border-amber-500/30' },
  manual:        { label: 'Added by hand',      sensor: false, cls: 'bg-dark-600/40 text-dark-300 border-dark-500/30' },
}

// Where the asset is in its life (assets.lifecycle). Retired, lost and disposed leave the counts.
export const LIFECYCLE_META = {
  in_use:    { label: 'In use',    inService: true },
  in_stock:  { label: 'In stock',  inService: true },
  in_repair: { label: 'In repair', inService: true },
  retired:   { label: 'Retired',   inService: false },
  lost:      { label: 'Lost or stolen', inService: false },
  disposed:  { label: 'Disposed',  inService: false },
}

// Which source set a field (assets.field_origin), in words
export const ORIGIN_LABEL = {
  manual: 'set by hand', agent: 'from the agent', integration: 'from a connected tool', spreadsheet: 'from the spreadsheet', scan: 'from a scan',
}

export const SCOPES = {
  mine:       { label: 'My Assets',  inMyAssets: 'true' },
  discovered: { label: 'Discovered', inMyAssets: 'false' },
}

export const assetName = (a) => a?.hostname || a?.ipAddress || a?.ip_address || 'Unnamed asset'

// Index duplicate groups (GET /assets/duplicates) by asset id: each asset maps to
// the OTHER members of its group plus the group's reasons and confidence. The same
// evidence rules drive Duplicates/merge, so a "match" here is exactly what the
// Duplicates panel would show.
export function buildMatchIndex(groups) {
  const index = new Map()
  for (const g of groups || []) {
    for (const a of g.assets) {
      index.set(a.assetId, {
        groupId: g.groupId,
        confidence: g.confidence,
        reasons: g.reasons,
        others: g.assets.filter((o) => o.assetId !== a.assetId),
      })
    }
  }
  return index
}
