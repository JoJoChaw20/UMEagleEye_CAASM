// "Seen by" grouped for display: ONE entry per kind of source (agent, network scan, listening, router and
// switch reading, added by hand), and one per connected tool or spreadsheet by its name. The backend keeps a
// row per agent and per tool record (asset_sources: kind + ref), so a device scanned by two agents has two
// "Network scan" rows; shown one badge per row, a busy device filled the column with repeats. Each group
// keeps who saw it (names) and the newest time, for its tooltip.

// The order badges appear in: our own sensors first, then what the organisation listed
export const SEEN_ORDER = ['agent', 'active_scan', 'passive', 'network_agent', 'manual', 'integration', 'spreadsheet']

/**
 * @param {Array<{kind: string, ref?: string, name?: string|null, lastSeen?: string|null}>} seenBy
 * @returns {Array<{key: string, kind: string, names: string[], count: number, lastSeen: string|null}>}
 */
export function groupSeenBy(seenBy) {
  const groups = new Map()
  for (const s of seenBy ?? []) {
    if (!s?.kind) continue
    // a connected tool or a spreadsheet is its own source; each sensor kind is one
    const listed = s.kind === 'integration' || s.kind === 'spreadsheet'
    const key = listed ? `${s.kind}|${s.name ?? s.ref ?? ''}` : s.kind
    const g = groups.get(key) ?? { key, kind: s.kind, names: [], count: 0, lastSeen: null }
    g.count += 1
    if (s.name && !g.names.includes(s.name)) g.names.push(s.name)
    if (s.lastSeen && (!g.lastSeen || new Date(s.lastSeen) > new Date(g.lastSeen))) g.lastSeen = s.lastSeen
    groups.set(key, g)
  }
  const rank = (k) => { const i = SEEN_ORDER.indexOf(k); return i < 0 ? SEEN_ORDER.length : i }
  return [...groups.values()].sort((a, b) => rank(a.kind) - rank(b.kind) || a.key.localeCompare(b.key))
}
