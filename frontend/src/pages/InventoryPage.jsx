import { useState, useEffect, useCallback, useMemo, useRef, Fragment } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import {
  Server, Plus, Upload, Filter, X, Pencil,
  Bookmark, MinusCircle, CheckCircle, Trash2, Link2, Layers, ChevronDown, Archive, ArchiveRestore, Sparkles,
} from 'lucide-react'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import TenantSelector from '../components/common/TenantSelector'
import CriticalityBadge from '../components/common/CriticalityBadge'
import { AddressCellInfo, AddressTimelineRow } from '../components/common/AssetAddressInfo'
import { AddAssetModal, BulkEditModal, EditAssetModal, ImportModal } from '../components/assets/AssetModals'
import { FINDING_KEYS, FINDING_META, findingHref } from '../components/assets/findingsMeta'
import { SetDriftBaselineModal } from '../components/assets/DriftSection'
import { DEVICE_TYPE_META, LIFECYCLE_META, SEEN_BY_META, SCOPES, assetName, buildMatchIndex } from '../components/assets/assetMeta'
import AdoptMatchModal from '../components/assets/AdoptMatchModal'
import DeviceTypePicker from '../components/assets/DeviceTypePicker'
import DuplicatesPanel from '../components/common/DuplicatesPanel'
import { RISKY_PORTS } from '../components/common/alertMeta'
import { formatSeen } from '../utils/time'
import { groupSeenBy } from '../utils/seenBy'
import { isLocallyAdministeredMac } from '../utils/mac'
import { Spinner, Tabs, Toast, useToast } from '../components/common/PageParts'
import { ClearFilters, FilterBar, FilterChip, ListPager, ListTotal, pageWithin } from '../components/common/ListParts'
import { SearchBox } from '../components/threatintel/tiParts'
import ListedOnly, { toolMeta } from '../components/assets/ListedOnly'

const PAGE_SIZE = 25

// An older link's cross-check with connected tools (?source_check=, backend services/sourceChecks.ts)
const LEGACY_CHECK_LABELS = {
  confirmed: 'Listed by a connected tool', not_in_register: 'Not in any register', retired_active: 'Retired but active',
  no_agent: 'Listed in use, no agent', not_seen: 'Listed in use, not seen 30 days',
}

// Exact filters that other pages link to (dashboard panels, alert drawer). A link
// with no `scope` searches both scopes, so its count matches the card it came from.
// finding: a coverage finding (findingsMeta.js); its link names the tab it lives in.
const LINK_FILTER_KEYS = ['asset_id', 'gap', 'finding', 'source_check', 'port', 'internet_facing', 'device_type', 'personal_data']
const GAP_LABELS = {
  new_7d:       'New devices this week',
  unidentified: 'Unidentified devices (no type, vendor or hostname)',
  stale:        'Not seen by a scan in 7 days',
  no_sbom:      'Servers & PCs without an SBOM',
  no_agent:     'Servers & PCs without the EagleEye agent',
  owner:        'Assets without an owner',
  no_snmp:      'Network devices without SNMP management',
  posture_issues: 'Security settings below standard',
  settings_issues: 'Security settings below standard (computers below the baseline target, phones failing a check)',
}

// A search link (the header's "View all") asks for scope=any with q: it searches both
// scopes, like the header dropdown did. The term itself stays in the search box.
const isSearchLink = (sp) => sp.get('scope') === 'any' && !!sp.get('q')

function readLinkFilter(sp) {
  const params = {}
  for (const k of LINK_FILTER_KEYS) { const v = sp.get(k); if (v) params[k] = v }
  if (!Object.keys(params).length && !isSearchLink(sp)) return null
  const parts = []
  if (isSearchLink(sp)) parts.push('Search results')
  if (params.asset_id) parts.push(sp.get('label') ? `Asset ${sp.get('label')}` : 'One asset')
  if (params.gap) parts.push(GAP_LABELS[params.gap] ?? params.gap)
  if (params.finding) parts.push(FINDING_META[params.finding]?.label ?? params.finding)
  if (params.source_check) parts.push(LEGACY_CHECK_LABELS[params.source_check] ?? params.source_check)
  if (params.port) parts.push(`${RISKY_PORTS[params.port] ? `${RISKY_PORTS[params.port]} ` : ''}port ${params.port} open`)
  if (params.internet_facing) parts.push('Internet-facing')
  if (params.device_type) parts.push(`Type: ${DEVICE_TYPE_META[params.device_type]?.label ?? params.device_type}`)
  // PDPA (Frameworks page): assets a person marked as holding personal data
  if (params.personal_data) parts.push(params.personal_data === 'sensitive' ? 'Holds sensitive personal data' : 'Holds personal data')
  return { params, label: parts.join(' · ') }
}

// "Seen by" from the URL; an older link's ?source= (the last observation method) maps onto it
const LEGACY_SOURCE = { agent: 'agent', scan_active: 'active_scan', scan_passive: 'passive', scan_network: 'network_agent', manual: 'manual' }
function readSeenBy(sp) {
  const v = sp.get('seen_by') ?? LEGACY_SOURCE[sp.get('source')] ?? ''
  return SEEN_BY_META[v] ? v : ''
}

function readScope(sp) {
  const s = sp.get('scope')
  if (s === 'mine' || s === 'discovered' || s === 'any' || s === 'listed') return s
  // Both scopes only through a link: a dashboard panel, the alert drawer or a search.
  // (A finding's link names its tab; an older check link has none: its count is across both.)
  return readLinkFilter(sp) ? 'any' : 'mine'
}

// A small menu button (header "Add asset" and "⋯"). items: [{ label, icon, onClick, hint? }]
function MenuButton({ label, icon: Icon, items, primary = false, title }) {
  const [open, setOpen] = useState(false)
  const ref = useRef(null)
  useEffect(() => {
    if (!open) return undefined
    const close = (e) => { if (!ref.current?.contains(e.target)) setOpen(false) }
    const esc = (e) => { if (e.key === 'Escape') setOpen(false) }
    window.addEventListener('mousedown', close)
    window.addEventListener('keydown', esc)
    return () => { window.removeEventListener('mousedown', close); window.removeEventListener('keydown', esc) }
  }, [open])
  return (
    <div className="relative" ref={ref}>
      <button onClick={() => setOpen((v) => !v)} aria-haspopup="menu" aria-expanded={open} title={title}
        className={`${primary ? 'btn-primary' : 'btn-secondary'} flex items-center gap-2 text-sm`}>
        {Icon && <Icon className="w-4 h-4" />}
        {label}
        {label && <ChevronDown className="w-3.5 h-3.5 opacity-70" />}
      </button>
      {open && (
        <div role="menu" className="absolute right-0 z-30 mt-1 w-56 rounded-lg border border-dark-700 bg-dark-850 shadow-float py-1">
          {items.map((it) => (
            <button key={it.label} role="menuitem" onClick={() => { setOpen(false); it.onClick() }} disabled={it.disabled}
              className="w-full text-left px-3 py-2 text-sm flex items-start gap-2 text-dark-200 hover:bg-dark-700/50 disabled:opacity-40">
              <it.icon className="w-4 h-4 mt-0.5 shrink-0" />
              <span>{it.label}{it.hint && <span className="block text-xs text-dark-500">{it.hint}</span>}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

// ── Main page ─────────────────────────────────────────────────────
export default function InventoryPage() {
  const { can } = useAuth()
  const navigate = useNavigate()
  const canEditAsset = can('asset.edit')
  const canRemoveAsset = can('asset.delete')
  const canCreate = can('asset.create')
  const canImport = can('asset.import')

  const [searchParams, setSearchParams] = useSearchParams()
  const [scope, setScope] = useState(() => readScope(searchParams))
  // "All known" is a tab only once a link or a search opened the combined view, so the
  // way back to it stays after switching tabs; normally the page has the two lists.
  const [showAllTab, setShowAllTab] = useState(() => readScope(searchParams) === 'any')
  const [linkFilter, setLinkFilter] = useState(() => readLinkFilter(searchParams))
  const [search, setSearch] = useState(() => searchParams.get('q') ?? '')
  const [deviceTypeFilter, setDeviceTypeFilter] = useState(() => searchParams.get('device_type') ?? '')
  const [sourceFilter, setSourceFilter] = useState(() => readSeenBy(searchParams))
  // '' = in service (the default: retired, lost and disposed hidden), 'out_of_service', 'all' or one lifecycle
  const [lifecycleFilter, setLifecycleFilter] = useState(() => searchParams.get('lifecycle') ?? '')
  const [tenantFilter, setTenantFilter] = useState(() => searchParams.get('tenant_id') ?? '')
  const [page, setPage] = useState(1)

  const [assets, setAssets] = useState([])
  const [total, setTotal] = useState(0)
  // Chip counts from the list query (counts=1): per type without the type filter, per check without the check
  const [counts, setCounts] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const { toast, show: showToast } = useToast()
  const setNotice = useCallback((n) => { if (n?.text) showToast(n.text, 'success') }, [showToast])
  const [scopeCounts, setScopeCounts] = useState({ mine: null, discovered: null })
  const [dupGroups, setDupGroups] = useState([])
  // What connected tools say (GET /sources/summary): null until loaded; no integrations = nothing shown
  const [sourceSummary, setSourceSummary] = useState(null)
  const hasTools = (sourceSummary?.integrations ?? 0) > 0
  // Coverage findings (GET /assets/findings): the bar above the list, the same counts as the dashboard
  const [findings, setFindings] = useState(null)
  // Rows ticked for bulk edit (this page's assets, by id)
  const [selected, setSelected] = useState(() => new Map())
  const [showBulk, setShowBulk] = useState(false)
  const [baselineAsset, setBaselineAsset] = useState(null)   // Set drift baseline dialog

  const [expandedId, setExpandedId] = useState(null)
  const [showAdd, setShowAdd] = useState(false)
  // ?import=1 (the Integrations page's "Upload a new version") opens the asset list import
  const [showImport, setShowImport] = useState(() => searchParams.get('import') === '1')
  const [editingAsset, setEditingAsset] = useState(null)
  const [adoptTarget, setAdoptTarget] = useState(null)   // { asset, matches, reasons }
  const [showDuplicates, setShowDuplicates] = useState(false)

  // Follow in-app links that change the query while this page is open.
  useEffect(() => {
    const next = readLinkFilter(searchParams)
    setLinkFilter((prev) => (JSON.stringify(prev) === JSON.stringify(next) ? prev : next))
    setScope(readScope(searchParams))
    if (readScope(searchParams) === 'any') setShowAllTab(true)
    setSearch(searchParams.get('q') ?? '')
    setDeviceTypeFilter(searchParams.get('device_type') ?? '')
    setSourceFilter(readSeenBy(searchParams))
    setLifecycleFilter(searchParams.get('lifecycle') ?? '')
    setTenantFilter(searchParams.get('tenant_id') ?? '')
    setPage(1)
  }, [searchParams])

  const changeScope = (next) => {
    // Switching scope drops link filters but keeps the search term.
    const params = new URLSearchParams()
    if (next !== 'mine') params.set('scope', next)
    if (search) params.set('q', search)
    if (tenantFilter) params.set('tenant_id', tenantFilter)
    setSearchParams(params, { replace: true })
  }

  // A device type that came in with a link lives in the URL (it is part of the link
  // filter); change it there so the banner and the list stay in step.
  const changeDeviceType = (value) => {
    if (linkFilter?.params.device_type) {
      const next = new URLSearchParams(searchParams)
      if (value) next.set('device_type', value)
      else next.delete('device_type')
      setSearchParams(next, { replace: true })
      return
    }
    setDeviceTypeFilter(value)
    setPage(1)
  }

  const clearLinkFilter = () => {
    const next = new URLSearchParams()
    if (scope === 'discovered' || scope === 'any') next.set('scope', scope)
    if (tenantFilter) next.set('tenant_id', tenantFilter)
    setSearchParams(next, { replace: true })
  }

  // A finding in the bar: its list, in the tab it lives in (a second press clears it); a network opens the Network page
  const activeFinding = linkFilter?.params.finding ?? ''
  const openFinding = (key) => {
    if (key === 'network') { navigate(findingHref(key, tenantFilter)); return }
    if (activeFinding === key) { clearLinkFilter(); return }
    const next = new URLSearchParams(findingHref(key).split('?')[1])
    if (tenantFilter) next.set('tenant_id', tenantFilter)
    setSearchParams(next, { replace: true })
  }

  // A new page or filter starts with nothing ticked
  useEffect(() => { setSelected(new Map()) }, [page, scope, search, deviceTypeFilter, sourceFilter, lifecycleFilter, tenantFilter, linkFilter])
  const toggleSelected = (a) => setSelected((cur) => {
    const next = new Map(cur)
    if (next.has(a.assetId)) next.delete(a.assetId); else next.set(a.assetId, a)
    return next
  })
  const allOnPage = assets.length > 0 && assets.every((a) => selected.has(a.assetId))
  const togglePage = () => setSelected(allOnPage ? new Map() : new Map(assets.map((a) => [a.assetId, a])))

  const loadAssets = useCallback(async () => {
    if (scope === 'listed') { setLoading(false); return }
    setLoading(true)
    setError(null)
    try {
      const params = { page, limit: PAGE_SIZE, counts: '1' }
      if (scope !== 'any') params.in_my_assets = SCOPES[scope].inMyAssets
      if (search) params.search = search
      if (deviceTypeFilter) params.device_type = deviceTypeFilter
      if (sourceFilter) params.seen_by = sourceFilter
      if (lifecycleFilter) params.lifecycle = lifecycleFilter
      if (tenantFilter) params.tenant_id = tenantFilter
      Object.assign(params, linkFilter?.params)
      const res = await client.get('/assets', { params })
      setAssets(res.data.items || [])
      setTotal(res.data.total || 0)
      setCounts(res.data.counts ?? null)
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to load assets')
    } finally {
      setLoading(false)
    }
  }, [page, scope, search, deviceTypeFilter, sourceFilter, lifecycleFilter, tenantFilter, linkFilter])

  // Unfiltered totals for the scope tabs (limit=1: only the count is used).
  const loadScopeCounts = useCallback(async () => {
    const base = { page: 1, limit: 1, ...(tenantFilter ? { tenant_id: tenantFilter } : {}) }
    try {
      const [mine, disc, archived] = await Promise.all([
        client.get('/assets', { params: { ...base, in_my_assets: 'true' } }),
        client.get('/assets', { params: { ...base, in_my_assets: 'false' } }),
        client.get('/assets', { params: { ...base, in_my_assets: 'false', lifecycle: 'archived' } }),
      ])
      setScopeCounts({ mine: mine.data.total ?? 0, discovered: disc.data.total ?? 0, archived: archived.data.total ?? 0 })
    } catch { /* counts are cosmetic */ }
    try {
      const s = await client.get('/sources/summary', { params: tenantFilter ? { tenant_id: tenantFilter } : {} })
      setSourceSummary(s.data)
    } catch { setSourceSummary(null) }
    try {
      const f = await client.get('/assets/findings', { params: tenantFilter ? { tenant_id: tenantFilter } : {} })
      setFindings(f.data)
    } catch { setFindings(null) }
  }, [tenantFilter])

  const loadDuplicates = useCallback(async () => {
    try {
      const res = await client.get('/assets/duplicates', { params: tenantFilter ? { tenant_id: tenantFilter } : {} })
      setDupGroups(res.data.groups || [])
    } catch { setDupGroups([]) }
  }, [tenantFilter])

  useEffect(() => { loadAssets() }, [loadAssets])
  useEffect(() => { loadScopeCounts() }, [loadScopeCounts])
  useEffect(() => { loadDuplicates() }, [loadDuplicates])

  const refreshAll = async () => { await Promise.all([loadAssets(), loadScopeCounts(), loadDuplicates()]) }

  const matchIndex = useMemo(() => buildMatchIndex(dupGroups), [dupGroups])
  // Matches that matter for adoption: other group members already in My Assets.
  const myAssetMatches = (assetId) => (matchIndex.get(assetId)?.others || []).filter((o) => o.inMyAssets)

  // ── Actions ──
  const setMembership = async (asset, inMyAssets) => {
    await client.patch(`/assets/${asset.assetId}`, { in_my_assets: inMyAssets })
    setNotice({
      text: inMyAssets ? `${assetName(asset)} added to My Assets.` : `${assetName(asset)} moved to Discovered.`,
    })
    await refreshAll()
  }

  const handleAdopt = async (asset) => {
    const matches = myAssetMatches(asset.assetId)
    if (matches.length > 0) {
      setAdoptTarget({ asset, matches, reasons: matchIndex.get(asset.assetId)?.reasons || [] })
      return
    }
    try { await setMembership(asset, true) } catch (err) { alert(err?.response?.data?.detail || 'Failed to add asset to My Assets') }
  }

  const handleRemove = async (asset) => {
    if (!confirm(
      `Move ${assetName(asset)} to Discovered?\n\n` +
      '• It keeps its history, owner and criticality.\n' +
      '• You can adopt it again at any time.'
    )) return
    try { await setMembership(asset, false) } catch (err) { alert(err?.response?.data?.detail || 'Failed to remove asset from My Assets') }
  }

  // An archived Discovered device (not seen for 30 days) shown again, and kept 30 more days
  const handleRestore = async (asset) => {
    try {
      await client.patch(`/assets/${asset.assetId}`, { restore: true })
      setNotice({ text: `${assetName(asset)} restored to Discovered.` })
      await refreshAll()
    } catch (err) {
      alert(err?.response?.data?.detail || 'Failed to restore the asset')
    }
  }

  const handleDelete = async (asset) => {
    if (!confirm(
      `Delete ${assetName(asset)} permanently?\n\n` +
      'This permanently deletes the asset and its events, SBOMs, dependencies and relationships, and removes it from the Discovery log. This cannot be undone.'
    )) return
    try {
      const res = await client.delete(`/assets/${asset.assetId}`)
      const removed = res.data?.discovery_entries_removed ?? 0
      setNotice({ text: `${assetName(asset)} deleted${removed ? `, with ${removed} Discovery log entr${removed === 1 ? 'y' : 'ies'}` : ''}.` })
      await refreshAll()
    } catch (err) {
      alert(err?.response?.data?.detail || 'Failed to delete asset')
    }
  }

  const handleAddAsset = async (form) => {
    await client.post('/assets', tenantFilter ? { ...form, tenant_id: tenantFilter } : form)
    await refreshAll()
  }

  const handleEditSave = async (patch) => {
    await client.patch(`/assets/${editingAsset.assetId}`, patch)
    await loadAssets()
  }

  // Set drift baseline: a dialog lists what it accepts first (components/assets/DriftSection.jsx)
  const handleBaseline = (asset) => setBaselineAsset(asset)

  const clearFilters = () => {
    setSearch(''); setDeviceTypeFilter(''); setSourceFilter(''); setLifecycleFilter(''); setPage(1)
    if (linkFilter) clearLinkFilter()      // it lives in the URL; the tab is kept
  }

  const handleBulkSaved = async (res, what) => {
    setSelected(new Map())
    setNotice({ text: `${what} set on ${res.updated} ${res.updated === 1 ? 'asset' : 'assets'}.` })
    await refreshAll()
  }

  // Ask the AI to identify the ticked devices now and wait for it (up to ~80 s); its answers are on their
  // Identification cards when this returns
  const [askingAi, setAskingAi] = useState(false)
  const askAi = async () => {
    setAskingAi(true)
    try {
      const { data } = await client.post('/assets/ai-identify', { asset_ids: [...selected.keys()] }, { timeout: 120_000 })
      setSelected(new Map())
      const missed = data.asked - data.answered
      setNotice({ text: `The AI answered for ${data.answered} of ${data.asked} device${data.asked === 1 ? '' : 's'}${data.skipped ? ` (${data.skipped} with no address skipped)` : ''}${missed ? `; ask again for the other ${missed}` : ''}. Its suggestions are on their asset pages, marked AI.` })
      await refreshAll()
    } catch (err) {
      showToast(err?.response?.data?.detail || 'Could not ask the AI', 'error')
    } finally { setAskingAi(false) }
  }

  // ── Derived ──
  const showActions = canEditAsset || canRemoveAsset
  const colCount = (showActions ? 8 : 7) + (canEditAsset ? 1 : 0)
  // the findings worth showing: any with a count, and the one open now
  const findingChips = FINDING_KEYS.filter((k) => (findings?.counts?.[k] ?? 0) > 0 || activeFinding === k)
  const matchedDiscoveredCount = useMemo(() => {
    let n = 0
    for (const g of dupGroups) {
      if (!g.assets.some((a) => a.inMyAssets)) continue
      n += g.assets.filter((a) => !a.inMyAssets).length
    }
    return n
  }, [dupGroups])

  const activeFilterBits = []
  if (deviceTypeFilter) activeFilterBits.push(`type ${DEVICE_TYPE_META[deviceTypeFilter]?.label ?? deviceTypeFilter}`)
  if (sourceFilter) activeFilterBits.push(`seen by ${SEEN_BY_META[sourceFilter]?.label ?? sourceFilter}`)
  if (lifecycleFilter) activeFilterBits.push(LIFECYCLE_META[lifecycleFilter]?.label
    ?? (lifecycleFilter === 'all' ? 'any status' : lifecycleFilter === 'archived' ? 'archived' : 'retired, lost or disposed'))
  const filterSummary = activeFilterBits.join(', ')
  const hasFilters = !!(search || deviceTypeFilter || sourceFilter || lifecycleFilter)

  const subtitle = scope === 'mine' ? 'Assets you manage and track: computers with the agent, what you added, and devices you approved'
    : scope === 'discovered' ? 'Found by scans and listening, not yet added to My Assets. Add the ones that are yours.'
      : scope === 'listed' ? 'Listed by your connected tools, not seen by UMEagleEye'
        : 'Linked results from both My Assets and Discovered'
  const tabs = [
    { id: 'mine', label: SCOPES.mine.label, count: scopeCounts.mine },
    { id: 'discovered', label: SCOPES.discovered.label, count: scopeCounts.discovered },
    ...(showAllTab || scope === 'any' ? [{
      id: 'any', label: 'All known',
      count: scopeCounts.mine != null && scopeCounts.discovered != null ? scopeCounts.mine + scopeCounts.discovered : null,
    }] : []),
    ...(hasTools || scope === 'listed' ? [{ id: 'listed', label: 'Listed only', count: sourceSummary?.listed_only?.total ?? null }] : []),
  ]

  return (
    <div className="space-y-6">
      <Toast toast={toast} />

      {/* Header: the same controls on every tab */}
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div>
          <h1 className="page-title">Asset Inventory</h1>
          <p className="text-dark-400 text-sm mt-1">{subtitle}</p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {/* platform superadmin only; everyone else sees their own tenant */}
          <TenantSelector value={tenantFilter} onChange={(id) => {
            setTenantFilter(id); setPage(1)
            const next = new URLSearchParams(searchParams)
            if (id) next.set('tenant_id', id)
            else next.delete('tenant_id')
            setSearchParams(next, { replace: true })
          }} />
          {can('asset.view') && (
            <button
              onClick={() => setShowDuplicates(true)}
              title="Assets that look like the same device: merge them, or mark them as not duplicates"
              className="btn-secondary flex items-center gap-2 text-sm"
            >
              <Layers className="w-4 h-4 text-accent-cyan" />
              Duplicates{dupGroups.length > 0 && <span className="text-dark-300">({dupGroups.length})</span>}
            </button>
          )}
          {(canCreate || canImport) && (
            <MenuButton primary label="Add asset" icon={Plus} items={[
              canCreate && { label: 'Add manually', icon: Plus, hint: 'Goes to My Assets', onClick: () => setShowAdd(true) },
              canImport && { label: 'Import your asset list', icon: Upload, hint: 'A CSV from Excel; a new version shows what changed', onClick: () => setShowImport(true) },
            ].filter(Boolean)} />
          )}
        </div>
      </div>

      <Tabs label="Inventory views" active={scope} onChange={changeScope} tabs={tabs} />

      {/* Coverage findings: one definition each, the same counts as the dashboard and the reports */}
      {findingChips.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Coverage findings">
          <span className="mr-1 text-xs text-dark-400">Coverage findings</span>
          {findingChips.map((k) => {
            const m = FINDING_META[k]
            const on = activeFinding === k
            const n = findings?.counts?.[k] ?? 0
            return (
              <button key={k} type="button" onClick={() => openFinding(k)} aria-pressed={on} title={m.definition}
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs transition-colors ${on ? 'border-eagle-500/60 bg-eagle-500/15 text-eagle-300' : 'border-dark-700 bg-dark-800/60 text-dark-200 hover:border-dark-500'}`}>
                {m.label}<span className={`font-semibold tabular-nums ${n ? m.tone : 'text-dark-400'}`}>{n}</span>
              </button>
            )
          })}
        </div>
      )}

      {scope === 'listed' ? <ListedOnly tenantId={tenantFilter || undefined} /> : (<>
      {/* One notice at most: the filter a link opened, else the "looks like My Assets" hint */}
      {linkFilter ? (
        <div className="glass-card px-4 py-2.5 flex items-center gap-2 text-sm border-eagle-500/40">
          <Filter className="w-4 h-4 text-eagle-400" />
          <span className="text-dark-400">Showing</span>
          <span className="text-dark-100 font-medium">{linkFilter.label}</span>
          {scope === 'any' && <span className="text-dark-400">in My Assets and Discovered</span>}
          {activeFinding && FINDING_META[activeFinding] && <span className="hidden md:inline text-xs text-dark-400">· {FINDING_META[activeFinding].definition}</span>}
          <button onClick={clearLinkFilter} className="ml-auto inline-flex items-center gap-1 text-xs text-dark-400 hover:text-dark-100">
            <X className="w-3.5 h-3.5" /> Clear
          </button>
        </div>
      ) : scope === 'discovered' && matchedDiscoveredCount > 0 ? (
        <div className="glass-card px-4 py-2.5 flex items-center gap-2 text-sm border-yellow-500/30">
          <Link2 className="w-4 h-4 text-yellow-400" />
          <span className="text-dark-200">
            {matchedDiscoveredCount} discovered {matchedDiscoveredCount === 1 ? 'asset looks' : 'assets look'} like {matchedDiscoveredCount === 1 ? 'one' : 'ones'} already in My Assets.
            Open {matchedDiscoveredCount === 1 ? 'it' : 'one'} to review the match.
          </span>
        </div>
      ) : null}
      {/* Discovered devices not seen for 30 days are archived (backend services/assetArchive.ts) */}
      {scope === 'discovered' && !linkFilter && lifecycleFilter !== 'archived' && (scopeCounts.archived ?? 0) > 0 && (
        <p className="flex flex-wrap items-center gap-1.5 text-xs text-dark-400">
          <Archive className="h-3.5 w-3.5" />
          {scopeCounts.archived} {scopeCounts.archived === 1 ? 'device' : 'devices'} not seen for 30 days {scopeCounts.archived === 1 ? 'is' : 'are'} archived: hidden here and from every count, deleted after 90 more days unless seen again.
          <button type="button" onClick={() => { setLifecycleFilter('archived'); setPage(1) }} className="text-eagle-400 hover:underline">Show them</button>
        </p>
      )}

      {/* One filter bar, as on the Threat Intelligence pages: search, type chips, the source, the checks
          against connected tools (chips, only once a tool is connected), Clear and the total */}
      <FilterBar>
        <SearchBox value={search} onChange={(v) => { setSearch(v); setPage(1) }} placeholder="Name, IP, MAC, serial, asset tag, owner or location" label="Search assets" />
        <FilterChip pressed={!deviceTypeFilter} onClick={() => changeDeviceType('')}
          count={counts ? Object.values(counts.types).reduce((n, v) => n + v, 0) : null}>All types</FilterChip>
        {Object.entries(DEVICE_TYPE_META).filter(([k]) => (counts?.types?.[k] ?? 0) > 0 || deviceTypeFilter === k).map(([k, m]) => (
          <FilterChip key={k} pressed={deviceTypeFilter === k} onClick={() => changeDeviceType(deviceTypeFilter === k ? '' : k)} count={counts?.types?.[k] ?? 0}>{m.label}</FilterChip>
        ))}
        <select value={sourceFilter} onChange={(e) => { setSourceFilter(e.target.value); setPage(1) }} className="input-field w-44 py-1.5 text-sm" aria-label="Seen by">
          <option value="">Seen by: any source</option>
          {Object.entries(SEEN_BY_META).map(([k, m]) => <option key={k} value={k}>{m.label}</option>)}
        </select>
        <select value={lifecycleFilter} onChange={(e) => { setLifecycleFilter(e.target.value); setPage(1) }} className="input-field w-44 py-1.5 text-sm" aria-label="Status">
          <option value="">In service</option>
          {Object.entries(LIFECYCLE_META).map(([k, m]) => <option key={k} value={k}>{m.label}</option>)}
          <option value="out_of_service">Retired, lost or disposed</option>
          <option value="archived">Archived (not seen for 30 days)</option>
          <option value="all">Any status</option>
        </select>
        {(hasFilters || linkFilter) && <ClearFilters onClick={clearFilters} />}
        <ListTotal><b>{total.toLocaleString()}</b> {total === 1 ? 'asset' : 'assets'}</ListTotal>
      </FilterBar>

      {error && (
        <div className="glass-card p-4 border border-red-500/30">
          <p className="text-red-400 text-sm">{error}</p>
          <button onClick={loadAssets} className="btn-secondary text-sm mt-2">Retry</button>
        </div>
      )}

      {/* Bulk edit: the rows ticked on this page */}
      {selected.size > 0 && (
        <div className="glass-card sticky top-2 z-20 flex flex-wrap items-center gap-2 border-eagle-500/40 px-4 py-2.5 text-sm">
          <span className="font-medium text-dark-100">{selected.size} selected</span>
          <button type="button" onClick={() => setShowBulk(true)} className="btn-primary ml-2 flex items-center gap-1.5 py-1 text-sm">
            <Pencil className="h-3.5 w-3.5" /> Set owner, location, department, status or importance
          </button>
          {/* The AI identifies changed devices by itself; this asks it now (backend POST /assets/ai-identify, step 9a) */}
          <button type="button" onClick={askAi} disabled={askingAi || selected.size > 60}
            title={selected.size > 60 ? 'At most 60 devices at a time' : 'Ask the AI to identify these devices (type, maker, model, OS) where no rule could tell'}
            className="btn-secondary flex items-center gap-1.5 py-1 text-sm disabled:opacity-50">
            <Sparkles className="h-3.5 w-3.5" /> {askingAi ? 'Asking the AI (up to a minute)…' : 'Identify with AI'}
          </button>
          <button type="button" onClick={() => setSelected(new Map())} className="ml-auto inline-flex items-center gap-1 text-xs text-dark-400 hover:text-dark-100">
            <X className="h-3.5 w-3.5" /> Clear selection
          </button>
        </div>
      )}

      {/* Table */}
      <div className="glass-card overflow-hidden">
        {loading ? <Spinner className="py-20" /> : assets.length > 0 ? (
          // Scrolls sideways on narrow screens so Actions stays inside the card
          // (the criticality and device-type menus are portals, so nothing is clipped).
          <>
          <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                {canEditAsset && (
                  <th className="w-8">
                    <input type="checkbox" checked={allOnPage} onChange={togglePage} aria-label="Select every asset on this page" className="accent-eagle-500" />
                  </th>
                )}
                <th>Type</th>
                <th>Asset</th>
                <th>Owner</th>
                <th>Vendor</th>
                <th className="criticality-col">Importance</th>
                <th>Seen by</th>
                <th>First / Last seen</th>
                {showActions && <th className="actions-col">Actions</th>}
              </tr>
            </thead>
            <tbody>
              {assets.map((a) => {
                const deviceMeta = DEVICE_TYPE_META[a.deviceType] ?? DEVICE_TYPE_META.unknown
                // our sensors here; connected tools have their own chips below (with their status)
                // our sensors and hand entries here; connected tools and spreadsheets have their own chips
                // below (one per tool or list, with its status), so they are not shown twice
                // one badge per kind (utils/seenBy.js): several agents scanning it are one "Network scan"
                const seen = groupSeenBy((a.seenBy ?? []).filter((s) => s.kind !== 'integration' && s.kind !== 'spreadsheet'))
                const matches = a.inMyAssets ? [] : myAssetMatches(a.assetId)
                const first = formatSeen(a.createdAt)
                const last = formatSeen(a.lastSeen, { nullText: 'Not seen yet' })
                const lifecycle = LIFECYCLE_META[a.lifecycle]
                const stop = (fn) => (e) => { e.stopPropagation(); fn() }
                return (
                  <Fragment key={a.assetId}>
                    <tr onClick={() => navigate(`/inventory/${a.assetId}`)} className={`cursor-pointer ${selected.has(a.assetId) ? 'bg-eagle-500/[0.06]' : ''}`}>
                      {canEditAsset && (
                        <td className="w-8" onClick={(e) => e.stopPropagation()}>
                          <input type="checkbox" checked={selected.has(a.assetId)} onChange={() => toggleSelected(a)}
                            aria-label={`Select ${assetName(a)}`} className="accent-eagle-500" />
                        </td>
                      )}
                      <td>
                        {!canEditAsset ? (
                          <span className="flex items-center gap-1.5 whitespace-nowrap">
                            <span className="text-base leading-none">{deviceMeta.icon}</span>
                            <span className="text-xs text-dark-300">{deviceMeta.label}</span>
                          </span>
                        ) : (
                          <DeviceTypePicker asset={a} compact onChanged={loadAssets} />
                        )}
                      </td>
                      <td>
                        <Link to={`/inventory/${a.assetId}`} onClick={(e) => e.stopPropagation()} className="font-medium text-dark-50 hover:text-eagle-400">
                          {a.hostname || '—'}
                        </Link>
                        {a.ipAddress
                          ? <div className="font-mono text-xs text-accent-cyan">{a.ipAddress}</div>
                          : <div className="text-xs text-dark-400" title="Listed by your organisation; no scan or agent has seen it on a network yet">No address yet</div>}
                        <div className="flex items-center gap-1.5 flex-wrap mt-0.5">
                          {a.archived && (
                            <span className="text-[11px] px-1.5 py-0.5 rounded border bg-dark-600/40 text-dark-300 border-dark-500/30"
                              title="Not seen for 30 days: hidden from the lists and counts, deleted after 90 more days unless it is seen again or restored">Archived</span>
                          )}
                          {lifecycle && a.lifecycle !== 'in_use' && (
                            <span className={`text-[11px] px-1.5 py-0.5 rounded border ${lifecycle.inService ? 'bg-dark-600/40 text-dark-300 border-dark-500/30' : 'bg-red-500/10 text-red-300 border-red-500/30'}`}>{lifecycle.label}</span>
                          )}
                          {a.isInternetFacing && (
                            <span className="text-[11px] px-1.5 py-0.5 rounded border bg-yellow-500/10 text-yellow-400 border-yellow-500/30">Internet-facing</span>
                          )}
                          {scope === 'any' && a.inMyAssets && (
                            <span className="text-[11px] px-1.5 py-0.5 rounded border bg-green-500/20 text-green-400 border-green-500/30">My Assets</span>
                          )}
                          {matches.length > 0 && (
                            <span
                              className="text-[11px] px-1.5 py-0.5 rounded border bg-yellow-500/10 text-yellow-300 border-yellow-500/30"
                              title={`Matches ${matches.map(assetName).join(', ')}`}
                            >
                              Matches {matches.length === 1 ? assetName(matches[0]) : `${matches.length} of My Assets`}
                            </span>
                          )}
                        </div>
                        <div onClick={(e) => e.stopPropagation()}>
                          <AddressCellInfo asset={a} searchTerm={search} expanded={expandedId === a.assetId} onToggle={() => setExpandedId((cur) => (cur === a.assetId ? null : a.assetId))} />
                        </div>
                      </td>
                      <td className="text-sm text-dark-200 max-w-[160px] break-words">
                        {a.owner || <span className="text-dark-500">—</span>}
                        {(a.department || a.location) && <div className="text-[11px] text-dark-400">{[a.department, a.location].filter(Boolean).join(' · ')}</div>}
                      </td>
                      <td className="text-dark-300 text-sm max-w-[180px] break-words">
                        {a.hardwareVendor
                          ? a.hardwareVendor
                          : isLocallyAdministeredMac(a.macAddress)
                            ? <span className="text-dark-400 italic">Private (randomized) MAC</span>
                            : '—'}
                        {a.macAddress && <div className="font-mono text-[11px] text-dark-400 mt-0.5 lowercase">{a.macAddress}</div>}
                      </td>
                      <td className="criticality-col" onClick={(e) => e.stopPropagation()}>
                        <CriticalityBadge score={a.criticalityScore} assetId={a.assetId} overridden={a.criticalityOverride != null} />
                      </td>
                      <td className="whitespace-nowrap">
                        <div className="flex flex-wrap gap-1">
                          {seen.length ? seen.map((g) => {
                            const m = SEEN_BY_META[g.kind] ?? { label: g.kind, cls: SEEN_BY_META.manual.cls }
                            return (
                              <span key={g.key} title={`${m.label}${g.names.length ? ` by ${g.names.join(', ')}` : ''}: last ${formatSeen(g.lastSeen).text}`}
                                className={`text-[11px] px-1.5 py-0.5 rounded border font-medium ${m.cls}`}>
                                {m.label}{g.names.length > 1 && <span className="opacity-70"> ×{g.names.length}</span>}
                              </span>
                            )
                          }) : (a.seenBy ?? []).length
                            ? <span className="text-[11px] px-1.5 py-0.5 rounded border bg-amber-500/10 text-amber-300 border-amber-500/30"
                                title="Listed by your organisation (a connected tool, a spreadsheet or by hand); no agent or scan has seen it yet">Listed, not seen yet</span>
                            : <span className="text-dark-500 text-xs">—</span>}
                        </div>
                        {/* Connected tools listing it too; amber when one says retired or lost */}
                        {(a.sources ?? []).length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-1">
                            {a.sources.map((s) => {
                              const m = toolMeta(s.kind)
                              const retired = s.status === 'retired' || s.status === 'lost'
                              return (
                                <span key={s.integration_id} title={`${s.name}${s.status_label ? `: ${s.status_label}` : ''}`}
                                  className={`inline-flex items-center gap-1 text-[11px] px-1.5 py-0.5 rounded border ${retired ? 'bg-amber-500/10 text-amber-300 border-amber-500/40' : 'bg-accent-cyan/10 text-accent-cyan border-accent-cyan/30'}`}>
                                  <m.icon className="w-3 h-3" />{s.kind === 'spreadsheet' ? s.name : m.label}{retired ? ` · ${s.status_label || s.status}` : ''}
                                </span>
                              )
                            })}
                          </div>
                        )}
                      </td>
                      <td className="text-xs">
                        <div className="space-y-0.5 whitespace-nowrap">
                          <div className="text-dark-400"><span className="text-dark-500">First</span> <span title={first.title || ''}>{first.text}</span></div>
                          <div className={last.stale ? 'text-amber-400' : 'text-dark-400'}><span className="text-dark-500">Last</span> <span title={last.title || ''}>{last.text}</span></div>
                        </div>
                      </td>
                      {showActions && (
                        <td className="actions-col">
                          <div className="flex items-center justify-end gap-1">
                            {canEditAsset && a.inMyAssets && (
                              <>
                                <button onClick={stop(() => setEditingAsset(a))} className="p-1.5 hover:bg-eagle-500/10 rounded text-dark-400 hover:text-eagle-400 transition-colors" title="Edit asset" aria-label="Edit asset">
                                  <Pencil className="w-4 h-4" />
                                </button>
                                <button onClick={stop(() => handleBaseline(a))} className={`p-1.5 rounded transition-colors ${a.baselineState ? 'text-eagle-400 hover:bg-eagle-500/10' : 'text-dark-400 hover:bg-dark-700'}`} title="Set drift baseline: its current state becomes what drift is compared against" aria-label="Set drift baseline">
                                  <Bookmark className="w-4 h-4" />
                                </button>
                                <button onClick={stop(() => handleRemove(a))} className="p-1.5 hover:bg-amber-500/10 rounded text-dark-400 hover:text-amber-400 transition-colors" title="Move to Discovered" aria-label="Move to Discovered">
                                  <MinusCircle className="w-4 h-4" />
                                </button>
                              </>
                            )}
                            {canEditAsset && a.archived && (
                              <button onClick={stop(() => handleRestore(a))} className="px-2 py-1 hover:bg-eagle-500/10 rounded text-eagle-400 transition-colors flex items-center gap-1 text-xs font-medium" title="Show it in Discovered again and keep it for 30 more days" aria-label="Restore">
                                <ArchiveRestore className="w-4 h-4" /> Restore
                              </button>
                            )}
                            {canEditAsset && !a.inMyAssets && (
                              <button onClick={stop(() => handleAdopt(a))} className="px-2 py-1 hover:bg-green-500/10 rounded text-green-400 transition-colors flex items-center gap-1 text-xs font-medium" title="Adopt into My Assets" aria-label="Adopt into My Assets">
                                <CheckCircle className="w-4 h-4" /> Adopt
                              </button>
                            )}
                            {canRemoveAsset && !a.inMyAssets && (
                              <button onClick={stop(() => handleDelete(a))} className="p-1.5 hover:bg-red-500/10 rounded text-dark-400 hover:text-red-400 transition-colors" title="Delete permanently" aria-label="Delete permanently">
                                <Trash2 className="w-4 h-4" />
                              </button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                    {expandedId === a.assetId && (
                      <AddressTimelineRow asset={a} colSpan={colCount} searchTerm={search} tenantId={tenantFilter || undefined} />
                    )}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
          </div>
          <ListPager page={pageWithin(page, PAGE_SIZE, total)} pageSize={PAGE_SIZE} total={total} one="asset" onChange={setPage} />
          </>
        ) : (
          // The empty state of every list (components/common/ListParts.jsx EmptyState), with this page's ways out
          <div className="px-4 py-14 text-center text-dark-400">
            <Server className="mx-auto mb-3 h-12 w-12 opacity-20" />
            {search ? (
              <p>No assets match “{search}”{filterSummary ? ` with ${filterSummary}` : ''}. Searched hostname, vendor, and current &amp; historical IPs/MACs.</p>
            ) : filterSummary || linkFilter ? (
              <>
                <p className="font-medium text-dark-200">No assets match these filters</p>
                <button type="button" onClick={clearFilters} className="mt-2 text-sm text-eagle-400 hover:underline">Clear filters</button>
              </>
            ) : scope === 'mine' ? (
              <>
                <p className="font-medium text-dark-200">No assets in My Assets yet</p>
                <p className="mb-4 mt-1 text-sm">Add assets by hand, import a CSV, or adopt them from Discovered.</p>
                <div className="flex items-center justify-center gap-2">
                  {canCreate && (
                    <button onClick={() => setShowAdd(true)} className="btn-primary text-sm flex items-center gap-2"><Plus className="w-4 h-4" /> Add Asset</button>
                  )}
                  <button onClick={() => changeScope('discovered')} className="btn-secondary text-sm">Go to Discovered</button>
                </div>
              </>
            ) : (
              <p>Nothing waiting for review. New devices found by scans appear here.</p>
            )}
          </div>
        )}
      </div>

      </>)}

      {showAdd && <AddAssetModal onClose={() => setShowAdd(false)} onSave={handleAddAsset} />}
      {showImport && <ImportModal onClose={() => {
        setShowImport(false)
        if (searchParams.get('import')) { const next = new URLSearchParams(searchParams); next.delete('import'); setSearchParams(next, { replace: true }) }
      }} onImport={refreshAll} />}
      {editingAsset && <EditAssetModal asset={editingAsset} onClose={() => setEditingAsset(null)} onSave={handleEditSave} />}
      {baselineAsset && (
        <SetDriftBaselineModal assetId={baselineAsset.assetId} name={assetName(baselineAsset)} onClose={() => setBaselineAsset(null)}
          onDone={(n) => { setNotice({ text: `Drift baseline set for ${assetName(baselineAsset)}${n ? `: ${n} ${n === 1 ? 'change' : 'changes'} accepted` : ''}.` }); loadAssets() }} />
      )}
      {showBulk && selected.size > 0 && <BulkEditModal assets={[...selected.values()]} onClose={() => setShowBulk(false)} onSaved={handleBulkSaved} />}
      {showDuplicates && (
        <DuplicatesPanel
          tenantId={tenantFilter || undefined}
          canMerge={can('asset.merge')}
          canDismiss={can('asset.duplicate.dismiss')}
          onClose={() => setShowDuplicates(false)}
          onMerged={refreshAll}
        />
      )}
      {adoptTarget && (
        <AdoptMatchModal
          asset={adoptTarget.asset}
          matches={adoptTarget.matches}
          reasons={adoptTarget.reasons}
          onClose={() => setAdoptTarget(null)}
          reviewLabel="Review on asset page"
          onReviewDuplicates={() => navigate(`/inventory/${adoptTarget.asset.assetId}`)}
          onAdopt={async () => {
            try { await setMembership(adoptTarget.asset, true); setAdoptTarget(null) } catch (err) { alert(err?.response?.data?.detail || 'Failed to add asset to My Assets') }
          }}
        />
      )}
    </div>
  )
}
