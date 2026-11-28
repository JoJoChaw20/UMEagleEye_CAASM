import { useState, useEffect, useCallback, useMemo, useRef, Fragment } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import {
  Server, Search, Plus, Upload, Filter, X, Pencil,
  Bookmark, MinusCircle, CheckCircle, Trash2, Link2, Layers, ChevronDown,
} from 'lucide-react'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import TenantSelector from '../components/common/TenantSelector'
import CriticalityBadge from '../components/common/CriticalityBadge'
import { AddressCellInfo, AddressTimelineRow } from '../components/common/AssetAddressInfo'
import { AddAssetModal, EditAssetModal, ImportModal } from '../components/assets/AssetModals'
import { DEVICE_TYPE_META, SOURCE_META, SCOPES, assetName, buildMatchIndex } from '../components/assets/assetMeta'
import AdoptMatchModal from '../components/assets/AdoptMatchModal'
import DeviceTypePicker from '../components/assets/DeviceTypePicker'
import DuplicatesPanel from '../components/common/DuplicatesPanel'
import { RISKY_PORTS } from '../components/common/alertMeta'
import { formatSeen } from '../utils/time'
import { isLocallyAdministeredMac } from '../utils/mac'
import { Tabs, Toast, useToast } from '../components/common/PageParts'
import ListedOnly, { toolMeta } from '../components/assets/ListedOnly'

const PAGE_SIZE = 25

// Cross-checks with connected tools (backend services/sourceChecks.ts), as a filter and as link labels
export const SOURCE_CHECK_LABELS = {
  confirmed: 'Also listed by a connected tool',
  not_in_register: 'Not in any register (seen, but no connected tool lists it)',
  retired_active: 'Retired but active (a tool lists it as retired or lost, still seen)',
  no_agent: 'Computers a tool lists as in use, without the agent',
  not_seen: 'A tool lists it as in use, not seen in 30 days',
}

// Exact filters that other pages link to (dashboard panels, alert drawer). A link
// with no `scope` searches both scopes, so its count matches the card it came from.
const LINK_FILTER_KEYS = ['asset_id', 'gap', 'port', 'internet_facing', 'device_type', 'source_check']
const GAP_LABELS = {
  new_7d:       'New devices this week',
  unidentified: 'Unidentified devices (no type, vendor or hostname)',
  stale:        'Not seen by a scan in 7 days',
  no_sbom:      'Servers & PCs without an SBOM',
  no_agent:     'Servers & PCs without the EagleEye agent',
  owner:        'Assets without an owner',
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
  if (params.port) parts.push(`${RISKY_PORTS[params.port] ? `${RISKY_PORTS[params.port]} ` : ''}port ${params.port} open`)
  if (params.internet_facing) parts.push('Internet-facing')
  if (params.device_type) parts.push(`Type: ${DEVICE_TYPE_META[params.device_type]?.label ?? params.device_type}`)
  if (params.source_check) parts.push(SOURCE_CHECK_LABELS[params.source_check] ?? params.source_check)
  return { params, label: parts.join(' · ') }
}

function readScope(sp) {
  const s = sp.get('scope')
  if (s === 'mine' || s === 'discovered' || s === 'any' || s === 'listed') return s
  // Both scopes only through a link: a dashboard panel, the alert drawer or a search.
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
  const [sourceFilter, setSourceFilter] = useState(() => searchParams.get('source') ?? '')
  const [tenantFilter, setTenantFilter] = useState(() => searchParams.get('tenant_id') ?? '')
  const [page, setPage] = useState(1)

  const [assets, setAssets] = useState([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const { toast, show: showToast } = useToast()
  const setNotice = useCallback((n) => { if (n?.text) showToast(n.text, 'success') }, [showToast])
  const [scopeCounts, setScopeCounts] = useState({ mine: null, discovered: null })
  const [dupGroups, setDupGroups] = useState([])
  // What connected tools say (GET /sources/summary): null until loaded; no integrations = nothing shown
  const [sourceSummary, setSourceSummary] = useState(null)
  const hasTools = (sourceSummary?.integrations ?? 0) > 0

  const [expandedId, setExpandedId] = useState(null)
  const [showAdd, setShowAdd] = useState(false)
  const [showImport, setShowImport] = useState(false)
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
    setSourceFilter(searchParams.get('source') ?? '')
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

  // The tool check lives in the URL, like a link's filter, so dashboard links and the menu agree.
  const changeSourceCheck = (value) => {
    const next = new URLSearchParams(searchParams)
    if (value) next.set('source_check', value)
    else next.delete('source_check')
    setSearchParams(next, { replace: true })
  }

  const loadAssets = useCallback(async () => {
    if (scope === 'listed') { setLoading(false); return }
    setLoading(true)
    setError(null)
    try {
      const params = { page, limit: PAGE_SIZE }
      if (scope !== 'any') params.in_my_assets = SCOPES[scope].inMyAssets
      if (search) params.search = search
      if (deviceTypeFilter) params.device_type = deviceTypeFilter
      if (sourceFilter) params.source = sourceFilter
      if (tenantFilter) params.tenant_id = tenantFilter
      Object.assign(params, linkFilter?.params)
      const res = await client.get('/assets', { params })
      setAssets(res.data.items || [])
      setTotal(res.data.total || 0)
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to load assets')
    } finally {
      setLoading(false)
    }
  }, [page, scope, search, deviceTypeFilter, sourceFilter, tenantFilter, linkFilter])

  // Unfiltered totals for the scope tabs (limit=1: only the count is used).
  const loadScopeCounts = useCallback(async () => {
    const base = { page: 1, limit: 1, ...(tenantFilter ? { tenant_id: tenantFilter } : {}) }
    try {
      const [mine, disc] = await Promise.all([
        client.get('/assets', { params: { ...base, in_my_assets: 'true' } }),
        client.get('/assets', { params: { ...base, in_my_assets: 'false' } }),
      ])
      setScopeCounts({ mine: mine.data.total ?? 0, discovered: disc.data.total ?? 0 })
    } catch { /* counts are cosmetic */ }
    try {
      const s = await client.get('/sources/summary', { params: tenantFilter ? { tenant_id: tenantFilter } : {} })
      setSourceSummary(s.data)
    } catch { setSourceSummary(null) }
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

  const handleBaseline = async (asset) => {
    if (!confirm('Set the baseline to this asset\'s current state?\n\nThis replaces the current baseline (ports, packages, hostname, MAC, exposure and device type).')) return
    try {
      await client.post(`/assets/${asset.assetId}/baseline`, { confirm: true })
      setNotice({ text: `Baseline set for ${assetName(asset)}.` })
      await loadAssets()
    } catch (err) {
      alert(err?.response?.data?.detail || 'Failed to set baseline')
    }
  }

  const clearFilters = () => {
    setSearch(''); setDeviceTypeFilter(''); setSourceFilter(''); setPage(1)
    if (linkFilter) clearLinkFilter()
  }

  // ── Derived ──
  const totalPages = Math.ceil(total / PAGE_SIZE)
  const showActions = canEditAsset || canRemoveAsset
  const colCount = showActions ? 8 : 7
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
  if (sourceFilter) activeFilterBits.push(`source ${SOURCE_META[sourceFilter]?.label ?? sourceFilter}`)
  const filterSummary = activeFilterBits.join(', ')
  const hasFilters = !!(search || deviceTypeFilter || sourceFilter)

  const subtitle = scope === 'mine' ? 'Assets you manage and track'
    : scope === 'discovered' ? 'Found by scans and not yet adopted. Review them and adopt the ones you manage.'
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
              canImport && { label: 'Import CSV', icon: Upload, hint: 'Goes to My Assets', onClick: () => setShowImport(true) },
            ].filter(Boolean)} />
          )}
        </div>
      </div>

      <Tabs label="Inventory views" active={scope} onChange={changeScope} tabs={tabs} />

      {scope === 'listed' ? <ListedOnly tenantId={tenantFilter || undefined} counts={sourceSummary?.listed_only} /> : (<>
      {/* One notice at most: the filter a link opened, else the "looks like My Assets" hint */}
      {linkFilter ? (
        <div className="glass-card px-4 py-2.5 flex items-center gap-2 text-sm border-eagle-500/40">
          <Filter className="w-4 h-4 text-eagle-400" />
          <span className="text-dark-400">Showing</span>
          <span className="text-dark-100 font-medium">{linkFilter.label}</span>
          {scope === 'any' && <span className="text-dark-400">in My Assets and Discovered</span>}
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

      {/* Filters */}
      <div className="flex items-center gap-3 flex-wrap">
        <div className="relative">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-dark-400" />
          <input
            type="text"
            placeholder="Search hostname, vendor, IP or MAC"
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1) }}
            className="input-field w-full pl-10 text-sm sm:w-80"
            aria-label="Search assets"
          />
        </div>
        <select value={deviceTypeFilter} onChange={(e) => changeDeviceType(e.target.value)} className="input-field text-sm py-1.5 w-44" aria-label="Device type">
          <option value="">All Types</option>
          {Object.entries(DEVICE_TYPE_META).map(([k, m]) => <option key={k} value={k}>{m.label}</option>)}
        </select>
        <select value={sourceFilter} onChange={(e) => { setSourceFilter(e.target.value); setPage(1) }} className="input-field text-sm py-1.5 w-40" aria-label="Source">
          <option value="">All Sources</option>
          <option value="scan_active">Active scan</option>
          <option value="scan_passive">Passive scan</option>
          <option value="scan_network">Network agent</option>
          <option value="manual">Manual</option>
          <option value="agent">Agent</option>
        </select>
        {hasTools && (
          <select value={linkFilter?.params.source_check ?? ''} onChange={(e) => changeSourceCheck(e.target.value)} className="input-field text-sm py-1.5 w-56" aria-label="Check against connected tools">
            <option value="">All (connected tools)</option>
            <option value="confirmed">Also listed by a tool{sourceSummary ? ` (${sourceSummary.confirmed})` : ''}</option>
            <option value="not_in_register">Not in any register{sourceSummary ? ` (${sourceSummary.checks.not_in_register})` : ''}</option>
            <option value="retired_active">Retired but active{sourceSummary ? ` (${sourceSummary.checks.retired_active})` : ''}</option>
            <option value="no_agent">Listed in use, no agent{sourceSummary ? ` (${sourceSummary.checks.no_agent})` : ''}</option>
            <option value="not_seen">Listed in use, not seen 30 days{sourceSummary ? ` (${sourceSummary.checks.not_seen})` : ''}</option>
          </select>
        )}
        {(hasFilters || linkFilter) && (
          <button onClick={clearFilters} className="text-xs text-dark-400 hover:text-dark-200 underline underline-offset-2">Clear filters</button>
        )}
        <span className="text-dark-400 text-sm ml-auto">{total} assets</span>
      </div>

      {error && (
        <div className="glass-card p-4 border border-red-500/30">
          <p className="text-red-400 text-sm">{error}</p>
          <button onClick={loadAssets} className="btn-secondary text-sm mt-2">Retry</button>
        </div>
      )}

      {/* Table */}
      <div className="glass-card overflow-visible">
        {loading ? (
          <div className="flex items-center justify-center py-20">
            <div className="w-8 h-8 border-4 border-eagle-500/30 border-t-eagle-500 rounded-full animate-spin" />
          </div>
        ) : assets.length > 0 ? (
          // Scrolls sideways on narrow screens so Actions stays inside the card
          // (the criticality and device-type menus are portals, so nothing is clipped).
          <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Asset</th>
                <th>Owner</th>
                <th>Vendor</th>
                <th className="criticality-col">Criticality</th>
                <th>Source</th>
                <th>First / Last seen</th>
                {showActions && <th className="actions-col">Actions</th>}
              </tr>
            </thead>
            <tbody>
              {assets.map((a) => {
                const deviceMeta = DEVICE_TYPE_META[a.deviceType] ?? DEVICE_TYPE_META.unknown
                const srcMeta = SOURCE_META[a.source] ?? SOURCE_META.scan_passive
                const matches = a.inMyAssets ? [] : myAssetMatches(a.assetId)
                const first = formatSeen(a.createdAt)
                const last = formatSeen(a.lastScanned, { nullText: 'Never scanned' })
                const stop = (fn) => (e) => { e.stopPropagation(); fn() }
                return (
                  <Fragment key={a.assetId}>
                    <tr onClick={() => navigate(`/inventory/${a.assetId}`)} className="cursor-pointer">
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
                        <div className="font-mono text-xs text-accent-cyan">{a.ipAddress}</div>
                        <div className="flex items-center gap-1.5 flex-wrap mt-0.5">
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
                      <td className="text-sm text-dark-200 max-w-[160px] break-words">{a.owner || <span className="text-dark-500">—</span>}</td>
                      <td className="text-dark-300 text-sm max-w-[180px] break-words">
                        {a.hardwareVendor
                          ? a.hardwareVendor
                          : isLocallyAdministeredMac(a.macAddress)
                            ? <span className="text-dark-400 italic">Private (randomized) MAC</span>
                            : '—'}
                        {a.macAddress && <div className="font-mono text-[11px] text-dark-400 mt-0.5 lowercase">{a.macAddress}</div>}
                      </td>
                      <td className="criticality-col" onClick={(e) => e.stopPropagation()}>
                        <CriticalityBadge score={a.criticalityScore} assetId={a.assetId} footer="computed" />
                      </td>
                      <td className="whitespace-nowrap">
                        <span className={`text-xs px-2 py-0.5 rounded-md border font-medium ${srcMeta.cls}`}>{srcMeta.label}</span>
                        {/* Connected tools listing it too; amber when one says retired or lost */}
                        {(a.sources ?? []).length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-1">
                            {a.sources.map((s) => {
                              const m = toolMeta(s.kind)
                              const retired = s.status === 'retired' || s.status === 'lost'
                              return (
                                <span key={s.integration_id} title={`${s.name}${s.status_label ? `: ${s.status_label}` : ''}`}
                                  className={`inline-flex items-center gap-1 text-[11px] px-1.5 py-0.5 rounded border ${retired ? 'bg-amber-500/10 text-amber-300 border-amber-500/40' : 'bg-accent-cyan/10 text-accent-cyan border-accent-cyan/30'}`}>
                                  <m.icon className="w-3 h-3" />{m.label}{retired ? ` · ${s.status_label || s.status}` : ''}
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
                                <button onClick={stop(() => handleBaseline(a))} className={`p-1.5 rounded transition-colors ${a.baselineState ? 'text-eagle-400 hover:bg-eagle-500/10' : 'text-dark-400 hover:bg-dark-700'}`} title="Set baseline to the asset's current state" aria-label="Set baseline to the asset's current state">
                                  <Bookmark className="w-4 h-4" />
                                </button>
                                <button onClick={stop(() => handleRemove(a))} className="p-1.5 hover:bg-amber-500/10 rounded text-dark-400 hover:text-amber-400 transition-colors" title="Move to Discovered" aria-label="Move to Discovered">
                                  <MinusCircle className="w-4 h-4" />
                                </button>
                              </>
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
        ) : (
          <div className="text-center py-20 text-dark-400">
            <Server className="w-16 h-16 mx-auto mb-4 opacity-20" />
            {search ? (
              <p>No assets match “{search}”{filterSummary ? ` with ${filterSummary}` : ''}. Searched hostname, vendor, and current &amp; historical IPs/MACs.</p>
            ) : filterSummary || linkFilter ? (
              <p>No assets match the current filters.</p>
            ) : scope === 'mine' ? (
              <>
                <p className="text-lg font-medium mb-2">No assets in My Assets yet</p>
                <p className="text-sm mb-4">Add assets by hand, import a CSV, or adopt them from Discovered.</p>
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

      {totalPages > 1 && (
        <div className="flex items-center justify-center gap-2">
          <button onClick={() => setPage((p) => Math.max(1, p - 1))} disabled={page === 1} className="btn-secondary text-sm py-1 px-3 disabled:opacity-30">Previous</button>
          <span className="text-dark-400 text-sm">Page {page} of {totalPages}</span>
          <button onClick={() => setPage((p) => Math.min(totalPages, p + 1))} disabled={page === totalPages} className="btn-secondary text-sm py-1 px-3 disabled:opacity-30">Next</button>
        </div>
      )}
      </>)}

      {showAdd && <AddAssetModal onClose={() => setShowAdd(false)} onSave={handleAddAsset} />}
      {showImport && <ImportModal onClose={() => setShowImport(false)} onImport={refreshAll} tenantId={tenantFilter || undefined} />}
      {editingAsset && <EditAssetModal asset={editingAsset} onClose={() => setEditingAsset(null)} onSave={handleEditSave} />}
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
