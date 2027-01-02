import { useState, useEffect, useCallback, useMemo, useRef } from 'react'
import { useSearchParams, Link } from 'react-router-dom'
import { Bell, Shield, AlertTriangle, TrendingUp, Zap, Filter, RefreshCw, CheckCircle2, Server, ExternalLink, Search, X, Globe, Clock, User, ChevronLeft, ChevronRight, Timer, Lightbulb, History, Link2, Crosshair, ArrowRight, ArrowLeft, ListChecks } from 'lucide-react'
import {
  BarChart, Bar, ResponsiveContainer, XAxis, YAxis, CartesianGrid, Tooltip, Legend,
} from 'recharts'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import TenantSelector from '../components/common/TenantSelector'
import WhyAlert from '../components/common/WhyAlert'
import BreachNotice from '../components/frameworks/BreachNotice'
import WindowsCveList from '../components/common/WindowsCveList'
import PackageCveList from '../components/common/PackageCveList'
import {
  SEVERITY_COLORS, cvssColor, EVENT_TYPE_LABELS, TYPE_GROUPS, RETIRED_TYPES, DRIFT_TYPES, alertLabel, renderDetail, playbook,
  StatusBadge, SevBadge, timeAgo, CHART_TOOLTIP_STYLE, RISKY_PORTS, CONCERNS, riskReasons, isCtiHit,
  affectedVersions, versionList, fixFor, isPackageAlert, TIERS, urgencyLabel, AI_EXPLOITABILITY, isRuleTriage, slaWindow, slaPolicyRange,
} from '../components/common/alertMeta'
import { tr } from '../i18n/lang'
import {
  ConcernFilterBar, AgingHeatmap, ReasonChips, PriorityTier, DueLabel, fmtNum,
} from '../components/common/triageViz'
import AdvisoryBody from '../components/common/AdvisoryBody'
import { historyActor } from '../utils/users'
import { hoursText, workText } from '../utils/fixTime'
import { osLabel } from '../utils/osLabel'
import { importanceLabel } from '../utils/importance'

const PAGE_SIZE = 20
const LAST_VISIT_KEY = 'alerts_last_visit'
const DRIFT_CSV = [...DRIFT_TYPES].join(',')

// Saved views — each is a work queue with its own filter + sort. Concern views
// are picked from the cards at the top; the rest are tabs.
const VIEWS = [
  { id: 'open',      label: 'All open',                   params: { status: 'open' } },
  { id: 'mine',      label: 'My queue',                   params: { status: 'open', assigned_to: 'me' } },
  // past their target: fixes (P1-P3) and reviews (P4) apart, so a review backlog does not hide a late fix; every late
  // alert together stays reachable by link (the SLA policy page, the Dashboard), shown as a chip, not a tab
  { id: 'overdue-fix', label: 'Fixes past SLA',             params: { status: 'open', overdue: 'true', tier_max: '3' } },
  { id: 'overdue-review', label: 'Reviews past SLA',        params: { status: 'open', overdue: 'true', tier: '4' } },
  { id: 'overdue',   label: 'All past SLA',               params: { status: 'open', overdue: 'true' }, hidden: true },
  // due in the next 7 days, not yet breached: the same count as the Dashboard's SLA card
  { id: 'due-soon',  label: 'SLA due in 7 days',          params: { status: 'open', due: '7d' } },
  { id: 'exposed',   label: 'Critical or high on internet-facing', params: { status: 'open', severity: 'critical,high', internet_facing: 'true' } },
  { id: 'drift',     label: 'Drift to review',            params: { status: 'open', event_type: DRIFT_CSV } },
  // one alert per vulnerable package (its CVEs inside): each row is one upgrade
  { id: 'cve',       label: 'Vulnerable packages',        params: { status: 'open', event_type: 'cve_detected' } },
  { id: 'closed',    label: 'Closed (audit)',             params: { status: 'closed' }, sort: 'time' },
  { id: 'unreviewed', label: 'Closed – not reviewed',     params: { status: 'closed', closed: 'unreviewed' }, sort: 'time' },
  ...CONCERNS.map(c => ({ id: c.id, label: c.title, params: { status: 'open', concern: c.id }, concern: true })),
]
// Older links (bookmarks, other pages) used these ids
const LEGACY_VIEWS = { ports: 'exposed_services', devices: 'new_devices', threat: 'threat_intel' }
const resolveView = (id) => VIEWS.find(v => v.id === (LEGACY_VIEWS[id] ?? id))?.id ?? 'open'
const AGE_LABELS = { lt1d: 'open < 1 day', d1_3: 'open 1–3 days', d3_7: 'open 3–7 days', d7_30: 'open 7–30 days', gt30: 'open > 30 days' }

const CLOSE_STATUSES = new Set(['resolved', 'false_positive', 'accepted_risk'])
const ACTION_LABELS = {
  in_progress:    'Start work',
  resolved:       'Resolve',
  false_positive: 'Mark false positive',
  accepted_risk:  'Accept risk',
  open:           'Reopen',
}

function useToast() {
  const [toast, setToast] = useState(null)
  const show = (msg, type = 'success', ms = 3500) => {
    setToast({ msg, type })
    setTimeout(() => setToast(null), ms)
  }
  return { toast, show }
}

function readLastVisit() {
  try { return localStorage.getItem(LAST_VISIT_KEY) } catch { return null }
}
function writeLastVisit(v) {
  try { localStorage.setItem(LAST_VISIT_KEY, v) } catch { /* private mode */ }
}

export default function AlertsPage() {
  const { can, isPlatformSuperadmin } = useAuth()
  const canUpdateAlert       = can('alert.manage')
  const canBulk         = can('alert.bulk_update')
  const canAdvisory     = can('advisory.generate')
  const canDriftAudit   = can('scan.drift.run')
  const canAssignees    = can('alert.manage') || can('advisory.update')
  const [searchParams, setSearchParams] = useSearchParams()

  const [view,         setView]         = useState(() => resolveView(searchParams.get('view')))
  const [search,       setSearch]       = useState(searchParams.get('q') ?? '')
  const [debounced,    setDebounced]    = useState(search)
  const [severity,     setSeverity]     = useState(() => searchParams.get('severity') ?? '')
  const [tier,         setTier]         = useState(() => (/^[1-4]$/.test(searchParams.get('tier') ?? '') ? searchParams.get('tier') : ''))
  // tier_max=3 from the Dashboard's fixes past SLA: P1-P3, the P4 reviews left out
  // match_kind from a link (the Dashboard's threat-intel matches: watchlist hits left out)
  const [matchKind,    setMatchKind]    = useState(() => searchParams.get('match_kind') ?? '')
  const [tierMax,      setTierMax]      = useState(() => (/^[1-4]$/.test(searchParams.get('tier_max') ?? '') ? searchParams.get('tier_max') : ''))
  // exclude_type from a link (the Dashboard's change reviews other than new devices: exclude_type=new_device)
  const [excludeType,  setExcludeType]  = useState(() => searchParams.get('exclude_type') ?? '')
  // age from a link (the Dashboard's new devices in 24 h: age=lt1d); the server ignores an unknown value
  const [age,          setAge]          = useState(() => searchParams.get('age') ?? '')
  // Exact filters from deep links: one asset, or one CVE package
  const [assetFilter,  setAssetFilter]  = useState(() => searchParams.get('asset_id')
    ? { id: searchParams.get('asset_id'), label: searchParams.get('label') } : null)
  const [pkgFilter,    setPkgFilter]    = useState(() => searchParams.get('package') ?? '')
  const [typeFilter,   setTypeFilter]   = useState(() => searchParams.get('type') ?? '')
  const [deviceType,   setDeviceType]   = useState('')
  const [onlyExposed,  setOnlyExposed]  = useState(false)
  const [onlyNew,      setOnlyNew]      = useState(false)
  const [sort,         setSort]         = useState('priority')
  const [tenantFilter, setTenantFilter] = useState(() => searchParams.get('tenant_id') ?? '')
  const [page,         setPage]         = useState(1)

  const [events,    setEvents]    = useState([])
  const [total,     setTotal]     = useState(0)
  const [stats,     setStats]     = useState(null)
  const [loading,   setLoading]   = useState(true)
  const [selected,  setSelected]  = useState(new Set())
  const [assignees, setAssignees] = useState([])
  const [detailId,  setDetailId]  = useState(searchParams.get('event'))
  const [action,    setAction]    = useState(null)   // { ids, status }
  const { toast, show: showToast } = useToast()

  // "New since my last visit" is relative to the previous visit, captured once
  const lastVisit = useRef(readLastVisit())
  useEffect(() => { writeLastVisit(new Date().toISOString()) }, [])

  useEffect(() => {
    const t = setTimeout(() => setDebounced(search.trim()), 300)
    return () => clearTimeout(t)
  }, [search])

  const activeView = VIEWS.find(v => v.id === view) ?? VIEWS[0]

  const queryParams = useMemo(() => {
    const p = { page, page_size: PAGE_SIZE, sort: activeView.sort ?? sort, ...activeView.params }
    if (severity) p.severity = severity
    // a view's own tier / tier_max / type wins over a filter carried from a link or another tab (P4 inside "Fixes past
    // SLA" would list nothing while its badge counts N)
    const vp = activeView.params
    if (tier && !vp.tier && !(vp.tier_max && Number(tier) > Number(vp.tier_max))) p.tier = tier
    if (tierMax && !vp.tier && !vp.tier_max) p.tier_max = tierMax
    if (excludeType) p.exclude_type = excludeType
    if (matchKind && !vp.event_type && !vp.concern) p.match_kind = matchKind
    if (age) p.age = age
    if (assetFilter) p.asset_id = assetFilter.id
    if (pkgFilter) p.package = pkgFilter
    if (typeFilter && !activeView.params.event_type && !activeView.params.concern) p.event_type = typeFilter
    if (deviceType) p.device_type = deviceType
    if (onlyExposed) p.internet_facing = 'true'
    if (onlyNew && lastVisit.current) p.since = lastVisit.current
    if (debounced) p.q = debounced
    if (tenantFilter) p.tenant_id = tenantFilter
    return p
  }, [page, sort, activeView, severity, tier, tierMax, excludeType, matchKind, age, assetFilter, pkgFilter, typeFilter, deviceType, onlyExposed, onlyNew, debounced, tenantFilter])

  const loadData = useCallback(async () => {
    setLoading(true)
    try {
      const tParam = tenantFilter ? { tenant_id: tenantFilter } : {}
      const [eventsRes, statsRes] = await Promise.all([
        client.get('/events', { params: queryParams }),
        client.get('/events/stats/summary', { params: tParam }),
      ])
      setEvents(eventsRes.data.items || [])
      setTotal(eventsRes.data.total || 0)
      setStats(statsRes.data)
      setSelected(new Set())
    } catch (err) {
      console.error('Alerts load error:', err)
    } finally {
      setLoading(false)
    }
  }, [queryParams, tenantFilter])

  useEffect(() => { loadData() }, [loadData])

  useEffect(() => {
    if (!canAssignees) return
    client.get('/events/assignees', { params: tenantFilter ? { tenant_id: tenantFilter } : {} })
      .then(r => setAssignees(r.data.items || []))
      .catch(() => setAssignees([]))
  }, [canAssignees, tenantFilter])

  // Keep view / search / open drawer in the URL so a link reproduces the queue
  useEffect(() => {
    const next = {}
    if (view !== 'open') next.view = view
    if (debounced) next.q = debounced
    if (detailId) next.event = detailId
    if (assetFilter) { next.asset_id = assetFilter.id; if (assetFilter.label) next.label = assetFilter.label }
    if (pkgFilter) next.package = pkgFilter
    if (tenantFilter) next.tenant_id = tenantFilter
    if (tier) next.tier = tier
    // the filters a Dashboard or SBOM link sets: a refresh or a copied link shows the same list
    if (tierMax) next.tier_max = tierMax
    if (severity) next.severity = severity
    if (excludeType) next.exclude_type = excludeType
    if (matchKind) next.match_kind = matchKind
    if (age) next.age = age
    if (typeFilter) next.type = typeFilter
    setSearchParams(next, { replace: true })
  }, [view, debounced, detailId, assetFilter, pkgFilter, tenantFilter, tier, tierMax, severity, excludeType, matchKind, age, typeFilter, setSearchParams])

  const resetPage = (fn) => (v) => { fn(v); setPage(1) }

  // ── Actions ──────────────────────────────────────────────────
  const runUpdate = async (ids, body) => {
    try {
      const n = ids.length
      if (ids.length === 1) await client.patch(`/events/${ids[0]}`, body)
      else await client.post('/events/bulk', { event_ids: ids, ...body })
      showToast(n === 1 ? 'Alert updated.' : `${n} alerts updated.`)
      await loadData()
      return true
    } catch (err) {
      showToast(err.response?.data?.detail || 'Update failed.', 'error')
      return false
    }
  }

  const requestStatus = (ids, status, count) => {
    // Closing needs a reason on record; starting/reopening does not
    if (CLOSE_STATUSES.has(status)) setAction({ ids, status, count })
    else runUpdate(ids, { status })
  }

  const assign = (ids, assignedTo) => runUpdate(ids, { assigned_to: assignedTo || null })

  const triggerAdvisory = async (ids) => {
    try {
      await Promise.all(ids.map(id => client.post(`/events/${id}/advisory`)))
      showToast(`AI advisory queued for ${ids.length} alert${ids.length === 1 ? '' : 's'} — check Advisories shortly.`)
    } catch {
      showToast('Failed to queue advisory generation.', 'error')
    }
  }

  const [auditing, setAuditing] = useState(false)
  const triggerDriftAudit = async () => {
    setAuditing(true)
    try {
      const { data } = await client.post('/scans/drift-audit')
      const cves = data?.cve_alerts_closed ?? 0
      const devices = data?.new_device_alerts_closed ?? 0
      const closed = [cves && `${cves} vulnerable-package alert(s) without an SBOM`, devices && `${devices} reviewed or stale new-device alert(s)`].filter(Boolean)
      showToast(`Drift audit done: ${data?.drift_events_generated ?? 0} new alert(s)${closed.length ? `; closed ${closed.join(' and ')}` : ''}.`, 'success', 8000)
      loadData()
    } catch (err) {
      showToast(err.response?.data?.detail || 'Drift audit failed.', 'error', 8000)
    } finally {
      setAuditing(false)
    }
  }

  const trendData = stats?.daily_trend || []
  const pickView = (id) => { setView(id); setPage(1) }
  // a tab or quick filter: the priority and match-kind filters a link or a card set do not carry into it
  const pickTab = (id) => { setTier(''); setTierMax(''); setMatchKind(''); pickView(id) }
  const pickCell = (sev, bucket) => { setView('open'); setSeverity(sev); setAge(bucket); setPage(1) }

  const totalPages = Math.ceil(total / PAGE_SIZE)
  const allOnPageSelected = events.length > 0 && events.every(e => selected.has(e.event_id))
  const toggleAll = () => setSelected(allOnPageSelected ? new Set() : new Set(events.map(e => e.event_id)))
  const toggleOne = (id) => setSelected(s => {
    const n = new Set(s)
    n.has(id) ? n.delete(id) : n.add(id)
    return n
  })

  const filtersActive = severity || tier || tierMax || excludeType || matchKind || age || assetFilter || pkgFilter || typeFilter || deviceType || onlyExposed || onlyNew || search
  const clearFilters = () => {
    setSeverity(''); setTier(''); setTierMax(''); setExcludeType(''); setMatchKind(''); setAge(''); setAssetFilter(null); setPkgFilter(''); setTypeFilter(''); setDeviceType(''); setOnlyExposed(false); setOnlyNew(false); setSearch(''); setPage(1)
  }
  const assetLabel = assetFilter && (assetFilter.label || events[0]?.asset_hostname || events[0]?.asset_ip || 'selected asset')
  // From the drawer: narrow the queue to one asset / one package
  const showAssetAlerts = (asset) => {
    setAssetFilter({ id: asset.asset_id, label: asset.hostname || asset.ip_address })
    setView('open'); setDetailId(null); setPage(1)
  }
  const showPackageAlerts = (pkg) => {
    setPkgFilter(pkg); setView('cve'); setDetailId(null); setPage(1)
  }

  return (
    <div className="space-y-8 alerts-page">
      {toast && (
        <div className={`fixed top-4 right-4 z-[60] flex items-center gap-2 px-4 py-3 rounded-lg shadow-float text-sm font-medium
          ${toast.type === 'success'
            ? 'bg-green-900/90 text-green-200 border border-green-700'
            : 'bg-red-900/90 text-red-200 border border-red-700'}`}>
          {toast.type === 'success' ? <CheckCircle2 className="w-4 h-4 flex-shrink-0" /> : <AlertTriangle className="w-4 h-4 flex-shrink-0" />}
          {toast.msg}
        </div>
      )}

      {/* ── Header ── */}
      <div className="flex items-center justify-between flex-wrap gap-4">
        <div>
          <h1 className="page-title">Alerts</h1>
          <p className="text-dark-400 text-sm mt-2">Review and prioritize open security findings.</p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <TenantSelector value={tenantFilter} onChange={resetPage(setTenantFilter)} />
          {/* the SLA (priorities, response and resolution targets) and how the organisation keeps it */}
          <Link to="/alerts/sla" className="btn-secondary flex items-center gap-2 text-sm"><ListChecks className="w-4 h-4" /> SLA policy</Link>
          <Link to="/alerts/sla/performance" className="btn-secondary flex items-center gap-2 text-sm"><Timer className="w-4 h-4" /> SLA performance</Link>
          {canDriftAudit && (
            <button onClick={triggerDriftAudit} disabled={auditing} className="btn-secondary flex items-center gap-2 text-sm disabled:opacity-60">
              <RefreshCw className={`w-4 h-4 ${auditing ? 'animate-spin' : ''}`} />
              {auditing ? 'Running audit…' : 'Run Drift Audit'}
            </button>
          )}
        </div>
      </div>

      {/* ── Open work by priority: the order the queue follows, each with its target (the SLA policy) and who owns it ── */}
      <section aria-label="Open alerts by priority" className="space-y-2">
        <div className="grid grid-cols-2 xl:grid-cols-4 gap-4">
          {(() => {
            const pol = slaPolicyRange(stats)
            const w = (k) => slaWindow(pol?.[k]) ?? '—'
            const tiers = stats?.by_tier ?? {}
            const un = stats?.by_tier_unassigned ?? {}
            return [
              { key: '1', label: 'P1 · Compromise', value: tiers[1], unowned: un[1], tone: 'text-red-400', hot: 'border-red-500/40',
                target: `Investigate within ${w('compromise')}`, open: () => { clearFilters(); setTier('1'); pickView('open') } },
              { key: '2', label: 'P2 · Exploited', value: tiers[2], unowned: un[2], tone: 'text-red-400', hot: 'border-red-500/40',
                target: `Fix within ${w('kev_exposed')} if internet-facing, ${w('kev')} otherwise`, open: () => { clearFilters(); setTier('2'); pickView('open') } },
              { key: '3', label: 'P3 · Fix', value: tiers[3], unowned: un[3], tone: 'text-orange-400', hot: 'border-dark-700',
                target: `Critical within ${w('critical')}, high within ${w('high')}`, open: () => { clearFilters(); setTier('3'); pickView('open') } },
              { key: 'late', label: 'Fixes past SLA', value: stats?.sla_breaches_fix, unowned: stats?.sla_breaches_fix_unassigned, tone: 'text-red-400', hot: 'border-red-500/40',
                target: stats ? `P1–P3 past their target · not counted here: ${fmtNum(stats.sla_breaches_review ?? 0)} P4 reviews past SLA` : '', open: () => { clearFilters(); pickView('overdue-fix') } },
            ].map(m => {
              const hot = (m.value ?? 0) > 0
              return (
                // a card with nothing in it opens nothing: an empty list behind a filter reads as "no alerts"
                <button key={m.key} type="button" onClick={m.open} disabled={!stats || !hot}
                  title={hot ? 'Open these alerts' : undefined}
                  className={`glass-card p-5 text-left transition-colors ${hot ? `hover:border-eagle-500/50 ${m.hot}` : 'cursor-default'}`}>
                  <p className="flex items-center gap-2.5 text-lg font-semibold text-dark-50"><span aria-hidden="true" className="trace-node" />{m.label}</p>
                  <p className={`mt-3 font-display text-[48px] font-semibold leading-none tabular-nums ${hot ? m.tone : 'text-dark-50'}`}>{stats ? fmtNum(m.value ?? 0) : '—'}</p>
                  {/* who owns it: unowned work is the first thing to fix in a queue */}
                  <p className={`mt-2.5 text-base font-semibold ${(m.unowned ?? 0) > 0 ? 'text-amber-400' : 'text-dark-300'}`}>
                    {!stats ? '' : !hot ? 'None open' : (m.unowned ?? 0) > 0 ? `${fmtNum(m.unowned)} unassigned` : 'All have an owner'}
                  </p>
                  <p className="mt-1 text-sm text-dark-300">{m.target}</p>
                </button>
              )
            })
          })()}
        </div>
        {stats && <p className="text-xs text-dark-400">
          {fmtNum(stats.open_total)} open: {fmtNum((stats.by_tier?.[1] ?? 0) + (stats.by_tier?.[2] ?? 0) + (stats.by_tier?.[3] ?? 0))} fixes (P1–P3) and {fmtNum(stats.by_tier?.[4] ?? 0)} reviews (P4: new devices and changes) · {fmtNum(stats.by_severity?.critical)} critical, {fmtNum(stats.by_severity?.high)} high
        </p>}
      </section>

      {/* ── Quick filters (the dashboard explains each category) ── */}
      <ConcernFilterBar counts={stats?.concerns} loading={!stats} active={view} policy={slaPolicyRange(stats)}
        onPick={(id) => pickTab(view === id ? 'open' : id)} />

      {/* ── Saved views ── */}
      <div className="flex gap-1 overflow-x-auto border-b border-dark-700 -mb-2">
        {VIEWS.filter(v => !v.concern && !v.hidden && (canUpdateAlert || v.id !== 'mine')).map(v => (
          <button key={v.id} onClick={() => pickTab(v.id)}
            className={`px-3 py-2 text-sm whitespace-nowrap border-b-2 transition-colors ${view === v.id
              ? 'border-eagle-500 text-eagle-400 font-medium'
              : 'border-transparent text-dark-400 hover:text-dark-200'}`}>
            {v.label}
            {v.id === 'overdue-fix' && (stats?.sla_breaches_fix ?? 0) > 0 && (
              <span className="ml-1.5 text-[11px] px-1.5 py-0.5 rounded-md bg-red-500/20 text-red-300">{fmtNum(stats.sla_breaches_fix)}</span>
            )}
            {v.id === 'overdue-review' && (stats?.sla_breaches_review ?? 0) > 0 && (
              <span className="ml-1.5 text-[11px] px-1.5 py-0.5 rounded-md bg-amber-500/15 text-amber-300">{fmtNum(stats.sla_breaches_review)}</span>
            )}
          </button>
        ))}
        {(activeView.concern || activeView.hidden) && (
          <span className="px-3 py-2 text-sm whitespace-nowrap border-b-2 border-eagle-500 text-eagle-400 font-medium inline-flex items-center gap-1.5">
            {activeView.label}
            <button onClick={() => pickView('open')} aria-label="Back to all open" className="text-dark-400 hover:text-dark-100"><X className="w-3.5 h-3.5" /></button>
          </span>
        )}
      </div>

      {/* ── Filters ── */}
      <div className="flex items-center gap-3 flex-wrap">
        <div className="relative">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-dark-400" />
          <input value={search} onChange={e => { setSearch(e.target.value); setPage(1) }}
            placeholder="Host, IP, CVE or package…" className="input-field text-sm py-1.5 pl-9 w-64" />
        </div>
        {/* the priorities the queue is ordered by (workers/src/lib/alertRank.ts tiers); severity still splits work within one */}
        <select value={tier} onChange={e => resetPage(setTier)(e.target.value)} className="input-field text-sm py-1.5 w-44" aria-label="Priority"
          title="P1 Compromise, P2 Exploited, P3 Fix, P4 Review (SLA policy explains each)">
          <option value="">All priorities</option>
          {Object.values(TIERS).map(t => (
            <option key={t.tier} value={t.tier}>{t.p} · {t.label}{stats?.by_tier ? ` (${fmtNum(stats.by_tier[t.tier] ?? 0)})` : ''}</option>
          ))}
        </select>
        <select value={severity} onChange={e => resetPage(setSeverity)(e.target.value)} className="input-field text-sm py-1.5 w-36">
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        {assetFilter && (
          <span className="inline-flex items-center gap-1.5 text-xs px-2 py-1 rounded-md border border-eagle-500/40 text-eagle-300 bg-eagle-500/10">
            <Server className="w-3 h-3" />Asset: {assetLabel}
            <button onClick={() => resetPage(setAssetFilter)(null)} aria-label="Remove asset filter"><X className="w-3 h-3" /></button>
          </span>
        )}
        {matchKind && (
          <span className="inline-flex items-center gap-1.5 text-xs px-2 py-1 rounded-md border border-eagle-500/40 text-eagle-300 bg-eagle-500/10">
            {matchKind.includes('watchlist') ? `Match kind: ${matchKind.replace(/,/g, ', ')}` : 'Watchlist hits left out'}
            <button onClick={() => resetPage(setMatchKind)('')} aria-label="Remove match kind filter"><X className="w-3 h-3" /></button>
          </span>
        )}
        {tierMax && (
          <span className="inline-flex items-center gap-1.5 text-xs px-2 py-1 rounded-md border border-eagle-500/40 text-eagle-300 bg-eagle-500/10">
            {tierMax === '1' ? 'P1 only' : `P1–P${tierMax} only`}{tierMax === '3' ? ' (reviews left out)' : ''}
            <button onClick={() => resetPage(setTierMax)('')} aria-label="Remove priority filter"><X className="w-3 h-3" /></button>
          </span>
        )}
        {excludeType && (
          <span className="inline-flex items-center gap-1.5 text-xs px-2 py-1 rounded-md border border-eagle-500/40 text-eagle-300 bg-eagle-500/10">
            Leaving out: {excludeType.split(',').map((t) => EVENT_TYPE_LABELS[t] ?? t).join(', ')}
            <button onClick={() => resetPage(setExcludeType)('')} aria-label="Remove the left-out types filter"><X className="w-3 h-3" /></button>
          </span>
        )}
        {pkgFilter && (
          <span className="inline-flex items-center gap-1.5 text-xs px-2 py-1 rounded-md border border-eagle-500/40 text-eagle-300 bg-eagle-500/10">
            Package: <span className="font-mono">{pkgFilter}</span>
            <button onClick={() => resetPage(setPkgFilter)('')} aria-label="Remove package filter"><X className="w-3 h-3" /></button>
          </span>
        )}
        {age && (
          <span className="inline-flex items-center gap-1.5 text-xs px-2 py-1 rounded-md border border-eagle-500/40 text-eagle-300 bg-eagle-500/10">
            {AGE_LABELS[age]}
            <button onClick={() => resetPage(setAge)('')} aria-label="Remove age filter"><X className="w-3 h-3" /></button>
          </span>
        )}
        {!activeView.params.event_type && !activeView.params.concern && (
          <select value={typeFilter} onChange={e => resetPage(setTypeFilter)(e.target.value)} className="input-field text-sm py-1.5 w-44">
            <option value="">All types</option>
            {TYPE_GROUPS.map(g => (
              <optgroup key={g.label} label={g.label}>
                {Object.entries(g.types).map(([v, hint]) => <option key={v} value={v} title={hint}>{EVENT_TYPE_LABELS[v]}</option>)}
              </optgroup>
            ))}
            {(activeView.params.status === 'closed' || RETIRED_TYPES.includes(typeFilter)) && (
              <optgroup label="No longer raised">
                {RETIRED_TYPES.map(v => <option key={v} value={v}>{EVENT_TYPE_LABELS[v]}</option>)}
              </optgroup>
            )}
          </select>
        )}
        <select value={deviceType} onChange={e => resetPage(setDeviceType)(e.target.value)} className="input-field text-sm py-1.5 w-36">
          <option value="">All devices</option>
          <option value="server">Server</option>
          <option value="workstation">Workstation</option>
          <option value="network">Network</option>
          <option value="iot">IoT</option>
          <option value="mobile">Mobile</option>
          <option value="unknown">Unknown</option>
        </select>
        <label className="flex items-center gap-1.5 text-sm text-dark-300 cursor-pointer">
          <input type="checkbox" checked={onlyExposed} onChange={e => resetPage(setOnlyExposed)(e.target.checked)} />
          <Globe className="w-3.5 h-3.5" /> Internet-facing
        </label>
        {lastVisit.current && (
          <label className="flex items-center gap-1.5 text-sm text-dark-300 cursor-pointer" title={`Since ${new Date(lastVisit.current).toLocaleString()}`}>
            <input type="checkbox" checked={onlyNew} onChange={e => resetPage(setOnlyNew)(e.target.checked)} />
            New since last visit
          </label>
        )}
        {filtersActive && (
          <button onClick={clearFilters} className="text-xs text-dark-400 hover:text-dark-200 underline underline-offset-2">Clear</button>
        )}
        <div className="ml-auto flex items-center gap-3">
          {!activeView.sort && (
            <select value={sort} onChange={e => resetPage(setSort)(e.target.value)} className="input-field text-sm py-1.5 w-40">
              <option value="priority">Sort: priority</option>
              <option value="time">Sort: last seen</option>
            </select>
          )}
          <span className="text-dark-400 text-sm">
            {`${total} ${view === 'cve' ? `vulnerable package${total === 1 ? '' : 's'}` : `alert${total === 1 ? '' : 's'}`}`}
          </span>
        </div>
      </div>

      {/* ── Bulk action bar ── */}
      {canBulk && selected.size > 0 && (
        <div className="glass-card px-4 py-2.5 flex items-center gap-2 flex-wrap border-eagle-500/40">
          <span className="text-sm text-dark-200 font-medium mr-2">{selected.size} selected</span>
          <AssignSelect assignees={assignees} value="" onChange={(v) => assign([...selected], v)} placeholder="Assign to…" />
          {['in_progress', 'resolved', 'false_positive', 'accepted_risk'].map(s => (
            <button key={s} onClick={() => requestStatus([...selected], s)} className="btn-secondary text-xs py-1.5 px-3">
              {ACTION_LABELS[s]}
            </button>
          ))}
          {canAdvisory && (
            <button onClick={() => triggerAdvisory([...selected])} className="btn-secondary text-xs py-1.5 px-3 flex items-center gap-1">
              <Zap className="w-3.5 h-3.5" /> Advisory
            </button>
          )}
          <button onClick={() => setSelected(new Set())} className="ml-auto text-xs text-dark-400 hover:text-dark-200">Clear selection</button>
        </div>
      )}

      {/* ── Queue ── */}
      <div className="glass-card overflow-x-auto">
        {loading ? (
          <div className="flex justify-center py-20">
            <div className="w-8 h-8 border-4 border-eagle-500/30 border-t-eagle-500 rounded-full animate-spin" />
          </div>
        ) : events.length > 0 ? (
          <table className="data-table">
            <thead>
              <tr>
                {canBulk && <th className="w-8"><input type="checkbox" checked={allOnPageSelected} onChange={toggleAll} aria-label="Select all" /></th>}
                <th title="P1 Compromise (threat intel seen on the device), P2 Exploited (CISA KEV or MyCERT), P3 Fix, P4 Review. The number is the risk score within the priority.">Priority</th>
                <th>Alert &amp; why it matters</th>
                <th>Evidence</th>
                <th>Asset</th>
                <th>CVSS / EPSS</th>
                <th>Seen / due</th>
                <th>Status</th>
                <th>Owner</th>
              </tr>
            </thead>
            <tbody>
              {events.map(e => (
                <tr key={e.event_id} onClick={() => setDetailId(e.event_id)}
                  className={`cursor-pointer ${detailId === e.event_id ? 'bg-eagle-500/5' : ''}`}>
                  {canBulk && (
                    <td onClick={ev => ev.stopPropagation()}>
                      <input type="checkbox" checked={selected.has(e.event_id)} onChange={() => toggleOne(e.event_id)} aria-label="Select alert" />
                    </td>
                  )}
                  <td>
                    <div className="flex flex-col items-start gap-1">
                      <PriorityTier score={e.priority_score} tier={e.tier} />
                      <SevBadge sev={e.severity} />
                    </div>
                  </td>
                  <td className="text-dark-200 text-xs min-w-[300px]">
                    <div className="flex items-center gap-1.5 text-sm text-dark-100 font-medium">
                      {isCtiHit(e) && <Crosshair className="w-3.5 h-3.5 text-accent-red" title="Threat-intel match" />}
                      {e.details?.kev && <span className="text-[11px] px-1.5 py-0.5 rounded border border-red-500/50 bg-red-500/15 text-red-300 font-semibold" title="Exploited in the wild: on CISA's Known Exploited Vulnerabilities list, or a MyCERT advisory says so">Exploited</span>}
                      {alertLabel(e)}
                    </div>
                    <div className="mt-1"><ReasonChips reasons={riskReasons(e)} max={4} /></div>
                    {e.has_advisory && <span className="inline-flex items-center gap-1.5 text-[11px] text-accent-green"><span className="h-1.5 w-1.5 rounded-full bg-accent-green" />advisory ready</span>}
                  </td>
                  <td className="font-mono text-xs text-accent-cyan max-w-[220px] truncate">
                    {isPackageAlert(e.details) ? (
                      <>
                        <span className="font-sans text-dark-200" title={renderDetail(e)}>
                          {e.details.package_name}{e.details.package_version ? ` ${e.details.package_version}` : ''}
                        </span>
                        <p className="text-dark-400 font-sans">
                          {e.details.cve_count} CVE{e.details.cve_count === 1 ? '' : 's'}
                          {e.details.top_cves?.[0] && <span className="font-mono"> · {e.details.top_cves[0].id}</span>}
                          {e.details.cve_count > 1 && <span className="text-dark-500">{` +${e.details.cve_count - 1}`}</span>}
                        </p>
                        <p className={`font-sans ${e.details.malware ? (e.details.malware_scope === 'version' ? 'text-red-400' : 'text-orange-400') : e.details.fix_to ? 'text-accent-green' : 'text-dark-500'}`}>
                          {e.details.malware ? (e.details.malware_scope === 'version' ? 'malware: remove it' : 'possible malware: check it')
                            : e.details.fix_to ? `→ ${e.details.fix_to}` : 'no fix yet'}
                        </p>
                      </>
                    ) : e.details?.cve_id ? (
                      <a href={`https://nvd.nist.gov/vuln/detail/${e.details.cve_id}`} target="_blank" rel="noreferrer"
                        onClick={ev => ev.stopPropagation()} className="hover:text-eagle-300 inline-flex items-center gap-1" title="View on NVD">
                        {e.details.cve_id}<ExternalLink className="w-3 h-3 opacity-60" />
                      </a>
                    ) : renderDetail(e)}
                    {e.details?.package_name && !isPackageAlert(e.details) && (
                      <p className="text-dark-400 font-sans">
                        {e.details.package_name}{e.details.package_version ? ` ${e.details.package_version}` : ''}
                        {affectedVersions(e.details).length > 1 && (
                          <span className="text-dark-500" title={`Affected versions installed: ${versionList(affectedVersions(e.details).map(v => v.version))}`}>
                            {` +${affectedVersions(e.details).length - 1} more`}
                          </span>
                        )}
                      </p>
                    )}
                  </td>
                  <td>
                    <div className="flex items-start gap-1.5">
                      <Server className="w-3.5 h-3.5 text-dark-400 flex-shrink-0 mt-0.5" />
                      <div className="min-w-0">
                        <div className="flex items-center gap-1">
                          <span className="text-sm text-dark-200 truncate max-w-[140px]">{e.asset_hostname || e.asset_ip || e.asset_id?.slice(0, 8)}</span>
                          {e.asset_internet_facing && <Globe className="w-3.5 h-3.5 text-accent-amber flex-shrink-0" title="Internet-facing" />}
                        </div>
                        <p className="font-mono text-[11px] text-dark-500">
                          {e.asset_hostname ? e.asset_ip : ''} {e.asset_device_type && <span className="capitalize font-sans">· {e.asset_device_type}</span>}
                          {e.asset_criticality != null && <span className={`font-sans ${e.asset_criticality >= 8 ? 'text-accent-red' : ''}`}> · {importanceLabel(e.asset_criticality).toLowerCase()} importance</span>}
                        </p>
                      </div>
                    </div>
                  </td>
                  <td className="font-mono text-xs whitespace-nowrap" title={isPackageAlert(e.details) ? 'Worst CVSS and highest EPSS among its CVEs' : undefined}>
                    {(() => {
                      // a package alert: its worst CVE's values; others carry max_cvss (vulnerable_service) or their own
                      const cvss = e.details?.max_cvss ?? e.details?.cvss_base_score
                      const epss = e.details?.max_epss ?? e.details?.epss_score
                      return (<>
                        {cvss != null ? <span style={{ color: cvssColor(cvss) }}>{cvss}</span> : '—'}
                        <span className="text-dark-500"> / </span>
                        {epss != null ? `${(epss * 100).toFixed(1)}%` : '—'}
                      </>)
                    })()}
                  </td>
                  <td className="text-xs text-dark-400 whitespace-nowrap">
                    <div title={`First seen ${new Date(e.first_seen).toLocaleString()}`}>{timeAgo(e.last_seen)}</div>
                    {e.occurrences > 1 && <div className="text-dark-500">×{e.occurrences} · since {timeAgo(e.first_seen)}</div>}
                    {(e.status === 'open' || e.status === 'in_progress') && <div className="mt-0.5"><DueLabel e={e} /></div>}
                  </td>
                  <td><StatusBadge status={e.status} note={e.resolution_note} /></td>
                  <td className="text-xs text-dark-300 whitespace-nowrap">
                    {/* the owner: the alert's assignee, else its advisory's (the Advisories page assigns the advisory) */}
                    {e.assignee_name ? <span className="inline-flex items-center gap-1"><User className="w-3 h-3" />{e.assignee_name}</span>
                      : e.advisory_assignee ? <span className="inline-flex items-center gap-1" title="Assigned on its advisory"><User className="w-3 h-3" />{e.advisory_assignee} <span className="text-dark-500">(advisory)</span></span>
                      : <span className="text-dark-500">Unassigned</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="text-center py-20 text-dark-400">
            <CheckCircle2 className="w-16 h-16 mx-auto mb-4 opacity-20" />
            <p className="text-lg font-medium mb-2">{view === 'closed' ? 'No closed alerts yet' : 'Queue is clear'}</p>
            <p className="text-sm">
              {filtersActive ? 'No alerts match these filters.' : view !== 'open' ? `Nothing in ${activeView.label}.` : 'Nothing needs attention in this view. Run scans, SBOMs or a drift audit to detect new issues.'}
            </p>
            {/* a way back to every open alert, so an empty list is never a dead end */}
            {(filtersActive || view !== 'open') && (
              <button type="button" onClick={() => { clearFilters(); pickView('open') }} className="btn-secondary mt-4 inline-flex text-sm">
                Clear filters and show all open alerts
              </button>
            )}
          </div>
        )}
      </div>

      {totalPages > 1 && (
        <div className="flex items-center justify-center gap-2">
          <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1} className="btn-secondary text-sm py-1 px-3 disabled:opacity-30">Previous</button>
          <span className="text-dark-400 text-sm">Page {page} of {totalPages}</span>
          <button onClick={() => setPage(p => Math.min(totalPages, p + 1))} disabled={page === totalPages} className="btn-secondary text-sm py-1 px-3 disabled:opacity-30">Next</button>
        </div>
      )}

      {/* ── Backlog shape: below the queue, the work itself comes first ── */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="glass-card p-6 xl:col-span-2">
          <h3 className="text-lg font-semibold text-dark-100 flex items-center gap-2">
            <Timer className="w-4 h-4 text-eagle-400" /> How long has open work been waiting?
          </h3>
          <p className="text-sm text-dark-400 mt-2 mb-5">
            Each alert has its own target, by priority and severity.
            {stats?.sla_breaches_fix > 0 && <> <button onClick={() => pickView('overdue-fix')} className="text-red-400 hover:underline">{fmtNum(stats.sla_breaches_fix)} fixes past SLA<ArrowRight aria-hidden="true" className="ml-1 inline h-3.5 w-3.5 align-[-3px]" /></button></>}
          </p>
          <AgingHeatmap aging={stats?.aging} overdue={stats?.aging_overdue} onCell={pickCell} />
        </div>

        <div className="glass-card p-6 flex flex-col">
          <h3 className="text-lg font-semibold text-dark-100 flex items-center gap-2">
            <TrendingUp className="w-4 h-4 text-eagle-400" /> Is the team keeping up?
          </h3>
          {(() => {
            const net = stats ? (stats.new_7d ?? 0) - (stats.resolved_7d ?? 0) : null
            const mttr = stats?.mttr_hours
            return (
              <>
                <div className="flex items-baseline gap-3 mt-5">
                  <span className={`text-5xl font-semibold tracking-tight tabular-nums ${net > 0 ? 'text-orange-400' : 'text-emerald-400'}`}>
                    {net == null ? '—' : `${net > 0 ? '+' : ''}${fmtNum(net)}`}
                  </span>
                  <span className="text-sm text-dark-300">{net == null ? '' : net > 0 ? 'backlog grew in 7 days' : net < 0 ? 'backlog shrank in 7 days' : 'backlog unchanged'}</span>
                </div>
                <p className="text-sm text-dark-400 mt-2">
                  {stats ? <>{fmtNum(stats.new_7d)} new · {fmtNum(stats.resolved_7d)} closed · {fmtNum(stats.by_status?.in_progress)} in progress
                    {mttr != null && <> · fixes take {mttr < 48 ? `${mttr}h` : `${Math.round(mttr / 24)}d`} on average</>}</> : ''}
                </p>
                <div className="mt-6 flex-1 min-h-[190px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={trendData} barGap={2} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
                      <CartesianGrid vertical={false} stroke="rgb(var(--dark-700))" />
                      <XAxis dataKey="date" tick={{ fill: 'rgb(var(--dark-400))', fontSize: 11 }} axisLine={false} tickLine={false} />
                      <YAxis allowDecimals={false} tick={{ fill: 'rgb(var(--dark-400))', fontSize: 11 }} axisLine={false} tickLine={false} />
                      <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={{ fill: 'rgb(var(--dark-700) / 0.3)' }} />
                      {/* the swatch carries the series colour; the label stays readable text in both themes */}
                      <Legend wrapperStyle={{ fontSize: 11 }} iconType="square" iconSize={9}
                        formatter={(value) => <span style={{ color: 'rgb(var(--dark-300))' }}>{value}</span>} />
                      <Bar name="New" dataKey="new" fill="rgb(var(--sev-high))" radius={[4, 4, 0, 0]} maxBarSize={14} />
                      <Bar name="Closed" dataKey="resolved" fill="rgb(var(--sev-low))" radius={[4, 4, 0, 0]} maxBarSize={14} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </>
            )
          })()}
        </div>
      </div>

      {detailId && (
        <AlertDrawer
          eventId={detailId}
          canUpdateAlert={canUpdateAlert}
          canAdvisory={canAdvisory}
          assignees={assignees}
          onClose={() => setDetailId(null)}
          onStatus={(status) => requestStatus([detailId], status)}
          onAssign={(v) => assign([detailId], v)}
          onAdvisory={() => triggerAdvisory([detailId])}
          onAssetAlerts={showAssetAlerts}
          onPackageAlerts={showPackageAlerts}
          onNavigate={(dir) => {
            const i = events.findIndex(e => e.event_id === detailId)
            const next = events[i + dir]
            if (next) setDetailId(next.event_id)
          }}
          reloadKey={events}
        />
      )}

      {action && (
        <CloseDialog
          count={action.count ?? action.ids.length}
          status={action.status}
          alerts={events.filter((e) => action.ids?.includes(e.event_id))}
          onCancel={() => setAction(null)}
          onConfirm={async (note) => {
            const ok = await runUpdate(action.ids, { status: action.status, note })
            if (ok) setAction(null)
          }}
        />
      )}
    </div>
  )
}

// ── Small pieces ───────────────────────────────────────────────
function AssignSelect({ assignees, value, onChange, placeholder = 'Unassigned' }) {
  return (
    <select value={value ?? ''} onChange={e => onChange(e.target.value)} onClick={e => e.stopPropagation()}
      className="input-field text-xs py-1.5 px-2 w-40">
      <option value="">{placeholder}</option>
      {assignees.map(a => <option key={a.user_id} value={a.user_id}>{a.username}</option>)}
    </select>
  )
}

// What accepting a drift alert moves into the drift baseline: only its own field (backend routes/events.ts
// acceptIntoBaseline), named for one alert
const DRIFT_ACCEPT_TYPES = new Set(['port_opened', 'port_closed', 'version_downgrade', 'version_upgrade', 'config_change'])
const ATTRIBUTE_WORDS = { hostname: 'The hostname', mac_address: 'The MAC address', internet_facing: 'Its exposure to the internet',
  device_type: 'The device type', firmware: 'The firmware', local_admins: 'Today\'s local administrators', os_version: 'The OS version' }
function acceptText(alerts) {
  const drift = alerts.filter((e) => DRIFT_ACCEPT_TYPES.has(e.event_type))
  if (!drift.length) return 'Accepting a risk is recorded in the audit log with your reason.'
  if (drift.length > 1) return `Each drift alert moves only its own change into its asset's drift baseline (${drift.length} alerts), so it stops alerting. Recorded in the audit log and the drift history.`
  const d = drift[0].details ?? {}
  const what = drift[0].event_type === 'port_opened' ? `Port ${d.port}`
    : ATTRIBUTE_WORDS[d.changed_attribute] ?? (drift[0].event_type.startsWith('version_') ? 'The OS version' : 'This change')
  return `${what} becomes part of the drift baseline, so it stops alerting; nothing else is accepted. Recorded in the audit log and the drift history.`
}

function CloseDialog({ count, status, alerts = [], onCancel, onConfirm }) {
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const hints = {
    resolved:       'What was done? e.g. "Upgraded openssl to 3.0.14, verified with rescan"',
    false_positive: 'Why is the detection wrong? e.g. "Port 8080 is the scanner\'s own proxy"',
    accepted_risk:  'Who approved it and why? e.g. "RDP required for vendor support, approved by IT lead, firewall-restricted"',
  }
  return (
    <div role="dialog" aria-modal="true" className="fixed inset-0 z-[55] bg-dark-950/70 flex items-center justify-center p-4" onClick={onCancel}>
      <div className="glass-card p-5 w-full max-w-md bg-dark-800" onClick={e => e.stopPropagation()}>
        <h3 className="text-dark-50 font-semibold mb-1">{ACTION_LABELS[status]}{count > 1 ? ` — ${count} alerts` : ''}</h3>
        <p className="text-xs text-dark-400 mb-3">
          {status === 'accepted_risk'
            ? acceptText(alerts)
            : 'A note is required and is recorded in the audit log.'}
        </p>
        <textarea value={note} onChange={e => setNote(e.target.value)} rows={4} autoFocus
          placeholder={hints[status]} className="input-field w-full text-sm" />
        <div className="flex justify-end gap-2 mt-4">
          <button onClick={onCancel} className="btn-secondary text-sm py-1.5">Cancel</button>
          <button disabled={note.trim().length < 3 || busy}
            onClick={async () => { setBusy(true); await onConfirm(note.trim()); setBusy(false) }}
            className="btn-primary text-sm py-1.5 disabled:opacity-40">
            {busy ? 'Saving…' : 'Confirm'}
          </button>
        </div>
      </div>
    </div>
  )
}

// ── Detail drawer: everything needed to decide, without leaving the queue ──
function AlertDrawer({ eventId, canUpdateAlert, canAdvisory, assignees, onClose, onStatus, onAssign, onAdvisory, onAssetAlerts, onPackageAlerts, onNavigate, reloadKey }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    let cancelled = false
    setError(null)
    client.get(`/events/${eventId}`)
      .then(r => { if (!cancelled) setData(r.data) })
      .catch(() => { if (!cancelled) setError('Could not load this alert.') })
    return () => { cancelled = true }
  }, [eventId, reloadKey])

  useEffect(() => {
    const onKey = (e) => {
      // Don't hijack typing in the note dialog or filters
      if (e.target.closest?.('input, textarea, select, [role="dialog"]')) return
      if (e.key === 'Escape') onClose()
      if (e.key === 'j' || e.key === 'ArrowDown') onNavigate(1)
      if (e.key === 'k' || e.key === 'ArrowUp') onNavigate(-1)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose, onNavigate])

  const e = data && data.event_id === eventId ? data : null
  const guide = e ? playbook({ ...e, asset_internet_facing: e.asset?.is_internet_facing }) : null
  const isOpen = e && (e.status === 'open' || e.status === 'in_progress')
  const d = e?.details ?? {}

  return (
    <div className="fixed inset-0 z-50 flex justify-end" onClick={onClose}>
      <div className="absolute inset-0 bg-dark-950/70" />
      <aside className="relative w-full max-w-xl h-full overflow-y-auto bg-dark-900 border-l border-dark-700 shadow-float"
        onClick={ev => ev.stopPropagation()}>
        <div className="sticky top-0 z-10 bg-dark-900/95 border-b border-dark-700 px-5 py-3 flex items-center gap-2">
          <button onClick={() => onNavigate(-1)} className="p-1 rounded hover:bg-dark-700 text-dark-400" title="Previous (k)"><ChevronLeft className="w-4 h-4" /></button>
          <button onClick={() => onNavigate(1)} className="p-1 rounded hover:bg-dark-700 text-dark-400" title="Next (j)"><ChevronRight className="w-4 h-4" /></button>
          <span className="text-xs text-dark-500 ml-1">j / k to move · Esc to close</span>
          <button onClick={onClose} className="ml-auto p-1 rounded hover:bg-dark-700 text-dark-400" aria-label="Close"><X className="w-5 h-5" /></button>
        </div>

        {error && <p className="p-5 text-accent-red text-sm">{error}</p>}
        {!e && !error && (
          <div className="flex justify-center py-20">
            <div className="w-8 h-8 border-4 border-eagle-500/30 border-t-eagle-500 rounded-full animate-spin" />
          </div>
        )}

        {e && (
          <div className="p-5 space-y-5">
            {/* Title */}
            <div>
              <div className="flex items-center gap-2 flex-wrap mb-2">
                <SevBadge sev={e.severity} />
                <StatusBadge status={e.status} note={e.resolution_note} />
                {e.asset?.is_internet_facing && (
                  <span className="text-xs px-2 py-0.5 rounded-md border border-amber-500/30 bg-amber-500/10 text-amber-400 inline-flex items-center gap-1">
                    <Globe className="w-3 h-3" />internet-facing{e.asset.internet_facing_confirmed ? '' : ' (inferred)'}
                  </span>
                )}
              </div>
              <h2 className="text-lg font-semibold text-dark-50">{alertLabel(e)} — <span className="font-mono text-accent-cyan">{renderDetail(e)}</span></h2>
              <p className="text-xs text-dark-400 mt-1">
                First seen {new Date(e.first_seen).toLocaleString()} · last seen {timeAgo(e.last_seen)}
                {e.occurrences > 1 ? ` · detected ${e.occurrences}×` : ''}
                {e.reopen_count > 0 ? ` · reopened ${e.reopen_count}×, the SLA clocks restarted ${timeAgo(e.reopened_at)}` : ''}
              </p>
              {(e.tier || e.due_at) && (
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <PriorityTier score={e.priority_score} tier={e.tier} />
                  <DueLabel e={e} />
                  {/* the response SLA, once met: when a person first acted (workers/src/routes/events.ts) */}
                  {e.acknowledged_at && <span className="text-[11px] text-emerald-400" title={new Date(e.acknowledged_at).toLocaleString()}>Responded {timeAgo(e.acknowledged_at)}</span>}
                  {/* estimated hands-on work, and how long this kind takes here (workers/src/services/fixTime.ts) */}
                  {e.effort && (
                    <span className="text-[11px] text-dark-400" title={e.effort.label}>
                      ~{workText(e.effort.hours)} of work
                      {e.expected_resolve && ` · usually resolved here in ${hoursText(e.expected_resolve.median_hours)} (median of ${e.expected_resolve.resolved})`}
                    </span>
                  )}
                </div>
              )}
            </div>

            <WhyAlert event={e} />

            {/* PDPA: a possible compromise may be a personal data breach (components/frameworks/BreachNotice.jsx) */}
            <BreachNotice event={e} />

            {/* Next step */}
            {guide && (
              <div className="rounded-lg border border-eagle-500/30 bg-eagle-500/5 p-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-eagle-300 mb-1">
                  <Lightbulb className="w-4 h-4" /> {tr('Next step', 'Langkah seterusnya')}
                  {/* the resolution SLA when the server sent one; the playbook's own hint otherwise */}
                  {!e.due_at && <span className="ml-auto text-[11px] font-mono px-1.5 py-0.5 rounded bg-dark-800 text-dark-200">{urgencyLabel(guide.urgency)}</span>}
                </div>
                <p className="text-sm text-dark-200">{guide.text}</p>
              </div>
            )}

            {/* Actions */}
            {canUpdateAlert && (
              <div className="flex items-center gap-2 flex-wrap">
                <AssignSelect assignees={assignees} value={e.assigned_to} onChange={onAssign} />
                {isOpen ? (
                  <>
                    {e.status === 'open' && <button onClick={() => onStatus('in_progress')} className="btn-secondary text-xs py-1.5 px-3">Start work</button>}
                    <button onClick={() => onStatus('resolved')} className="btn-primary text-xs py-1.5 px-3">Resolve</button>
                    <button onClick={() => onStatus('false_positive')} className="btn-secondary text-xs py-1.5 px-3">False positive</button>
                    <button onClick={() => onStatus('accepted_risk')} className="btn-secondary text-xs py-1.5 px-3">
                      {DRIFT_TYPES.has(e.event_type) ? 'Accept change' : 'Accept risk'}
                    </button>
                  </>
                ) : (
                  <button onClick={() => onStatus('open')} className="btn-secondary text-xs py-1.5 px-3">Reopen</button>
                )}
              </div>
            )}
            {e.resolution_note && (
              <p className="text-xs text-dark-300 bg-dark-800 rounded p-2"><span className="text-dark-500">Note: </span>{e.resolution_note}</p>
            )}

            {/* Evidence */}
            <Section icon={Shield} title="Evidence">
              {isPackageAlert(d) ? (
                <KV rows={[
                  ['Package', `${d.package_name}${d.package_type ? ` (${d.package_type})` : ''}`],
                  // a distribution source package: the binaries one upgrade of it fixes
                  (d.binary_packages ?? []).length > 1 || (d.binary_packages?.[0] && d.binary_packages[0].name !== d.package_name)
                    ? ['Installed as', <span className="block">{d.binary_packages.map(b => b.name).join(', ')}
                        <span className="block text-dark-400 text-xs">one upgrade of {d.package_name} fixes them together</span></span>]
                    : null,
                  ['Installed', (d.installed_versions ?? []).length > 1
                    ? <span className="block space-y-0.5">{d.installed_versions.map(v => (
                        <span key={v.version} className="block">{v.version}<span className="text-dark-400"> · {v.cves} CVE{v.cves === 1 ? '' : 's'}</span></span>
                      ))}</span>
                    : d.package_version],
                  ['CVEs', `${d.cve_count} known${d.kev_count ? ` · ${d.kev_count} exploited in the wild (CISA KEV / MyCERT)` : ''}${d.cti_count && d.cti_count !== d.kev_count ? ` · ${d.cti_count} named by threat intel` : ''}`],
                  ['Fix', d.malware
                    ? (d.malware_scope === 'version'
                      ? <span className="text-red-400">Known malware: remove the package (there is no fixed version of malware)</span>
                      : <span className="text-orange-400">Possible malware (name match): check where it is installed, its publisher and signature before removing anything</span>)
                    : d.fix_to
                    ? <span className="text-accent-green">Upgrade to {d.fix_to}<span className="text-dark-400"> · fixes {d.fixable_count} of {d.cve_count}{d.no_fix_count ? `; ${d.no_fix_count} have no fix yet` : ''}</span></span>
                    : <span className="text-dark-300">No fixed version published yet</span>],
                  d.ai_triage && [isRuleTriage(d.ai_triage) ? 'Rule check' : 'AI triage', <span className="block">
                      {isRuleTriage(d.ai_triage)
                        ? (AI_EXPLOITABILITY[d.ai_triage.exploitability] ?? d.ai_triage.exploitability).replace(/^AI:/, 'Rule:')
                        : (AI_EXPLOITABILITY[d.ai_triage.exploitability] ?? d.ai_triage.exploitability)}
                      <span className="text-dark-400"> · {d.ai_triage.confidence} confidence{d.ai_triage.justification ? ` · ${d.ai_triage.justification.replace(/_/g, ' ')}` : ''}</span>
                      <span className="block text-dark-300">{d.ai_triage.reason}</span>
                      {isRuleTriage(d.ai_triage)
                        ? <span className="block text-dark-400">From this device's inventory and UMEagleEye's package knowledge, checked again on every scan. Ranked as a review, never closed.</span>
                        : <span className="block text-dark-400">{d.ai_triage.model}, {String(d.ai_triage.at ?? '').slice(0, 10)}
                            {d.ai_triage.cve_count !== d.cve_count ? ` · judged on ${d.ai_triage.cve_count} CVEs, the package has ${d.cve_count} now` : ''}</span>}
                    </span>],
                  d.max_cvss != null && ['Worst CVSS', <span style={{ color: cvssColor(d.max_cvss) }}>{d.max_cvss}</span>],
                  d.max_epss != null && ['Highest EPSS', `${(d.max_epss * 100).toFixed(1)}% chance of exploitation in 30 days`],
                  e.cwes?.length > 0 && ['Weaknesses', e.cwes.map(w => w.id).join(', ')],
                  Array.isArray(d.ti_event_titles) && d.ti_event_titles.length > 0 && ['Threat-intel events', d.ti_event_titles.join(' · ')],
                  e.composite_risk_score != null && ['Risk score', `${e.composite_risk_score} (its riskiest CVE)`],
                ]} />
              ) : (
              <KV rows={[
                d.cve_id && ['CVE', <a href={`https://nvd.nist.gov/vuln/detail/${d.cve_id}`} target="_blank" rel="noreferrer" className="text-accent-cyan hover:underline">{d.cve_id}</a>],
                d.package_name && ['Package', `${d.package_name} ${d.package_version ?? ''}`],
                e.cwes?.length > 0 && ['Weakness', <span className="space-y-0.5 block">{e.cwes.map(w => (
                  <span key={w.id} className="block">
                    {/^CWE-\d+$/.test(w.id)
                      ? <a href={`https://cwe.mitre.org/data/definitions/${w.id.slice(4)}.html`} target="_blank" rel="noreferrer" className="text-accent-cyan hover:underline">{w.id}</a>
                      : w.id}
                    {w.name && <span className="text-dark-300"> {w.name}</span>}
                  </span>
                ))}</span>],
                affectedVersions(d).length <= 1 && Array.isArray(d.fix_versions) && d.fix_versions.length > 0 && ['Fixed in', d.fix_versions.join(', ')],
                affectedVersions(d).length > 1 && ['Installed versions', <span className="block space-y-0.5">
                  {affectedVersions(d).map(v => (
                    <span key={v.version} className="block">
                      {v.version}
                      <span className="text-dark-400">{fixFor(v.version, v.fix_versions) ? ` · upgrade to ${fixFor(v.version, v.fix_versions)}` : ' · no fix published'}</span>
                    </span>
                  ))}
                  <span className="block text-dark-500 font-sans">All of them are affected; the alert closes when none is left.</span>
                </span>],
                d.cvss_base_score != null && ['CVSS', d.cvss_base_score],
                d.epss_score != null && ['EPSS', `${(d.epss_score * 100).toFixed(1)}% chance of exploitation in 30 days`],
                d.kev && ['Exploited in the wild', <a href={`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${d.cve_id}`} target="_blank" rel="noreferrer" className="text-red-300 hover:underline">Yes, on CISA's Known Exploited Vulnerabilities list</a>],
                d.advisory_id && d.advisory_id !== d.cve_id && ['Advisory', d.advisory_id],
                Array.isArray(d.ti_event_titles) && d.ti_event_titles.length > 0 && ['Threat-intel events', d.ti_event_titles.join(' · ')],
                e.event_type === 'cti_match' && d.observed && ['Matched', d.match_kind === 'sighting'
                  ? (d.matched_on === 'process'
                    ? `Running program: ${d.process ?? 'name unknown'} (file hash ${d.indicator_value})`
                    : `${d.matched_on === 'connection' ? 'Connection' : 'DNS lookup'}: ${d.observed}${d.port ? `:${d.port}` : ''}`)
                  : `${d.matched_on === 'ip' ? 'Public IP' : d.matched_on === 'hostname' ? 'Hostname' : d.matched_on === 'package' ? 'SBOM package' : 'Installed software'}: ${d.observed}`],
                d.match_kind === 'sighting' && d.process && ['Program', d.process],
                d.match_kind === 'sighting' && ['Contacts', `${(d.count ?? 1).toLocaleString()} (seen by ${(d.seen_via ?? [d.matched_on]).map(v => (v === 'dns' ? 'DNS answers' : 'the connection table')).join(' and ')})`],
                d.match_kind === 'sighting' && d.first_seen_at && ['First contact', new Date(d.first_seen_at).toLocaleString()],
                d.match_kind === 'sighting' && d.last_seen_at && ['Last contact', new Date(d.last_seen_at).toLocaleString()],
                d.match_kind === 'malicious_package' && ['Package', `${d.package_name} ${d.package_version} (${d.ecosystem})`],
                d.match_kind === 'malicious_package' && Array.isArray(d.advisory_ids) && d.advisory_ids.length > 0 && ['Published as malware', <span>{d.advisory_ids.map((id, n) => (
                  <span key={id}>{n > 0 && ', '}<a href={`https://osv.dev/vulnerability/${encodeURIComponent(id)}`} target="_blank" rel="noreferrer" className="text-red-300 hover:underline">{id}</a></span>
                ))}{d.summary ? ` · ${d.summary}` : ''}</span>],
                e.event_type === 'cti_match' && d.match_kind !== 'malicious_package' && d.indicator_value && ['Indicator', `${d.indicator_type}: ${d.indicator_value}`],
                e.event_type === 'cti_match' && Array.isArray(d.sources) && d.sources.length > 0 && ['Listed by', d.sources.join(', ')],
                e.event_type === 'cti_match' && Array.isArray(d.shared_by) && d.shared_by.length > 0 && ['Shared by', `${d.shared_by.join(', ')} (an event they share with all tenants)`],
                e.event_type === 'os_patch_missing' && d.platform === 'linux' && ['Distribution', d.product ?? '—'],
                e.event_type === 'os_patch_missing' && d.platform === 'linux' && [`Waiting (${d.updates})`, <span className="block space-y-0.5">
                  {(d.packages ?? []).map(p => (
                    <span key={p.name} className="block font-mono text-xs">{p.name}{p.installed ? <span className="text-dark-400"> {p.installed} → </span> : ' '}{p.available ?? ''}{p.advisory && <span className="text-dark-400"> · {p.advisory}{p.severity ? ` (${p.severity})` : ''}</span>}</span>
                  ))}
                  {d.updates > (d.packages ?? []).length && <span className="block text-dark-400 text-xs">and {d.updates - (d.packages ?? []).length} more</span>}
                </span>],
                e.event_type === 'os_patch_missing' && d.platform === 'linux' && d.restart_pending && ['Restart', 'A restart is pending: updates already installed are not active yet'],
                e.event_type === 'os_patch_missing' && d.platform !== 'linux' && ['Windows', `${d.product ?? '—'}`],
                e.event_type === 'os_patch_missing' && d.platform !== 'linux' && ['Installed build', d.build],
                e.event_type === 'os_patch_missing' && d.latest_build && ['Latest build', d.kb
                  ? <span>{d.latest_build} · <a href={`https://support.microsoft.com/help/${d.kb}`} target="_blank" rel="noreferrer" className="text-accent-cyan hover:underline">KB{d.kb}</a></span>
                  : d.latest_build],
                e.event_type === 'os_patch_missing' && d.cves > 0 && ['Missing fixes', `${Number(d.cves).toLocaleString()} CVEs · ${d.critical ?? 0} critical · ${d.exploited ?? 0} exploited in the wild`],
                e.event_type === 'os_patch_missing' && d.behind_since && ['Behind since', `${new Date(d.behind_since).toLocaleDateString()} (fixes released then)`],
                e.event_type === 'os_patch_missing' && d.patch_status === 'unsupported' && ['Support', <span className="text-red-300">{d.reason ?? 'No longer receives security updates'}</span>],
                e.event_type === 'security_baseline' && ['Baseline', `${d.percent}% of checks passed (${d.passed} of ${d.judged}) · target ${d.target}% · ${osLabel(d.os)}`],
                e.event_type === 'security_baseline' && Array.isArray(d.failed_checks) && d.failed_checks.length > 0 && [`Failed (${d.failed_checks.length})`, <span className="block space-y-0.5">
                  {d.failed_checks.map(c => (
                    <span key={c.id} className="block">{c.label}{c.found && <span className="text-dark-400"> · found: {c.found}</span>}</span>
                  ))}
                </span>],
                e.event_type === 'security_baseline' && (e.asset_id ?? e.asset?.asset_id) && ['How to fix', <Link to={`/inventory/${e.asset_id ?? e.asset?.asset_id}#security-baseline`} className="text-accent-cyan hover:underline">Each check's fix and its RMiT requirement on the asset page</Link>],
                e.event_type === 'vulnerable_service' && ['Service', `${d.vendor ? `${d.vendor} ` : ''}${d.product ?? '—'}${d.version ? ` ${d.version}` : ''} on port ${d.port}`],
                e.event_type === 'vulnerable_service' && d.seen && ['Banner', d.seen],
                e.event_type === 'vulnerable_service' && ['Confidence', d.distro ? `Version from the network banner; ${d.distro} may have backported the fixes` : 'Version from the network banner'],
                e.event_type === 'vulnerable_service' && d.outside_sbom && ['SBOM', "Not in this device's SBOM at this version: probably a container or a program installed outside the package manager"],
                e.event_type === 'vulnerable_service' && Array.isArray(d.cves) && d.cves.length > 0 && [`CVEs (${d.cve_count}${d.cve_count > d.cves.length ? `, worst ${d.cves.length} shown` : ''})`, <span className="block space-y-0.5">
                  {d.cves.map(c => (
                    <span key={c.id} className="block">
                      <a href={`https://nvd.nist.gov/vuln/detail/${c.id}`} target="_blank" rel="noreferrer" className="text-accent-cyan hover:underline">{c.id}</a>
                      <span className="text-dark-400">{c.cvss != null ? ` · CVSS ${c.cvss}` : ''}</span>
                      {c.kev && <span className="text-red-300"> · exploited in the wild</span>}
                    </span>
                  ))}
                </span>],
                e.event_type === 'exposure' && d.title && ['Finding', d.title],
                e.event_type === 'exposure' && d.evidence?.realm && ['Login realm', d.evidence.realm],
                e.event_type === 'exposure' && d.evidence?.title && ['Page title', d.evidence.title],
                e.event_type === 'exposure' && d.evidence?.not_after && ['Certificate', `${d.evidence.subject ? `${d.evidence.subject} · ` : ''}valid until ${new Date(d.evidence.not_after).toLocaleDateString()}${d.evidence.days_left != null ? ` (${d.evidence.days_left < 0 ? `expired ${-d.evidence.days_left} days ago` : `${d.evidence.days_left} days left`})` : ''}`],
                e.event_type === 'exposure' && d.evidence?.security && ['RDP security', d.evidence.security],
                e.event_type === 'exposure' && d.evidence?.dialect && ['SMB', `${d.evidence.dialect}, signing not required`],
                e.event_type === 'exposure' && d.fix && ['How to fix', d.fix],
                e.composite_risk_score != null && ['Risk score', e.composite_risk_score],
                d.port != null && ['Port', `${d.port}/${d.protocol ?? 'tcp'}${RISKY_PORTS[d.port] ? ` — ${RISKY_PORTS[d.port]}` : ''}`],
                d.port != null && serviceOn(e.asset, d.port) && ['Service', serviceOn(e.asset, d.port)],
                d.from != null && ['Before', String(d.from)],
                d.to != null && ['After', String(d.to)],
                d.mac && ['MAC', d.mac],
                d.source && ['Detected by', d.source.replace('_', ' ')],
              ]} />
              )}
              {d.description && <p className="text-xs text-dark-400 mt-2 leading-relaxed">{d.description}</p>}
              {e.event_type === 'os_patch_missing' && d.cves > 0 && <WindowsCveList eventId={e.event_id} />}
              {e.event_type === 'cve_detected' && isPackageAlert(d) && <PackageCveList eventId={e.event_id} copies={(d.installed_versions ?? []).length} />}
              {d.package_name && (
                <button onClick={() => onPackageAlerts(d.package_name)} className="text-xs text-eagle-400 hover:underline mt-2">
                  All open alerts for {d.package_name}<ArrowRight aria-hidden="true" className="ml-1 inline h-3.5 w-3.5 align-[-3px]" />
                </button>
              )}
            </Section>

            {/* Asset */}
            {e.asset && (
              <Section icon={Server} title="Asset">
                <KV rows={[
                  ['Host', `${e.asset.hostname ?? '—'} (${e.asset.ip_address})`],
                  ['Type', <span className="capitalize">{e.asset.device_type}</span>],
                  ['Importance', importanceLabel(e.asset.criticality_score)],
                  e.asset.owner && ['Owner', e.asset.owner],
                  (e.asset.os_name || e.asset.os_version) && ['OS', `${e.asset.os_name ?? ''} ${e.asset.os_version ?? ''}`],
                  (e.asset.mac_address || e.asset.hardware_vendor) && ['Hardware', `${e.asset.hardware_vendor ?? 'Unknown vendor'} ${e.asset.mac_address ? `· ${e.asset.mac_address}` : ''}`],
                  e.asset.snmp_sysdescr && ['SNMP', `${String(e.asset.snmp_sysdescr).slice(0, 120)}${e.asset.snmp_interfaces ? ` · ${e.asset.snmp_interfaces} interfaces` : ''}`],
                  ['Open ports', e.asset.ports.length ? (
                    <span className="font-mono">{e.asset.ports.map(p => (
                      <span key={p} className={RISKY_PORTS[p] ? 'text-accent-amber' : ''}>{p}{RISKY_PORTS[p] ? `(${RISKY_PORTS[p]})` : ''} </span>
                    ))}</span>) : '—'],
                  ['Last scanned', e.asset.last_scanned ? `${timeAgo(e.asset.last_scanned)} (${e.asset.source?.replace('scan_', '')})` : 'never'],
                ]} />
                <div className="flex items-center gap-4 mt-2">
                  <Link to={assetHref(e.asset.asset_id)} className="text-xs text-eagle-400 hover:underline">Open asset<ArrowRight aria-hidden="true" className="ml-1 inline h-3.5 w-3.5 align-[-3px]" /></Link>
                  <button onClick={() => onAssetAlerts(e.asset)} className="text-xs text-eagle-400 hover:underline">All alerts on this asset<ArrowRight aria-hidden="true" className="ml-1 inline h-3.5 w-3.5 align-[-3px]" /></button>
                </div>
              </Section>
            )}

            {/* Blast radius */}
            <Section icon={Link2} title={`Related assets (${e.related_assets.length})`}>
              {e.related_assets.length === 0
                ? <p className="text-xs text-dark-500">No mapped relationships. Check the topology view if this host is shared infrastructure.</p>
                : <ul className="space-y-1">{e.related_assets.map((r, i) => (
                    <li key={i} className="text-xs text-dark-300 flex items-center gap-2">
                      <span className="text-dark-500 w-16">{r.direction === 'outbound' ? <ArrowRight aria-label="outbound" className="mr-1 inline h-3 w-3 align-[-2px]" /> : <ArrowLeft aria-label="inbound" className="mr-1 inline h-3 w-3 align-[-2px]" />}{r.relationship.replace(/_/g, ' ')}</span>
                      {r.asset_id
                        ? <Link to={assetHref(r.asset_id)} className="text-eagle-300 hover:underline">{r.hostname ?? r.ip}</Link>
                        : <span>{r.hostname ?? r.ip}</span>}
                      <span className="text-dark-500 capitalize">{r.device_type}</span>
                    </li>
                  ))}</ul>}
            </Section>

            {/* Threat intel */}
            {e.cti_indicators.length > 0 && (
              <Section icon={Crosshair} title="Threat intelligence">
                <ul className="space-y-1.5">{e.cti_indicators.map((i, n) => (
                  <li key={n} className="text-xs text-dark-300">
                    <span className="font-mono text-accent-red">{i.value}</span>{' '}
                    <span className="text-dark-500">({i.type}, {i.event_title ? `event "${i.event_title}"` : i.source}{i.shared_by ? `, shared by ${i.shared_by}` : ''})</span>
                    {i.family && <div className="text-dark-400">Malware family: {i.family}{i.attack_software ? ` (ATT&CK ${i.attack_software}, ${i.technique_count} techniques)` : ''}</div>}
                    {i.techniques?.length > 0 && <TechniqueChips list={i.techniques} />}
                  </li>
                ))}</ul>
              </Section>
            )}

            {/* An exploited CVE in MITRE ATT&CK */}
            {e.attack_kev && (
              <Section icon={Crosshair} title="How attackers use it (ATT&CK)">
                <div className="space-y-1.5 text-xs text-dark-300">
                  <p className="text-dark-400">For {e.attack_kev.cves.join(', ')}, on CISA&apos;s list of exploited vulnerabilities:</p>
                  {e.attack_kev.exploit.length > 0 && <div><span className="text-dark-400">Exploited through: </span><TechniqueChips list={e.attack_kev.exploit} /></div>}
                  {e.attack_kev.impact.length > 0 && <div><span className="text-dark-400">Leads to: </span><TechniqueChips list={e.attack_kev.impact} /></div>}
                  <p className="text-[11px] text-dark-500">Source: {e.attack_kev.source}</p>
                </div>
              </Section>
            )}

            {/* An exposure or a vulnerable service: how the weakness is used (lib/exposureAttack.ts) */}
            {e.attack_exposure && (
              <Section icon={Crosshair} title="How attackers use it (ATT&CK)">
                <ul className="space-y-1.5 text-xs text-dark-300">
                  {e.attack_exposure.techniques.map((t) => (
                    <li key={t.id}>
                      <a href={`https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/`} target="_blank" rel="noreferrer"
                        className="px-1.5 py-0.5 rounded bg-dark-700/60 text-dark-200 hover:text-eagle-400">
                        <span className="font-mono">{t.id}</span> {t.name}
                      </a>
                      <span className="text-dark-400">: {t.why}</span>
                    </li>
                  ))}
                </ul>
                <p className="text-[11px] text-dark-500 mt-1.5">Source: {e.attack_exposure.source}</p>
              </Section>
            )}

            {/* Advisory */}
            <Section icon={Zap} title="AI advisory">
              {e.advisory ? (
                <div className="space-y-2">
                  <p className="text-sm text-dark-200">{e.advisory.summary}</p>
                  <AdvisoryBody text={e.advisory.recommended_action} compact />
                  <Link to="/advisories" state={{ openAdvisoryId: e.advisory.advisory_id }} className="text-xs text-eagle-400 hover:underline">Open this advisory<ArrowRight aria-hidden="true" className="ml-1 inline h-3.5 w-3.5 align-[-3px]" /></Link>
                </div>
              ) : canAdvisory ? (
                <button onClick={onAdvisory} className="btn-secondary text-xs py-1.5 px-3 flex items-center gap-1"><Zap className="w-3.5 h-3.5" /> Generate advisory</button>
              ) : <p className="text-xs text-dark-500">No advisory yet.</p>}
            </Section>

            {/* Audit trail */}
            {e.history.length > 0 && (
              <Section icon={History} title="Activity">
                <ul className="space-y-1.5">{e.history.map((h, i) => (
                  <li key={i} className="text-xs text-dark-400">
                    <span className="text-dark-200">{historyActor(h)}</span> changed {h.previous?.status} → <span className="text-dark-200">{h.next?.status}</span>
                    {h.next?.note && <span className="text-dark-300"> — “{h.next.note}”</span>}
                    <span className="text-dark-500"> · {timeAgo(h.at)}</span>
                  </li>
                ))}</ul>
              </Section>
            )}
          </div>
        )}
      </aside>
    </div>
  )
}

const assetHref = (id) => `/inventory/${encodeURIComponent(id)}`

function serviceOn(asset, port) {
  const s = asset?.services?.find(x => Number(x.port) === Number(port))
  if (!s) return null
  return [s.service, s.product, s.version].filter(Boolean).join(' ') || null
}

// ATT&CK techniques as chips: documented ones plain, inferred ones (from the malware's kind or the
// indicator's role, backend lib/malwareKind.ts) dashed and marked
function TechniqueChips({ list }) {
  return (
    <span className="mt-1 inline-flex flex-wrap gap-1 align-middle">
      {list.map((t) => (
        <span key={t.id} title={t.how === 'inferred' ? 'Inferred from the kind of malware or the indicator\'s role, not documented in ATT&CK for this family' : t.name ?? t.id}
          className={`rounded border px-1.5 py-0.5 text-[11px] ${t.how === 'inferred' ? 'border-dashed border-dark-600 text-dark-400' : 'border-dark-600 bg-dark-800 text-dark-200'}`}>
          <span className="font-mono">{t.id}</span>{t.name ? ` ${t.name}` : ''}{t.how === 'inferred' ? ' · inferred' : ''}
        </span>
      ))}
    </span>
  )
}

function Section({ icon: Icon, title, children }) {
  return (
    <section>
      <h3 className="text-xs uppercase tracking-wide text-dark-400 font-semibold flex items-center gap-1.5 mb-2">
        <Icon className="w-3.5 h-3.5" />{title}
      </h3>
      {children}
    </section>
  )
}

function KV({ rows }) {
  return (
    <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1 text-xs">
      {rows.filter(Boolean).map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-dark-500">{k}</dt>
          <dd className="text-dark-200 break-words">{v}</dd>
        </div>
      ))}
    </dl>
  )
}
