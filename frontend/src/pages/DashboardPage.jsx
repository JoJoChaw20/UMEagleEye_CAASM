import { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { AlertTriangle, ArrowLeft, RefreshCw } from 'lucide-react'
import SectionHeader from '../components/ui/SectionHeader'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import TenantSelector from '../components/common/TenantSelector'
import DataHealth, { MonitoringAcrossTenants, monitoringStatus } from '../components/dashboard/DataHealth'
import SecurityOverview from '../components/dashboard/SecurityOverview'
import PriorityActionCentre from '../components/dashboard/PriorityActionCentre'
import AssetVisibility from '../components/dashboard/AssetVisibility'
import ExposureAndChanges from '../components/dashboard/ExposureAndChanges'
import RemediationAndTrend from '../components/dashboard/RemediationAndTrend'
import TenantComparison from '../components/dashboard/TenantComparison'
import { buildPriorityActions, dashboardHref } from '../components/dashboard/dashboardUtils'

// The other changes worth a look (dashboardUtils classifyRecentChanges); new devices are counted apart
const CHANGE_TYPES_CSV = 'port_opened,exposure,version_downgrade,config_change'

// The order follows how an engineer reads the estate: can I trust the data (Data health), what needs
// action today, what we have and how exposed it is, what to do first, then the detail and follow-through.
// The platform superadmin first sees only Monitoring and Organisations; choosing an organisation opens its
// own dashboard (?tenant_id= in the address, so the browser's Back button returns to the overview too).
export default function DashboardPage() {
  const navigate = useNavigate()
  // Recent changes are alerts (GET /events: alert.view), which the dashboard does not need
  const { can, user } = useAuth()
  const isPlatformAdmin = user?.role === 'superadmin'
  const canAlerts = can('alert.view')
  const canAssets = can('asset.view')
  const canAgents = can('agent.view')
  const canScans = can('scan.view')
  const [searchParams, setSearchParams] = useSearchParams()
  const tenantFilter = isPlatformAdmin ? (searchParams.get('tenant_id') ?? '') : ''
  const setTenantFilter = useCallback((id) => {
    setSearchParams(id ? { tenant_id: id } : {})
    window.scrollTo({ top: 0 })
  }, [setSearchParams])
  const overview = isPlatformAdmin && !tenantFilter
  const [summary, setSummary] = useState(null)
  const [posture, setPosture] = useState(null)
  const [history, setHistory] = useState([])
  const [recentChanges, setRecentChanges] = useState([])
  const [newDevices, setNewDevices] = useState(null)
  const [sources, setSources] = useState(null)
  const [findings, setFindings] = useState(null)
  const [tenantRows, setTenantRows] = useState(null)
  const [tenantNames, setTenantNames] = useState(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [errors, setErrors] = useState({})

  const loadDashboard = useCallback(async (background = false) => {
    if (background) setRefreshing(true)
    else {
      setLoading(true)
      setSummary(null); setPosture(null); setHistory([]); setRecentChanges([]); setNewDevices(null); setSources(null); setFindings(null)
    }
    // the overview (platform superadmin, no organisation chosen) loads only the organisation comparison;
    // an organisation's dashboard loads only its own figures (the comparison, if loaded, is kept for its name)
    if (overview) {
      const r = await Promise.allSettled([client.get('/dashboard/tenants')])
      setTenantRows(r[0].status === 'fulfilled' ? r[0].value.data : null)
      setErrors({ tenants: r[0].status === 'rejected' })
      setLoading(false)
      setRefreshing(false)
      return
    }
    const tenant = tenantFilter ? { tenant_id: tenantFilter } : {}
    const since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString()
    const none = Promise.resolve({ data: null })
    const results = await Promise.allSettled([
      client.get('/dashboard/summary', { params: tenant }),
      client.get('/posture/current', { params: tenant }),
      client.get('/posture/history', { params: { limit: 30, ...tenant } }),
      canAlerts ? client.get('/events', { params: { page: 1, page_size: 30, since, sort: 'time', event_type: CHANGE_TYPES_CSV, ...tenant } }) : none,
      // what connected tools list (Listed only): Asset estate and Coverage findings
      canAssets ? client.get('/sources/summary', { params: tenant }) : none,
      // new devices first seen in 24 h and still open: one count, not a row each (the list it opens shows open alerts)
      canAlerts ? client.get('/events', { params: { page: 1, page_size: 1, since, status: 'open', event_type: 'new_device', ...tenant } }) : none,
      // coverage findings (the Inventory's definitions): Needs attention, Asset estate, Coverage findings
      canAssets ? client.get('/assets/findings', { params: tenant }) : none,
    ])
    const values = results.map(result => result.status === 'fulfilled' ? result.value.data : null)
    const nextErrors = {
      summary: results[0].status === 'rejected',
      posture: results[1].status === 'rejected',
      history: results[2].status === 'rejected',
      changes: results[3].status === 'rejected',
    }
    setSummary(values[0])
    setPosture(values[1])
    setHistory(values[2]?.items ?? [])
    setRecentChanges(values[3]?.items ?? [])
    setSources(values[4])
    setNewDevices(values[5]?.total ?? null)
    setFindings(values[6])
    setErrors(nextErrors)
    setLoading(false)
    setRefreshing(false)
  }, [tenantFilter, canAlerts, canAssets, overview])

  useEffect(() => { loadDashboard() }, [loadDashboard])
  // an organisation opened straight from a link: its name from the light tenant list (GET /tenants)
  useEffect(() => {
    if (!isPlatformAdmin || !tenantFilter || tenantNames || tenantRows?.items?.some((t) => t.tenant_id === tenantFilter)) return
    client.get('/tenants').then((r) => setTenantNames(Object.fromEntries((r.data.tenants ?? []).map((t) => [t.tenant_id, t.name])))).catch(() => {})
  }, [isPlatformAdmin, tenantFilter, tenantNames, tenantRows])

  const priorityActions = useMemo(
    () => buildPriorityActions(summary?.priority_actions ?? [], 5),
    [summary?.priority_actions],
  )

  const openInventory = (filters = {}) => navigate(dashboardHref('/inventory', filters, tenantFilter))
  const openAdvisories = () => navigate(dashboardHref('/advisories', {}, tenantFilter))

  const generatedAt = overview ? tenantRows?.generated_at : summary?.generated_at
  const updatedAt = generatedAt ? new Date(generatedAt) : null
  // the chosen organisation's name, for the platform superadmin (from the comparison, when it was loaded)
  const tenantName = tenantFilter ? (tenantRows?.items?.find((t) => t.tenant_id === tenantFilter)?.name ?? tenantNames?.[tenantFilter]) : null
  const fresh = updatedAt && Date.now() - updatedAt.getTime() < 5 * 60 * 1000

  return (
    <div className="dashboard-page mx-auto w-full max-w-[1800px] space-y-6 pb-8">
      {isPlatformAdmin && tenantFilter && (
        <button type="button" onClick={() => setTenantFilter('')}
          className="inline-flex items-center gap-1.5 text-sm font-medium text-eagle-400 hover:text-eagle-300">
          <ArrowLeft className="h-4 w-4" />Back to all organisations
        </button>
      )}
      <SectionHeader as="h1" title={overview ? 'All organisations' : tenantName ? `Security overview of ${tenantName}` : 'Security overview'}
        description={overview ? 'Monitoring and security posture of every organisation. Choose one to open its dashboard.'
          : 'What needs action now, what to do first, and the state behind it.'}
        actions={<>
          <span className="inline-flex items-center gap-2 text-xs text-dark-400" aria-live="polite">
            {loading || refreshing
              ? <><span className="trace-loader scale-75" />Refreshing…</>
              : updatedAt
                ? <><span className={fresh ? 'live-dot bg-accent-cyan' : 'inline-block h-2 w-2 rounded-full bg-dark-500'} />Updated {updatedAt.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}</>
                : 'Update time unavailable'}
          </span>
          <TenantSelector value={tenantFilter} onChange={setTenantFilter} />
          <button type="button" onClick={() => loadDashboard(true)} disabled={loading || refreshing} className="btn-secondary">
            <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />Refresh
          </button>
        </>} />

      {Object.values(errors).some(Boolean) && (
        <div role="status" className="flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/[0.07] px-4 py-3 text-sm text-amber-300">
          <AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0" />
          Some dashboard data could not be loaded. Affected sections are marked unavailable; other data remains visible.
        </div>
      )}

      {overview ? <>
        {/* the platform superadmin's overview: monitoring by organisation, then each organisation on its own row */}
        <MonitoringAcrossTenants tenants={tenantRows} loading={loading} error={errors.tenants} onSelect={setTenantFilter} />
        <TenantComparison data={tenantRows} loading={loading} error={errors.tenants} onSelect={setTenantFilter} />
      </> : <>
      {/* 1. can the figures be trusted: agents reporting, last scans, a failed scan */}
      <DataHealth collection={summary?.collection} loading={loading} tenantId={tenantFilter} canAgents={canAgents} canScans={canScans} />
      {/* 2. needs attention now, 3. what to do first (alert details, only with alert.view), 4. asset estate and posture */}
      <SecurityOverview summary={summary} posture={posture} history={history} sources={sources} findings={findings} loading={loading}
        tenantId={tenantFilter} canAlerts={canAlerts} canAssets={canAssets} monitoring={monitoringStatus(summary?.collection)}>
        {canAlerts && <PriorityActionCentre actions={priorityActions} openCount={summary?.fix_time?.open?.count} loading={loading} available={!errors.summary} tenantId={tenantFilter} />}
      </SecurityOverview>
      {/* 5. threat and exposure (MyCERT inside), and the changes of the last 24 hours */}
      <ExposureAndChanges overview={summary?.overview} surface={summary?.attack_surface && { ...summary.attack_surface, patch_backlog_total: summary?.patch_backlog?.total }} recentChanges={recentChanges} newDevices={newDevices}
        changesLoading={loading} changesError={errors.changes} showChanges={canAlerts} showMycert={can('cti.view')} tenantId={tenantFilter} />
      {/* 6. detail: security baseline and every coverage finding (they need asset.view), then follow-through */}
      {canAssets && <AssetVisibility summary={summary} sources={sources} findings={findings} loading={loading} onInventory={openInventory} tenantId={tenantFilter} />}
      <RemediationAndTrend remediation={summary?.remediation} fixTime={summary?.fix_time} loading={loading} onManage={openAdvisories} tenantId={tenantFilter} />
      <p className="text-right text-[11px] text-dark-500">Windows: new assets 7 days · security changes 24 hours · posture trend 30 days</p>
      </>}
    </div>
  )
}
