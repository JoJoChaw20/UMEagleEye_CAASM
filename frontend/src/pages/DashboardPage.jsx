import { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { AlertTriangle, RefreshCw } from 'lucide-react'
import SectionHeader from '../components/ui/SectionHeader'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import TenantSelector from '../components/common/TenantSelector'
import DataHealth, { MonitoringAcrossTenants } from '../components/dashboard/DataHealth'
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
export default function DashboardPage() {
  const navigate = useNavigate()
  // Recent changes are alerts (GET /events: alert.view), which the dashboard does not need
  const { can, user } = useAuth()
  const isPlatformAdmin = user?.role === 'superadmin'
  const canAlerts = can('alert.view')
  const canAssets = can('asset.view')
  const canAgents = can('agent.view')
  const canScans = can('scan.view')
  const [tenantFilter, setTenantFilter] = useState('')
  const [summary, setSummary] = useState(null)
  const [posture, setPosture] = useState(null)
  const [history, setHistory] = useState([])
  const [recentChanges, setRecentChanges] = useState([])
  const [newDevices, setNewDevices] = useState(null)
  const [sources, setSources] = useState(null)
  const [findings, setFindings] = useState(null)
  const [tenantRows, setTenantRows] = useState(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [errors, setErrors] = useState({})

  const loadDashboard = useCallback(async (background = false) => {
    if (background) setRefreshing(true)
    else {
      setLoading(true)
      setSummary(null); setPosture(null); setHistory([]); setRecentChanges([]); setNewDevices(null); setSources(null); setFindings(null); setTenantRows(null)
    }
    // All Tenants (platform superadmin, no tenant chosen): each organisation on its own row
    const compareTenants = isPlatformAdmin && !tenantFilter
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
      // new devices first seen in 24 h: one count, not a row each
      canAlerts ? client.get('/events', { params: { page: 1, page_size: 1, since, event_type: 'new_device', ...tenant } }) : none,
      // coverage findings (the Inventory's definitions): Needs attention, Asset estate, Coverage findings
      canAssets ? client.get('/assets/findings', { params: tenant }) : none,
      compareTenants ? client.get('/dashboard/tenants') : none,
    ])
    const values = results.map(result => result.status === 'fulfilled' ? result.value.data : null)
    const nextErrors = {
      summary: results[0].status === 'rejected',
      posture: results[1].status === 'rejected',
      history: results[2].status === 'rejected',
      changes: results[3].status === 'rejected',
      tenants: results[7].status === 'rejected',
    }
    setSummary(values[0])
    setPosture(values[1])
    setHistory(values[2]?.items ?? [])
    setRecentChanges(values[3]?.items ?? [])
    setSources(values[4])
    setNewDevices(values[5]?.total ?? null)
    setFindings(values[6])
    setTenantRows(values[7])
    setErrors(nextErrors)
    setLoading(false)
    setRefreshing(false)
  }, [tenantFilter, canAlerts, canAssets, isPlatformAdmin])

  useEffect(() => { loadDashboard() }, [loadDashboard])

  const priorityActions = useMemo(
    () => buildPriorityActions(summary?.priority_actions ?? [], 5),
    [summary?.priority_actions],
  )

  const openInventory = (filters = {}) => navigate(dashboardHref('/inventory', filters, tenantFilter))
  const openAdvisories = () => navigate(dashboardHref('/advisories', {}, tenantFilter))

  const updatedAt = summary?.generated_at ? new Date(summary.generated_at) : null
  const fresh = updatedAt && Date.now() - updatedAt.getTime() < 5 * 60 * 1000

  return (
    <div className="dashboard-page mx-auto w-full max-w-[1800px] space-y-6 pb-8">
      <SectionHeader as="h1" title="Security overview"
        description="From asset visibility to prioritised remediation, in one operational view."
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

      {/* 1. can the figures be trusted: agents reporting, last scans, a failed scan. In All Tenants these
          belong to one organisation each, so the card names the organisations interrupted instead of adding
          them up; then each organisation on its own row before the added-up figures */}
      {isPlatformAdmin && !tenantFilter ? <>
        <MonitoringAcrossTenants tenants={tenantRows} loading={loading} error={errors.tenants} onSelect={setTenantFilter} />
        <TenantComparison data={tenantRows} loading={loading} error={errors.tenants} onSelect={setTenantFilter} />
      </> : <DataHealth collection={summary?.collection} loading={loading} tenantId={tenantFilter} canAgents={canAgents} canScans={canScans} />}
      {/* 2. needs attention now, 3. asset estate and posture */}
      <SecurityOverview summary={summary} posture={posture} history={history} sources={sources} findings={findings} loading={loading}
        tenantId={tenantFilter} canAlerts={canAlerts} canAssets={canAssets} />
      {/* 4. what to do first: alert details and links to alerts, only with alert.view */}
      {canAlerts && <PriorityActionCentre actions={priorityActions} openCount={summary?.fix_time?.open?.count} loading={loading} available={!errors.summary} tenantId={tenantFilter} />}
      {/* 5. threat and exposure (MyCERT inside), and the changes of the last 24 hours */}
      <ExposureAndChanges overview={summary?.overview} surface={summary?.attack_surface && { ...summary.attack_surface, patch_backlog_total: summary?.patch_backlog?.total }} recentChanges={recentChanges} newDevices={newDevices}
        changesLoading={loading} changesError={errors.changes} showChanges={canAlerts} showMycert={can('cti.view')} tenantId={tenantFilter} />
      {/* 6. detail: security baseline and every coverage finding (they need asset.view), then follow-through */}
      {canAssets && <AssetVisibility summary={summary} sources={sources} findings={findings} loading={loading} onInventory={openInventory} tenantId={tenantFilter} />}
      <RemediationAndTrend remediation={summary?.remediation} fixTime={summary?.fix_time} loading={loading} onManage={openAdvisories} tenantId={tenantFilter} />
      <p className="text-right text-[11px] text-dark-500">Windows: new assets 7 days · security changes 24 hours · posture trend 30 days</p>
    </div>
  )
}
