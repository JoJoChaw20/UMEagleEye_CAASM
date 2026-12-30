import { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { AlertTriangle, RefreshCw, ScanLine, ArrowRight } from 'lucide-react'
import SectionHeader from '../components/ui/SectionHeader'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import TenantSelector from '../components/common/TenantSelector'
import SecurityOverview from '../components/dashboard/SecurityOverview'
import PriorityActionCentre from '../components/dashboard/PriorityActionCentre'
import AssetVisibility from '../components/dashboard/AssetVisibility'
import ExposureAndChanges from '../components/dashboard/ExposureAndChanges'
import RemediationAndTrend from '../components/dashboard/RemediationAndTrend'
import MycertCard from '../components/dashboard/MycertCard'
import { buildPriorityActions, dashboardHref } from '../components/dashboard/dashboardUtils'

export default function DashboardPage() {
  const navigate = useNavigate()
  // Recent changes are alerts (GET /events: alert.view), which the dashboard does not need
  const { can } = useAuth()
  const canAlerts = can('alert.view')
  const canAssets = can('asset.view')
  const canAgents = can('agent.view')
  const [tenantFilter, setTenantFilter] = useState('')
  const [summary, setSummary] = useState(null)
  const [posture, setPosture] = useState(null)
  const [history, setHistory] = useState([])
  const [recentChanges, setRecentChanges] = useState([])
  const [sources, setSources] = useState(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [errors, setErrors] = useState({})

  const loadDashboard = useCallback(async (background = false) => {
    if (background) setRefreshing(true)
    else {
      setLoading(true)
      setSummary(null); setPosture(null); setHistory([]); setRecentChanges([]); setSources(null)
    }
    const tenant = tenantFilter ? { tenant_id: tenantFilter } : {}
    const since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString()
    const results = await Promise.allSettled([
      client.get('/dashboard/summary', { params: tenant }),
      client.get('/posture/current', { params: tenant }),
      client.get('/posture/history', { params: { limit: 30, ...tenant } }),
      canAlerts ? client.get('/events', { params: { page: 1, page_size: 30, since, sort: 'time', ...tenant } }) : Promise.resolve({ data: null }),
      // what connected tools list (Listed only): the Assets tile and Coverage findings
      canAssets ? client.get('/sources/summary', { params: tenant }) : Promise.resolve({ data: null }),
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
    setErrors(nextErrors)
    setLoading(false)
    setRefreshing(false)
  }, [tenantFilter, canAlerts, canAssets])

  useEffect(() => { loadDashboard() }, [loadDashboard])

  const priorityActions = useMemo(
    () => buildPriorityActions(summary?.priority_actions ?? [], 5),
    [summary?.priority_actions],
  )

  const openInventory = (filters = {}) => navigate(dashboardHref('/inventory', filters, tenantFilter))
  const openAlerts = (filters = {}) => navigate(dashboardHref('/alerts', filters, tenantFilter))
  const openAgents = () => navigate(dashboardHref('/agents', {}, tenantFilter))
  const openAdvisories = () => navigate(dashboardHref('/advisories', {}, tenantFilter))

  const updatedAt = summary?.generated_at ? new Date(summary.generated_at) : null
  const fresh = updatedAt && Date.now() - updatedAt.getTime() < 5 * 60 * 1000

  return (
    <div className="dashboard-page mx-auto w-full max-w-[1800px] space-y-8 pb-8">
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

      {summary?.collection?.recent_failures?.length > 0 && (
        <div role="status" className="flex flex-wrap items-start gap-3 rounded-xl border border-red-500/30 bg-red-500/[0.07] px-4 py-3 text-sm">
          <ScanLine className="mt-0.5 h-4 w-4 flex-shrink-0 text-red-400" />
          <span className="font-semibold text-red-400">Recent scan failure</span>
          <span className="text-dark-300">{summary.collection.recent_failures[0].scan_type} scan{summary.collection.recent_failures[0].subnet ? ` of ${summary.collection.recent_failures[0].subnet}` : ''} failed. Network inventory may be stale.</span>
          <button type="button" onClick={() => navigate('/discovery')} className="ml-auto whitespace-nowrap font-medium text-eagle-400 hover:text-eagle-300">Review discovery<ArrowRight aria-hidden="true" className="ml-1 inline h-3.5 w-3.5 align-[-3px]" /></button>
        </div>
      )}

      <SecurityOverview summary={summary} posture={posture} history={history} sources={sources} loading={loading} tenantId={tenantFilter} onAssets={canAssets ? () => openInventory({ scope: 'any' }) : null} onAlerts={canAlerts ? () => openAlerts({ sort: 'priority' }) : null} onAgents={canAgents ? openAgents : null} />
      {/* alert details and links to alerts: only with alert.view, as Recent changes */}
      {canAlerts && <PriorityActionCentre actions={priorityActions} loading={loading} available={!errors.summary} tenantId={tenantFilter} />}
      {can('cti.view') && <MycertCard tenantId={tenantFilter} />}
      <ExposureAndChanges overview={summary?.overview} surface={summary?.attack_surface} recentChanges={recentChanges} changesLoading={loading} changesError={errors.changes} showChanges={canAlerts} tenantId={tenantFilter} />
      {/* its findings and listed records need asset.view (GET /assets/findings, /sources/summary) */}
      {canAssets && <AssetVisibility summary={summary} sources={sources} loading={loading} onInventory={openInventory} onAgents={canAgents ? openAgents : null} tenantId={tenantFilter} />}
      <RemediationAndTrend remediation={summary?.remediation} fixTime={summary?.fix_time} loading={loading} onManage={openAdvisories} tenantId={tenantFilter} />
      <p className="text-right text-[11px] text-dark-500">Windows: new assets 7 days · security changes 24 hours · posture trend 30 days</p>
    </div>
  )
}
