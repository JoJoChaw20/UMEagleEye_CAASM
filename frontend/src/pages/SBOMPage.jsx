import { useState, useEffect, useCallback, useMemo } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import {
  Package, RefreshCw, Monitor, Bug, Clock3, AlertTriangle, XCircle, Download, Trash2, Play,
} from 'lucide-react'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import TenantSelector from '../components/common/TenantSelector'
import PackageSearch from '../components/common/PackageSearch'
import { sbomRunProblems } from '../components/common/SbomRunNote'
import ComputerPanel from '../components/sbom/ComputerPanel'
import { Tabs, StatTile, Toast, useToast, Spinner, ago, RowMenu } from '../components/common/PageParts'
import { slaWindow, slaPolicyRange } from '../components/common/alertMeta'

// SBOM: one row per computer. Every computer with an EagleEye agent should have one (the
// agent builds it daily with Syft and checks it with Grype); computers without one, or
// with an old one, show up here. Server: GET /sboms/computers.

const STATE = {
  running: { label: 'Running',     cls: 'bg-eagle-500/10 text-eagle-400 border-eagle-500/30' },
  queued:  { label: 'Queued',      cls: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/30' },
  failed:  { label: 'Failed',      cls: 'bg-red-500/10 text-red-400 border-red-500/30' },
  none:    { label: 'No SBOM yet', cls: 'bg-dark-600/40 text-dark-300 border-dark-500/30' },
  stale:   { label: 'Out of date', cls: 'bg-amber-500/10 text-amber-400 border-amber-500/30' },
  ok:      { label: 'Up to date',  cls: 'bg-green-500/10 text-accent-green border-green-500/30' },
}

function elapsed(from, now) {
  const s = Math.max(0, Math.floor((now - new Date(from).getTime()) / 1000))
  return s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`
}

// a figure inside a tile's sentence
const B = ({ children }) => <b className="font-semibold text-dark-100">{children}</b>

// the coverage tile's sentence: what is missing or old, then how many packages are listed
function coverageText(sm, staleHours) {
  const parts = [
    sm.missing > 0 && <><B>{sm.missing}</B> agent computer{sm.missing === 1 ? ' has' : 's have'} no SBOM yet</>,
    sm.stale > 0 && <><B>{sm.stale}</B> SBOM{sm.stale === 1 ? ' is' : 's are'} older than <B>{Math.round(staleHours / 24)} days</B></>,
    <><B>{sm.packages.toLocaleString()}</B> packages are listed</>,
  ].filter(Boolean)
  return <>{parts.map((x, i) => <span key={i}>{i === 0 ? '' : i === parts.length - 1 ? ' and ' : ', '}{x}</span>)}.</>
}

// a computer whose package list cannot be trusted: no SBOM yet, its last run failed, or it is out of date
const needsAttention = (c) => c.state === 'none' || c.state === 'failed' || c.state === 'stale'

export default function SBOMPage() {
  const { can, user } = useAuth()
  const canRunSbom = can('sbom.scan')
  const canCancel = can('scan.cancel')
  const canRemoveSbom = can('sbom.delete')
  const canDownload = can('sbom.download')
  const { toast, show: showToast } = useToast()
  const [tab, setTab] = useState('computers')
  const [tenantFilter, setTenantFilter] = useState('')
  const [computers, setComputers] = useState(null)
  const [staleHours, setStaleHours] = useState(48)
  const [policy, setPolicy] = useState(null)             // the fix-time targets in force (hours)
  const [show, setShow] = useState('all')                // the table: every computer, or those needing attention
  const navigate = useNavigate()
  const [loading, setLoading] = useState(false)
  const [selected, setSelected] = useState(null)
  const [busy, setBusy] = useState({})                   // asset_id → true while a request runs
  const [now, setNow] = useState(Date.now())
  // Alerts for packages with no fix yet: off = tracked as findings until a fix ships (PUT /tenants/:id/no-fix-alerts)
  const [noFix, setNoFix] = useState({ on: null, canSet: false, saving: false })

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await client.get('/sboms/computers', { params: tenantFilter ? { tenant_id: tenantFilter } : {} })
      setComputers(res.data.items || [])
      setStaleHours(res.data.stale_hours ?? 48)
      setPolicy(slaPolicyRange(res.data))
      setNoFix((cur) => ({ ...cur, on: res.data.no_fix_alerts ?? null, canSet: !!res.data.can_set_no_fix }))
    } catch (err) {
      showToast(err?.response?.data?.detail || 'Failed to load computers', 'error')
      setComputers((cur) => cur ?? [])
    } finally {
      setLoading(false)
    }
  }, [tenantFilter, showToast])
  useEffect(() => { load() }, [load])

  // While a run is queued or running: refresh every 5 s, and tick the elapsed time.
  const active = (computers ?? []).some((c) => c.state === 'running' || c.state === 'queued')
  useEffect(() => {
    if (!active) return undefined
    const poll = setInterval(load, 5000)
    const tick = setInterval(() => setNow(Date.now()), 1000)
    return () => { clearInterval(poll); clearInterval(tick) }
  }, [active, load])

  // Keep the open panel on the latest data for its computer
  useEffect(() => {
    if (selected && computers) setSelected((cur) => computers.find((c) => c.asset_id === cur?.asset_id) ?? cur)
  }, [computers]) // eslint-disable-line react-hooks/exhaustive-deps

  const withBusy = async (assetId, fn) => {
    setBusy((b) => ({ ...b, [assetId]: true }))
    try { await fn() } finally { setBusy((b) => { const n = { ...b }; delete n[assetId]; return n }) }
  }

  const runNow = (c) => withBusy(c.asset_id, async () => {
    try {
      const res = await client.post(`/assets/${c.asset_id}/scan-sbom`)
      showToast(res.data?.message || `SBOM queued for ${c.hostname || c.ip_address}`, 'success')
      await load()
    } catch (err) {
      showToast(err?.response?.data?.detail || 'Failed to queue the SBOM', 'error')
    }
  })

  const cancel = (c) => {
    if (!c.job?.scan_id || !confirm(`Cancel the SBOM run on ${c.hostname || c.ip_address}? Its results will be discarded when they arrive.`)) return
    withBusy(c.asset_id, async () => {
      try { await client.post(`/scans/${c.job.scan_id}/cancel`); await load() } catch (err) {
        showToast(err?.response?.data?.detail || 'Failed to cancel the SBOM run', 'error')
      }
    })
  }

  const remove = (c) => {
    if (!confirm(`Delete the SBOM of ${c.hostname || c.ip_address}?\n\nIts package list is removed. The agent builds a new one on its next daily run. This cannot be undone.`)) return
    withBusy(c.asset_id, async () => {
      try { await client.delete(`/sboms/by-asset/${c.asset_id}`); showToast('SBOM deleted', 'success'); await load() } catch (err) {
        showToast(err?.response?.data?.detail || 'Failed to delete the SBOM', 'error')
      }
    })
  }

  const download = async (c) => {
    try {
      const res = await client.get(`/sboms/${c.sbom.sbom_id}/download`, { responseType: 'blob' })
      const url = URL.createObjectURL(res.data)
      const a = document.createElement('a')
      a.href = url
      a.download = `sbom-${(c.hostname || c.asset_id).replace(/[^\w.-]+/g, '_')}.cdx.json`
      a.click()
      URL.revokeObjectURL(url)
    } catch {
      showToast('Failed to download the SBOM file', 'error')
    }
  }

  const setNoFixAlerts = async (on) => {
    setNoFix((cur) => ({ ...cur, saving: true }))
    try {
      const { data } = await client.put(`/tenants/${user?.tenantId}/no-fix-alerts`, { alerts: on })
      showToast(`${on ? 'Packages with no fix now raise alerts' : 'Packages with no fix are tracked without alerts'}`
        + (data.alerts_changed ? ` (${data.alerts_changed} alert${data.alerts_changed === 1 ? '' : 's'} changed)` : ''), 'success')
      await load()
    } catch (err) {
      showToast(err?.response?.data?.detail || 'Failed to change the setting', 'error')
    } finally {
      setNoFix((cur) => ({ ...cur, saving: false }))
    }
  }

  const summary = useMemo(() => {
    const list = computers ?? []
    const withAgent = list.filter((c) => c.agent)
    return {
      awaitingPackages: list.reduce((n, c) => n + (c.awaiting_fix?.packages ?? 0), 0),
      agents: withAgent.length,
      covered: withAgent.filter((c) => c.sbom).length,
      packages: list.reduce((n, c) => n + (c.sbom?.component_count ?? 0), 0),
      cves: list.reduce((n, c) => n + c.cves.open, 0),
      // open SBOM alerts: one per vulnerable package
      vulnerablePackages: list.reduce((n, c) => n + (c.packages?.open ?? 0), 0),
      // severity describes packages (an alert is as severe as its worst CVE)
      critical: list.reduce((n, c) => n + (c.packages?.critical ?? 0), 0),
      kev: list.reduce((n, c) => n + c.cves.kev, 0),
      // the work, as the Alerts page counts it: exploited (P2), past the fix-time target, owned by no one
      exploited: list.reduce((n, c) => n + (c.packages?.exploited ?? 0), 0),
      exploitedUnassigned: list.reduce((n, c) => n + (c.packages?.exploited_unassigned ?? 0), 0),
      overdue: list.reduce((n, c) => n + (c.packages?.overdue ?? 0), 0),
      overdueUnassigned: list.reduce((n, c) => n + (c.packages?.overdue_unassigned ?? 0), 0),
      stale: list.filter((c) => c.state === 'stale').length,
      missing: withAgent.filter((c) => !c.sbom).length,
      attention: list.filter(needsAttention).length,
    }
  }, [computers])

  // worst first: exploited, then past their target, critical, any vulnerable package; then by name (the server's order)
  const rows = useMemo(() => {
    const list = (computers ?? []).filter((c) => show === 'all' || needsAttention(c))
    const k = (c) => [c.packages?.exploited ?? 0, c.packages?.overdue ?? 0, c.packages?.critical ?? 0, c.packages?.open ?? 0]
    return list.map((c, i) => ({ c, i })).sort((a, b) => {
      const ka = k(a.c), kb = k(b.c)
      for (let j = 0; j < ka.length; j++) if (kb[j] !== ka[j]) return kb[j] - ka[j]
      return a.i - b.i
    }).map((x) => x.c)
  }, [computers, show])
  const alertsHref = (params) => `/alerts?${new URLSearchParams({ ...params, ...(tenantFilter ? { tenant_id: tenantFilter } : {}) })}`
  const w = (k) => slaWindow(policy?.[k]) ?? '—'
  // the owner clause of a tile's sentence, its number in bold
  const ownerText = (n) => (n > 0 ? <><B>{n.toLocaleString()}</B> {n === 1 ? 'has' : 'have'} no owner yet</> : 'all have an owner')

  return (
    <div className="space-y-6">
      <Toast toast={toast} />

      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <h1 className="page-title">Software Bill of Materials</h1>
          <p className="text-dark-400 text-sm mt-1 max-w-2xl">
            The software packages on each computer with an EagleEye agent, rebuilt daily and checked for known vulnerabilities.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <TenantSelector value={tenantFilter} onChange={setTenantFilter} />
          <button onClick={load} disabled={loading} className="btn-secondary flex items-center gap-2 text-sm">
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} /> Refresh
          </button>
        </div>
      </div>

      {/* the work first, in the Alerts page's units (one alert per vulnerable package), then whether the lists can be trusted */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <StatTile large label="Exploited packages" icon={AlertTriangle}
          value={computers ? summary.exploited.toLocaleString() : '—'} tone={summary.exploited > 0 ? 'danger' : 'good'}
          sub={computers ? (summary.exploited > 0 ? <>Fix within <B>{w('kev_exposed')}</B> if internet-facing or <B>{w('kev')}</B> otherwise, and {ownerText(summary.exploitedUnassigned)}.</> : 'No open package has a known-exploited CVE.') : ' '}
          onClick={summary.exploited > 0 ? () => navigate(alertsHref({ view: 'cve', tier: '2' })) : undefined} />
        <StatTile large label="Vulnerable packages" icon={Bug}
          value={computers ? summary.vulnerablePackages.toLocaleString() : '—'} tone={summary.critical > 0 ? 'danger' : summary.vulnerablePackages > 0 ? 'warning' : 'good'}
          sub={computers ? (summary.vulnerablePackages > 0 ? <><B>{summary.critical.toLocaleString()}</B> of them are critical, they hold <B>{summary.cves.toLocaleString()}</B> CVEs, and each is fixed by one upgrade.</> : 'No package with a known vulnerability is open.') : ' '}
          onClick={summary.vulnerablePackages > 0 ? () => navigate(alertsHref({ view: 'cve' })) : undefined} />
        <StatTile large label="Package fixes past SLA" icon={Clock3}
          value={computers ? summary.overdue.toLocaleString() : '—'} tone={summary.overdue > 0 ? 'danger' : 'good'}
          sub={computers ? (summary.overdue > 0 ? <>They are past their target of <B>{w('critical')}</B> for critical and <B>{w('high')}</B> for high, and {ownerText(summary.overdueUnassigned)}.</> : 'Every package fix is inside its target.') : ' '}
          onClick={summary.overdue > 0 ? () => navigate(alertsHref({ view: 'overdue-fix', type: 'cve_detected' })) : undefined} />
        <StatTile large label="SBOM coverage" icon={Monitor}
          value={computers ? `${summary.covered} of ${summary.agents}` : '—'}
          tone={computers && (summary.missing > 0 || summary.stale > 0) ? 'warning' : 'default'}
          sub={computers ? coverageText(summary, staleHours) : ' '}
          onClick={summary.attention > 0 ? () => { setTab('computers'); setShow('attention') } : undefined} />
      </div>

      <Tabs label="SBOM views" active={tab} onChange={setTab} tabs={[
        { id: 'computers', label: 'Computers', count: computers?.length },
        { id: 'search', label: 'Package search' },
      ]} />

      {tab !== 'search' && noFix.on !== null && (
        <div className="flex items-center justify-between flex-wrap gap-2 text-sm text-dark-300">
          <p className="max-w-3xl">
            {noFix.on
              ? 'Every vulnerable package raises an alert, including packages with no fix available yet.'
              : `Packages with no fix available yet are tracked without alerts${summary.awaitingPackages ? ` (${summary.awaitingPackages} now)` : ''}. Their alert opens when a fix ships, or when a CVE in them is exploited or named by threat intelligence.`}
          </p>
          {noFix.canSet && (
            <label className="flex items-center gap-2 text-dark-200 cursor-pointer select-none">
              <input type="checkbox" checked={noFix.on} disabled={noFix.saving} onChange={(e) => setNoFixAlerts(e.target.checked)} />
              Alert on packages with no fix
            </label>
          )}
        </div>
      )}

      {tab === 'search' ? <PackageSearch tenantId={tenantFilter} /> : (
        <div className="glass-card overflow-hidden">
          {computers === null ? <Spinner className="py-20" /> : computers.length === 0 ? (
            <div className="text-center py-16 text-dark-400 px-4">
              <Package className="w-14 h-14 mx-auto mb-4 opacity-20" />
              <p className="font-medium text-dark-200 mb-1">No computers yet</p>
              <p className="text-sm max-w-md mx-auto">Install the EagleEye agent on a computer (Agents page). It builds an SBOM of that computer every day.</p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              {/* every computer, or the ones whose package list cannot be trusted; worst first either way */}
              <div className="flex items-center gap-2 border-b border-dark-700/60 px-4 py-2.5 text-sm">
                {[['all', `All computers (${computers.length})`], ['attention', `Need attention (${summary.attention})`]].map(([id, label]) => (
                  <button key={id} type="button" onClick={() => setShow(id)} aria-pressed={show === id}
                    className={`rounded-lg border px-3 py-1 ${show === id ? 'border-eagle-500 bg-eagle-500/10 text-dark-50' : 'border-dark-700 text-dark-300 hover:border-dark-500'}`}>{label}</button>
                ))}
                <span className="ml-auto text-xs text-dark-500">Most exploited and overdue first</span>
              </div>
              {rows.length === 0 ? <p className="px-4 py-10 text-center text-sm text-dark-400">Every computer has an up-to-date SBOM.</p> : (
              <table className="data-table">
                <thead>
                  <tr><th>Computer</th><th>Vulnerable packages</th><th>Awaiting a fix</th><th>Packages listed</th><th>Last SBOM</th><th>Status</th><th className="w-px" /></tr>
                </thead>
                <tbody>
                  {rows.map((c) => {
                    const st = STATE[c.state] ?? STATE.none
                    const inProgress = c.state === 'running' || c.state === 'queued'
                    const problems = sbomRunProblems(c.sbom?.run)
                    return (
                      <tr key={c.asset_id} className="cursor-pointer hover:bg-dark-700/30" onClick={() => setSelected(c)}
                        tabIndex={0} onKeyDown={(e) => { if (e.key === 'Enter') setSelected(c) }}>
                        <td>
                          <span className="text-sm font-medium text-dark-100">{c.hostname || c.ip_address}</span>
                          <span className="block text-xs text-dark-500">
                            <span className="font-mono">{c.ip_address}</span>
                            {c.agent ? ` · ${c.agent.name}` : ' · no agent'}
                          </span>
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          {/* the work on this computer: one alert per package; exploited and late ones called out */}
                          {c.packages?.open > 0 ? (
                            <Link to={`/alerts?view=cve&asset_id=${c.asset_id}&label=${encodeURIComponent(c.hostname || c.ip_address)}`} className="block text-sm hover:underline">
                              <span className="font-semibold text-dark-100">{c.packages.open}</span>
                              {c.packages.exploited > 0 && <span className="text-red-400 text-xs font-semibold ml-1.5">{c.packages.exploited} exploited</span>}
                              {c.packages.overdue > 0 && <span className="text-red-400 text-xs ml-1.5">{c.packages.overdue} past SLA</span>}
                              {c.packages.critical > 0 && <span className="text-orange-400 text-xs ml-1.5">{c.packages.critical} critical</span>}
                              <span className="block text-xs text-dark-500">{c.cves.open.toLocaleString()} CVE{c.cves.open === 1 ? '' : 's'}</span>
                            </Link>
                          ) : <span className="text-dark-500 text-sm">{c.sbom ? '0' : '—'}</span>}
                        </td>
                        <td title="Vulnerable packages with no fix available yet and nothing exploited: tracked, no alert until a fix ships">
                          {c.awaiting_fix?.packages > 0 ? (
                            <span className="text-sm text-dark-300">
                              {c.awaiting_fix.packages} package{c.awaiting_fix.packages === 1 ? '' : 's'}
                              <span className="text-dark-400 text-xs ml-1.5">{c.awaiting_fix.cves} CVE{c.awaiting_fix.cves === 1 ? '' : 's'}</span>
                            </span>
                          ) : <span className="text-dark-500 text-sm">{c.sbom ? '0' : '—'}</span>}
                        </td>
                        <td>
                          <span className="text-sm text-dark-300">{c.sbom?.component_count?.toLocaleString() ?? '—'}</span>
                          {problems > 0 && (
                            <span title={`${problems} folder(s) not listed in the last run; open the computer for details`}>
                              <AlertTriangle className="inline w-4 h-4 ml-1.5 text-amber-400 align-text-bottom" />
                            </span>
                          )}
                        </td>
                        <td className={`text-xs whitespace-nowrap ${c.state === 'stale' ? 'text-amber-400' : 'text-dark-400'}`}
                          title={c.sbom ? new Date(c.sbom.generated_at).toLocaleString() : undefined}>
                          {ago(c.sbom?.generated_at, 'never')}
                        </td>
                        <td>
                          <span className={`text-xs px-2 py-0.5 rounded-md border font-medium whitespace-nowrap ${st.cls}`}
                            title={c.state === 'failed' ? (c.job?.failure_reason || 'The run failed without a reason') : undefined}>
                            {st.label}{c.state === 'running' && c.job?.mode === 'quick' ? ' (daily)' : ''}
                            {inProgress && c.job?.started_at ? ` · ${elapsed(c.job.started_at, now)}` : ''}
                          </span>
                          {c.state === 'failed' && c.job?.failure_reason && (
                            <p className="text-[11px] text-red-400/80 mt-1 max-w-xs truncate" title={c.job.failure_reason}>{c.job.failure_reason}</p>
                          )}
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <div className="flex items-center justify-end gap-1">
                            {canCancel && inProgress && c.job?.scan_id && (
                              <button onClick={() => cancel(c)} disabled={!!busy[c.asset_id]}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-red-500/40 text-xs text-red-400 hover:bg-red-500/10 disabled:opacity-50">
                                <XCircle className="w-3.5 h-3.5" /> Cancel
                              </button>
                            )}
                            {canRunSbom && !inProgress && c.agent && !c.sbom && (
                              <button onClick={() => runNow(c)} disabled={!!busy[c.asset_id]} className="btn-secondary text-xs py-1 px-2.5 inline-flex items-center gap-1 disabled:opacity-50">
                                <Play className="w-3.5 h-3.5" /> Run now
                              </button>
                            )}
                            <RowMenu items={[
                              canRunSbom && c.agent && c.sbom && { label: 'Run now', icon: Play, onClick: () => runNow(c), disabled: inProgress || !!busy[c.asset_id] },
                              canDownload && c.sbom && { label: 'Download file', icon: Download, onClick: () => download(c) },
                              canRemoveSbom && c.sbom && { label: 'Delete SBOM', icon: Trash2, onClick: () => remove(c), danger: true, disabled: inProgress },
                            ]} />
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
              )}
            </div>
          )}
        </div>
      )}

      {selected && <ComputerPanel computer={selected} onClose={() => setSelected(null)} onDownload={canDownload ? download : undefined} />}
    </div>
  )
}
