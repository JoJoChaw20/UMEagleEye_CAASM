import { useState, useEffect, useCallback } from 'react'
import { FileSearch, X, CheckCircle, ShieldAlert, UserPlus, Filter, Sparkles } from 'lucide-react'
import { useNavigate, useLocation, useSearchParams } from 'react-router-dom'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import { useChatbot } from '../context/ChatbotContext'
import TenantSelector from '../components/common/TenantSelector'
import AdvisoryBody from '../components/common/AdvisoryBody'
import PlaybookPanel from '../components/common/PlaybookPanel'
import FixCheckCard from '../components/common/FixCheckCard'
import SolvePanel from '../components/common/SolvePanel'
import { labelTone, chipTitle } from '../utils/advisoryView'

const STATUS_OPTIONS = ['all', 'open', 'in_progress', 'acknowledged', 'resolved']

export default function AdvisoriesPage() {
  const { user, can, isPlatformSuperadmin } = useAuth()
  // Whoever may generate advisories works them through with the assistant; the Platform Superadmin never does.
  const canDebugAI = can('advisory.generate') && can('chatbot.use') && !isPlatformSuperadmin
  const { openAdvisoryChat } = useChatbot()
  const navigate = useNavigate()
  const location = useLocation()
  const [searchParams, setSearchParams] = useSearchParams()
  const [advisories, setAdvisories] = useState([])
  const [loading, setLoading] = useState(true)
  const [selectedAdvisory, setSelectedAdvisory] = useState(null)
  // 'loading' until the detail (the only response that carries structured content) arrives; 'error' falls back to the text view
  const [detailState, setDetailState] = useState({ id: null, state: 'done' })
  const [statusFilter, setStatusFilter] = useState(() => STATUS_OPTIONS.includes(searchParams.get('status')) ? searchParams.get('status') : 'all')
  const [tenantFilter, setTenantFilter] = useState(() => searchParams.get('tenant_id') ?? '')
  // the dashboard's Unassigned: not resolved and assigned to no one
  const unassigned = searchParams.get('assigned_to') === 'none'
  const canUpdateAdvisory = can('advisory.update')

  // Auto-open advisory when navigated from a notification
  useEffect(() => {
    const id = location.state?.openAdvisoryId
    if (!id) return
    // Clear state so a refresh doesn't re-open the modal
    window.history.replaceState({}, '')
    client.get(`/advisories/${id}`)
      .then(res => setSelectedAdvisory(res.data))
      .catch(console.error)
  }, [location.state?.openAdvisoryId])

  const fetchAdvisories = useCallback(() => {
    setLoading(true)
    const params = { page_size: 100 }
    if (statusFilter !== 'all') params.status = statusFilter
    if (tenantFilter) params.tenant_id = tenantFilter
    if (unassigned) params.assigned_to = 'none'
    client.get('/advisories', { params })
      .then(res => setAdvisories(res.data.items || []))
      .catch(console.error)
      .finally(() => setLoading(false))
  }, [statusFilter, tenantFilter, unassigned])

  useEffect(() => { fetchAdvisories() }, [fetchAdvisories])

  // A verification playbook closed the open advisory: refresh the list and the detail's status.
  const onPlaybookClosed = useCallback(() => {
    fetchAdvisories()
    setSelectedAdvisory((p) => (p ? { ...p, status: 'resolved' } : p))
  }, [fetchAdvisories])

  useEffect(() => {
    const status = searchParams.get('status')
    setStatusFilter(STATUS_OPTIONS.includes(status) ? status : 'all')
  }, [searchParams])

  useEffect(() => {
    setTenantFilter(searchParams.get('tenant_id') ?? '')
  }, [searchParams])

  const handleStatus = async (id, status) => {
    try {
      await client.patch(`/advisories/${id}/status`, { status })
      setSelectedAdvisory(null)
      fetchAdvisories()
    } catch (err) { console.error(err) }
  }

  const handleAssignToMe = async (id) => {
    const currentUserId = user?.user_id ?? user?.userId
    if (!currentUserId) {
      console.error('Cannot assign advisory: current user ID is unavailable')
      return
    }
    try {
      await client.patch(`/advisories/${id}/status`, {
        status: 'in_progress',
        assigned_to: currentUserId,
      })
      setSelectedAdvisory(null)
      fetchAdvisories()
    } catch (err) { console.error(err) }
  }

  // Show the row at once, then load the detail (it carries the current automation label).
  const openAdvisory = (a) => {
    setSelectedAdvisory(a)
    setDetailState({ id: a.advisoryId, state: 'loading' })
    client.get(`/advisories/${a.advisoryId}`)
      .then(res => {
        setSelectedAdvisory(cur => (cur?.advisoryId === a.advisoryId ? { ...cur, ...res.data } : cur))
        setDetailState(cur => (cur.id === a.advisoryId ? { id: a.advisoryId, state: 'done' } : cur))
      })
      .catch(err => { console.error(err); setDetailState(cur => (cur.id === a.advisoryId ? { id: a.advisoryId, state: 'error' } : cur)) })
  }

  const statusBadgeClass = (s) => {
    const map = {
      open:         'bg-red-500/20 text-red-400 border-red-500/30',
      acknowledged: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
      in_progress:  'bg-eagle-500/15 text-eagle-400 border-eagle-500/30',
      resolved:     'bg-green-500/20 text-green-400 border-green-500/30',
    }
    return `inline-block whitespace-nowrap text-xs px-2 py-0.5 rounded-md border font-medium ${map[s] || 'bg-dark-600/40 text-dark-400 border-dark-500/30'}`
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <h1 className="page-title">AI Advisories</h1>
        <div className="flex items-center gap-2 flex-wrap">
          <TenantSelector value={tenantFilter} onChange={(tenantId) => {
            setTenantFilter(tenantId)
            const next = new URLSearchParams(searchParams)
            if (tenantId) next.set('tenant_id', tenantId)
            else next.delete('tenant_id')
            setSearchParams(next, { replace: true })
          }} />
          <Filter className="w-4 h-4 text-dark-400" />
          <select
            value={statusFilter}
            onChange={(e) => {
              const status = e.target.value
              setStatusFilter(status)
              const next = new URLSearchParams(searchParams)
              if (status === 'all') next.delete('status')
              else next.set('status', status)
              setSearchParams(next, { replace: true })
            }}
            className="input-field text-sm py-1.5 w-40"
          >
            {STATUS_OPTIONS.map(s => (
              <option key={s} value={s}>{s === 'all' ? 'All Statuses' : s.replace('_', ' ')}</option>
            ))}
          </select>
          {unassigned && (
            <button type="button" onClick={() => { const next = new URLSearchParams(searchParams); next.delete('assigned_to'); setSearchParams(next, { replace: true }) }}
              className="rounded-md border border-eagle-500/40 bg-eagle-500/10 px-2.5 py-1 text-xs text-eagle-300 hover:bg-eagle-500/20" title="Show every advisory">
              Unassigned, not resolved ×
            </button>
          )}
        </div>
      </div>

      {can('advisory.view') && <FixCheckCard allOrganisations={isPlatformSuperadmin} />}

      <div className="glass-card overflow-hidden">
        {loading ? (
          <div className="flex justify-center py-20">
            <div className="w-8 h-8 border-4 border-eagle-500/30 border-t-eagle-500 rounded-full animate-spin" />
          </div>
        ) : advisories.length > 0 ? (
          <table className="data-table">
            <thead>
              <tr>
                <th>Summary</th>
                <th className="whitespace-nowrap">Status</th>
                <th>Assigned</th>
                <th>Created</th>
                <th>Resolved</th>
              </tr>
            </thead>
            <tbody>
              {advisories.map(a => (
                <tr
                  key={a.advisoryId}
                  onClick={() => openAdvisory(a)}
                  className="cursor-pointer hover:bg-white/5 transition-colors"
                >
                  <td className="max-w-md truncate text-dark-200 font-medium">
                    {a.summary}
                    {a.automation_label && <span title={chipTitle(a.automation_label)} className={`ml-2 rounded-md border px-1.5 py-0.5 align-middle text-[10px] font-semibold ${labelTone(a.automation_label).className}`}>{a.automation_label}</span>}
                  </td>
                  <td className="whitespace-nowrap"><span className={statusBadgeClass(a.status)}>{a.status?.replace('_', ' ')}</span></td>
                  <td className="text-dark-300 text-xs">{a.assignedToName || (a.assignedTo ? a.assignedTo.slice(0, 8) + '...' : 'Unassigned')}</td>
                  <td className="text-dark-400 text-xs">{new Date(a.createdAt).toLocaleString()}</td>
                  <td className="text-dark-400 text-xs">{a.resolvedAt ? new Date(a.resolvedAt).toLocaleString() : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="text-center py-20 text-dark-400">
            <FileSearch className="w-16 h-16 mx-auto mb-4 opacity-20" />
            <p>No advisories{statusFilter !== 'all' ? ` with status "${statusFilter}"` : ''} yet.</p>
          </div>
        )}
      </div>

      {selectedAdvisory && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-dark-950/70">
          <div className="bg-dark-800 border border-dark-600 rounded-xl shadow-float w-full max-w-3xl max-h-[90vh] flex flex-col">

            <div className="p-6 border-b border-dark-600 flex justify-between items-start bg-dark-900/50 rounded-t-xl">
              <div className="flex items-center gap-3">
                <ShieldAlert className="w-8 h-8 text-eagle-500" />
                <div>
                  <h2 className="text-xl font-bold text-dark-50">Advisory Details</h2>
                  <p className="text-sm text-dark-400 mt-1">
                    Generated {new Date(selectedAdvisory.createdAt).toLocaleString()}
                  </p>
                </div>
              </div>
              <button onClick={() => setSelectedAdvisory(null)} className="text-dark-400 hover:text-dark-50 transition-colors">
                <X className="w-6 h-6" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto custom-scrollbar flex-1 space-y-6">
              <div>
                <h3 className="mb-2 text-base font-semibold text-dark-50">Summary</h3>
                <div className="rounded-lg border border-dark-700 bg-dark-900 p-4 text-sm leading-relaxed text-dark-100">
                  {selectedAdvisory.summary}
                </div>
              </div>
              <div>
                <h3 className="mb-2 text-base font-semibold text-dark-50">Recommended action</h3>
                {selectedAdvisory.automation && (
                  <div className="mb-3" title={selectedAdvisory.automation.reason}>
                    <span className={`inline-block rounded-md border px-2 py-0.5 text-xs font-semibold ${labelTone(selectedAdvisory.automation.label).className}`}>{selectedAdvisory.automation.label}</span>
                    {selectedAdvisory.automation.reason && <p className="mt-1 text-xs text-dark-400">{selectedAdvisory.automation.reason}</p>}
                  </div>
                )}
                {detailState.id === selectedAdvisory.advisoryId && detailState.state === 'loading'
                  ? <p className="text-sm text-dark-400">Loading advisory...</p>
                  : <AdvisoryBody text={selectedAdvisory.recommendedAction} content={selectedAdvisory.content} automation={selectedAdvisory.automation} />}
              </div>
              <SolvePanel advisory={selectedAdvisory} />
              <PlaybookPanel advisory={selectedAdvisory} onAdvisoryChanged={onPlaybookClosed} />
            </div>

            <div className="p-6 border-t border-dark-600 bg-dark-900/50 rounded-b-xl flex justify-between items-center">
              <div className="space-y-1">
                <span className={statusBadgeClass(selectedAdvisory.status)}>
                  {selectedAdvisory.status?.replace('_', ' ')}
                </span>
                {selectedAdvisory.assignedTo && (
                  <p className="text-xs text-dark-400 mt-1">
                    Assigned to: <span className="font-medium text-dark-200">{selectedAdvisory.assignedToName || selectedAdvisory.assignedTo.slice(0, 16) + '...'}</span>
                  </p>
                )}
                {!selectedAdvisory.assignedTo && (
                  <p className="text-xs text-dark-400 mt-1">Assigned to: <span className="text-dark-300">Unassigned</span></p>
                )}
              </div>

              <div className="flex gap-3 flex-wrap">
                <button onClick={() => setSelectedAdvisory(null)} className="btn-secondary">Close</button>
                {canDebugAI && (
                  <button
                    onClick={() => {
                      openAdvisoryChat(selectedAdvisory)
                      setSelectedAdvisory(null)
                    }}
                    className="flex items-center gap-2 px-3 py-2 rounded-lg bg-eagle-500/10 border border-eagle-500/30 text-eagle-400 hover:bg-eagle-500/20 transition-colors text-sm font-medium"
                  >
                    <Sparkles className="w-4 h-4" />
                    Debug with AI
                  </button>
                )}
                {canUpdateAdvisory && selectedAdvisory.status === 'open' && (
                  <button
                    onClick={() => handleAssignToMe(selectedAdvisory.advisoryId)}
                    className="btn-primary flex items-center gap-2 bg-eagle-600 hover:bg-eagle-500 text-on-brand"
                  >
                    <UserPlus className="w-4 h-4" />
                    Assign to Me
                  </button>
                )}
                {canUpdateAdvisory && !['open', 'resolved'].includes(selectedAdvisory.status) && (
                  <button
                    onClick={() => handleStatus(selectedAdvisory.advisoryId, 'resolved')}
                    className="btn-primary flex items-center gap-2"
                  >
                    <CheckCircle className="w-4 h-4" />
                    Mark Resolved
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
