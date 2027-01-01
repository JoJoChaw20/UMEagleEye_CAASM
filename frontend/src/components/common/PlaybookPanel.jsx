import { useCallback, useEffect, useRef, useState } from 'react'
import { ShieldCheck } from 'lucide-react'
import client from '../../api/client'
import { useAuth } from '../../context/AuthContext'
import { ConfirmDialog } from './PageParts'
import StepUpDialog from '../auth/StepUpDialog'
import { errorText } from '../auth/AuthParts'
import { canStartPlaybook, fixRunLine, gateStep, isLive, playbooksAvailable, runBadges, runHeadline, runStarter, stepResult, stepTone, verificationRuns } from '../../utils/playbookView.js'

const TONE = {
  ok: 'border-green-500/40 text-green-400',
  wait: 'border-amber-500/40 text-amber-400',
  bad: 'border-red-500/40 text-red-400',
  idle: 'border-dark-600 text-dark-400',
}
const when = (v) => (v ? new Date(v).toLocaleString() : '')

/**
 * The verification playbook of one advisory: start it, follow its steps, and answer its approval
 * gate (password + MFA code). Everything the server sends is shown as text.
 */
export default function PlaybookPanel({ advisory, onAdvisoryChanged }) {
  const { can, isPlatformSuperadmin } = useAuth()
  const [runs, setRuns] = useState([])
  const [available, setAvailable] = useState(false) // the server has no playbook queue: show nothing
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [dialog, setDialog] = useState(null) // 'approve' | 'reject' | 'cancel'
  const [note, setNote] = useState('')
  const [reason, setReason] = useState('')
  const closedSeen = useRef(new Set())
  const advisoryId = advisory?.advisoryId

  const load = useCallback(async () => {
    if (!advisoryId) return
    try {
      const { data } = await client.get('/playbooks/runs', { params: { advisory_id: advisoryId, limit: 5 } })
      const list = data?.runs || []
      setAvailable(playbooksAvailable(data))
      setRuns(list)
      const latest = verificationRuns(list)[0]
      if (latest?.outcome === 'closed' && !closedSeen.current.has(latest.run_id)) {
        closedSeen.current.add(latest.run_id)
        if (latest.completed_at && Date.now() - Date.parse(latest.completed_at) < 10 * 60_000) onAdvisoryChanged?.()
      }
    } catch (err) {
      setError(errorText(err, 'Could not load the playbook runs.'))
    }
  }, [advisoryId, onAdvisoryChanged])

  useEffect(() => { setRuns([]); setAvailable(false); setError(''); load() }, [load])

  const run = verificationRuns(runs)[0] || null
  const live = isLive(run)
  const fixLine = fixRunLine(runs)
  useEffect(() => {
    if (!live || !available) return undefined
    const t = setInterval(load, 5000)
    return () => clearInterval(t)
  }, [live, available, load])

  const act = async (fn) => {
    setBusy(true)
    setError('')
    try { await fn(); await load() } catch (err) { setError(errorText(err, 'That did not work. Try again.')) } finally { setBusy(false) }
  }

  const start = () => act(async () => {
    try {
      await client.post('/playbooks/runs', { advisory_id: advisoryId })
    } catch (err) {
      if (err.response?.status !== 409) throw err // 409: one is already going; load() shows it
    }
  })

  const gate = gateStep(run)
  const mayAnswer = can('advisory.generate') && !isPlatformSuperadmin
  const showStart = canStartPlaybook({ can, isPlatformSuperadmin, advisory, runs })

  if (!available) return null

  return (
    <div>
      <h3 className="mb-2 flex items-center gap-2 text-base font-semibold text-dark-50">
        <ShieldCheck className="h-4 w-4" /> Verification playbook
      </h3>
      <div className="rounded-lg border border-dark-700 bg-dark-900 p-4 text-sm text-dark-100 space-y-3">
        {!run && <p className="text-dark-400">Fixed it? Run the verification playbook: the agent re-checks the device, and the advisory closes only after the problem is gone and you approve.</p>}
        {run && (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium">{run.playbook_name} · {run.label}</span>
              <span className="text-xs text-dark-400">Started by {runStarter(run)} · {when(run.started_at)}</span>
            </div>
            {runBadges(run).length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {runBadges(run).map(b => (
                  <span key={b} className={`rounded border px-1.5 text-xs ${b === 'Started automatically' ? 'border-eagle-500/40 text-eagle-300' : 'border-red-500/40 text-red-400'}`}>{b}</span>
                ))}
              </div>
            )}
            <p className={run.status === 'failed' || run.status === 'rejected' ? 'text-red-400' : 'text-dark-200'}>{runHeadline(run)}</p>
            <ol className="space-y-2">
              {run.steps.map((s) => (
                <li key={s.index} className="flex gap-3">
                  <span className={`mt-0.5 h-fit shrink-0 rounded border px-1.5 text-xs ${TONE[stepTone(s.status)]}`}>{s.status.replace('_', ' ')}</span>
                  <div className="min-w-0">
                    <p className="text-dark-100">{s.index + 1}. {s.name}</p>
                    {stepResult(s) && <p className="text-xs text-dark-400 break-words">{stepResult(s)}</p>}
                    {s.approval_by_name && (
                      <p className="text-xs text-dark-400">
                        {s.status === 'rejected' ? 'Rejected' : 'Approved'} by {s.approval_by_name} · {when(s.approval_at)}
                        {s.approval_note ? ` · ${s.approval_note}` : ''}
                      </p>
                    )}
                  </div>
                </li>
              ))}
            </ol>
          </>
        )}
        {fixLine && <p className="text-xs text-dark-400">{fixLine}</p>}
        {error && <p className="text-red-400" role="alert">{error}</p>}
        <div className="flex flex-wrap gap-2">
          {showStart && <button type="button" className="btn-primary" disabled={busy} onClick={start}>{run ? 'Verify again' : 'Verify fix'}</button>}
          {gate && mayAnswer && (
            <>
              <button type="button" className="btn-primary" disabled={busy} onClick={() => { setNote(''); setDialog('approve') }}>Approve closing</button>
              <button type="button" className="btn-secondary" disabled={busy} onClick={() => { setReason(''); setDialog('reject') }}>Reject</button>
            </>
          )}
          {live && mayAnswer && <button type="button" className="btn-secondary" disabled={busy} onClick={() => setDialog('cancel')}>Cancel run</button>}
        </div>
      </div>

      {dialog === 'approve' && gate && (
        <StepUpDialog title="Approve closing" confirmLabel="Approve" idPrefix="playbook-approve"
          onCancel={() => setDialog(null)}
          onSubmit={async (body) => {
            await client.post(`/playbooks/runs/${run.run_id}/steps/${gate.index}/approve`, { ...body, ...(note.trim() ? { note: note.trim() } : {}) })
            setDialog(null)
            await load()
          }}>
          <p className="mb-3 text-sm text-dark-200">{stepResult(gate) || 'Approving closes the open advisory of this alert.'}</p>
          <label className="mb-3 block text-sm text-dark-300">
            Note (optional)
            <input className="input-field mt-1 w-full" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
          </label>
        </StepUpDialog>
      )}

      {dialog === 'reject' && gate && (
        <ConfirmDialog title="Reject closing" confirmLabel="Reject" danger confirmDisabled={busy || reason.trim().length < 3}
          onCancel={() => setDialog(null)}
          onConfirm={() => act(async () => {
            await client.post(`/playbooks/runs/${run.run_id}/steps/${gate.index}/reject`, { reason: reason.trim() })
            setDialog(null)
          })}>
          <label className="block text-sm text-dark-300">
            Why? (required)
            <input className="input-field mt-1 w-full" maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
          </label>
        </ConfirmDialog>
      )}

      {dialog === 'cancel' && run && (
        <ConfirmDialog title="Cancel this run?" confirmLabel="Cancel run" danger confirmDisabled={busy}
          onCancel={() => setDialog(null)}
          onConfirm={() => act(async () => {
            await client.post(`/playbooks/runs/${run.run_id}/cancel`)
            setDialog(null)
          })}>
          <p className="text-sm text-dark-200">The run stops. Nothing is closed. A scan already sent to the agent still runs.</p>
        </ConfirmDialog>
      )}
    </div>
  )
}
