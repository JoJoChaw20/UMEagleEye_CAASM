import { useCallback, useEffect, useState } from 'react'
import { Wrench } from 'lucide-react'
import client from '../../api/client'
import { useAuth } from '../../context/AuthContext'
import { ConfirmDialog } from './PageParts'
import StepUpDialog from '../auth/StepUpDialog'
import { errorText } from '../auth/AuthParts'
import { stepUpReady } from '../../utils/mfa.js'
import { kindBadge, RISK_STYLE } from '../../utils/advisoryView.js'
import { connectLocal, runGrant, DEFAULT_ADDRESS } from '../../utils/localMcp.js'
import {
  ALREADY_GRANTED_TEXT, UNCONFIRMED_TEXT, canResume, canRun, checkSeen, confirmOk, grantProblem, hasLocalStep, headline, keepGoing,
  needsConfirm, notYourDeviceText, panelHidden, publicKeyPem, reportChoices, reportFor, reportLostText, rollbackNote, runHasLocal, runPlan,
  sameDevice, stepState,
} from '../../utils/solveView.js'

const TONE = {
  done: 'border-green-500/40 text-green-400',
  failed: 'border-red-500/40 text-red-400',
  skipped: 'border-dark-600 text-dark-400',
  running: 'border-amber-500/40 text-amber-400',
  unconfirmed: 'border-amber-500/40 text-amber-400',
  granted: 'border-amber-500/40 text-amber-400',
  pending: 'border-dark-600 text-dark-300',
  manual: 'border-dark-600 text-dark-400',
}
const REPORT_LABEL = { done: 'Report as done', failed: 'Report as failed', skipped: 'Report as skipped' }
const statusOf = (e) => e?.response?.status
const detailOf = (e) => e?.response?.data?.detail

/**
 * Solve: run the fix steps of an advisory on this engineer's own machine through the local tool. The
 * token and the local address live in this component's state only. A report is evidence; detection closes.
 */
export default function SolvePanel({ advisory }) {
  const { can, isPlatformSuperadmin } = useAuth()
  const advisoryId = advisory?.advisoryId
  const canUpdate = can('advisory.update') && !isPlatformSuperadmin
  const hasLocal = hasLocalStep(advisory?.content?.steps)
  const [probe, setProbe] = useState('unknown') // 'ok' | 'unavailable' | 'unknown'
  const [address, setAddress] = useState(DEFAULT_ADDRESS)
  const [token, setToken] = useState('')
  const [conn, setConn] = useState(null) // { hostname, elevated } once connected
  const [run, setRun] = useState(null) // { run_id, run_status, steps, target }
  const [ticked, setTicked] = useState({})
  const [session, setSession] = useState({}) // step_id -> 'running' | 'unconfirmed' | 'granted'
  const [seen, setSeen] = useState({}) // step_id -> what a check saw on this device (this browser only, never reported)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [staleRunId, setStaleRunId] = useState('')
  const [dialog, setDialog] = useState(null) // { kind: 'confirm', step } | { kind: 'cancel' }
  const [typed, setTyped] = useState('')
  const [pem, setPem] = useState('') // the grant public key, for the local tool's --public-key file
  const [keyCopy, setKeyCopy] = useState('') // '' | 'copied' | 'manual' (clipboard blocked: show the key to copy by hand)

  useEffect(() => {
    setProbe('unknown'); setRun(null); setTicked({}); setSession({}); setSeen({}); setError(''); setStaleRunId(''); setDialog(null)
    setPem(''); setKeyCopy('')
    if (!canUpdate || !hasLocal || !advisoryId) return undefined
    let live = true
    client.get('/solve/public-key')
      .then(({ data }) => { if (live) { setPem(publicKeyPem(data)); setProbe('ok') } })
      .catch((e) => live && setProbe([503, 403].includes(statusOf(e)) ? 'unavailable' : 'unknown'))
    return () => { live = false }
  }, [advisoryId, canUpdate, hasLocal])

  const mark = (stepId, state) => setSession((s) => {
    const n = { ...s }
    if (state) n[stepId] = state; else delete n[stepId]
    return n
  })
  const applyResult = (stepId, outcome, runStatus) => {
    if (runStatus === 'awaiting_reconnect') setConn(null) // the device restarts: the old token is gone
    setRun((r) => r && ({
    ...r, run_status: runStatus || r.run_status,
    steps: r.steps.map((s) => (s.step_id === stepId ? { ...s, result: outcome } : s)),
  }))
  }

  const openRun = useCallback(async () => {
    setError(''); setStaleRunId('')
    try {
      const { data } = await client.post(`/solve/advisories/${advisoryId}/runs`)
      setRun(data)
      if (!runHasLocal(data.steps)) setProbe('unavailable') // nothing for the local tool: show nothing, like PlaybookPanel
      return data
    } catch (e) {
      if (statusOf(e) === 409 && e.response?.data?.run_id) setStaleRunId(e.response.data.run_id)
      setError(errorText(e, 'Could not start Solve.'))
      return null
    }
  }, [advisoryId])

  const connect = async () => {
    setBusy(true); setError('')
    const r = await connectLocal({ address, token })
    setBusy(false)
    if (r.ok) setConn({ hostname: r.hostname, elevated: r.elevated }); else { setConn(null); setError(r.message) }
  }

  const report = async (stepId, outcome, note) => {
    const { data } = await client.post(`/solve/runs/${run.run_id}/steps/${encodeURIComponent(stepId)}/result`, { outcome, ...(note ? { note } : {}) })
    mark(stepId, null)
    applyResult(stepId, outcome, data?.run_status)
    return data
  }

  /** A grant answer that is not a plain error: sets the panel state for the 409 cases we know. */
  const grantFailed = (step, e) => {
    const p = grantProblem(statusOf(e), detailOf(e))
    if (p === 'resume') { setConn(null); setRun((r) => ({ ...r, run_status: 'awaiting_reconnect' })); setError('The device restarted. Reconnect your local tool, then press Resume.') }
    else if (p === 'already_granted') { mark(step.step_id, 'granted'); setError(ALREADY_GRANTED_TEXT) }
    else setError(errorText(e, 'Could not get a grant for this step.'))
  }

  /**
   * Check the local tool answers, on the run's target device, before a grant is requested, so a tool that is down or
   * on another machine never burns one (the tool would refuse the grant anyway).
   */
  const ensureLocal = async () => {
    const r = await connectLocal({ address, token })
    if (!r.ok) {
      setConn(null)
      setError(r.message)
      return false
    }
    setConn({ hostname: r.hostname, elevated: r.elevated })
    const target = run?.target?.hostname
    if (!sameDevice(r.hostname, target)) { setError(notYourDeviceText(target || 'another device')); return false }
    return true
  }

  /** Ask the Worker for the grant; null (with the panel state set) when the step cannot go on. */
  const getGrant = async (step, body = {}) => {
    if (!(await ensureLocal())) return null
    try {
      const { data } = await client.post(`/solve/runs/${run.run_id}/steps/${encodeURIComponent(step.step_id)}/grant`, body)
      return data.grant
    } catch (e) {
      grantFailed(step, e)
      return null
    }
  }

  /** Run the plan in order; stops at the first failure, refusal, lost reply or question. */
  const drive = async (steps, pre) => {
    setBusy(true); setError('')
    try {
      for (const item of runPlan(steps, ticked)) {
        const step = steps.find((s) => s.step_id === item.step_id)
        if (item.action === 'skip') {
          const d = await report(step.step_id, 'skipped')
          if (!keepGoing(d?.run_status)) return
          continue
        }
        if (item.action === 'wait') { setError(`Report step "${step.text}" as done or skipped, then press Run again.`); return }
        let grant = pre?.step_id === step.step_id ? pre.grant : null
        if (!grant) {
          if (needsConfirm(step)) {
            if (!(await ensureLocal())) return
            setTyped(''); setDialog({ kind: 'confirm', step }); return
          }
          grant = await getGrant(step)
          if (!grant) return
        }
        mark(step.step_id, 'running')
        const r = await runGrant({ address, token, grant })
        if (!r.ok) {
          if (r.ran === false) { mark(step.step_id, 'granted'); setError(`${r.message} ${ALREADY_GRANTED_TEXT}`) }
          else { mark(step.step_id, 'unconfirmed'); setError(UNCONFIRMED_TEXT) }
          return
        }
        const saw = checkSeen(step, r)
        if (saw) setSeen((v) => ({ ...v, [step.step_id]: saw }))
        const { outcome, note } = reportFor(r)
        let d
        try { d = await report(step.step_id, outcome, note) } catch (e) {
          mark(step.step_id, 'granted')
          setError(`${reportLostText(outcome)} (${errorText(e, 'Could not reach the server.')})`)
          return
        }
        if (!keepGoing(d?.run_status)) return
        if (outcome === 'failed') { setError(note ? `The local tool refused this step: ${note}` : 'This step failed. Later steps were not run.'); return }
      }
    } catch (e) {
      setError(errorText(e, 'That did not work. Try again.'))
    } finally { setBusy(false) }
  }

  const copyKey = async () => {
    try {
      await navigator.clipboard.writeText(pem)
      setKeyCopy('copied')
      setTimeout(() => setKeyCopy((k) => (k === 'copied' ? '' : k)), 1800)
    } catch { setKeyCopy('manual') }
  }

  const act = async (fn) => {
    setBusy(true); setError('')
    try { await fn() } catch (e) { setError(errorText(e, 'That did not work. Try again.')) } finally { setBusy(false) }
  }

  if (panelHidden({ canUpdate, probe, hasLocal })) return null

  const steps = run?.steps || []
  const next = steps.find((s) => !s.result)
  const sess = next ? session[next.step_id] : null
  const connected = !!conn
  const line = run ? headline(run.run_status) : ''

  return (
    <div>
      <h3 className="mb-2 flex items-center gap-2 text-base font-semibold text-dark-50">
        <Wrench className="h-4 w-4" /> Solve on this computer
      </h3>
      <div className="rounded-lg border border-dark-700 bg-dark-900 p-4 text-sm text-dark-100 space-y-3">
        <div className="space-y-2">
          <p className="font-medium">Connect your local tool</p>
          <p className="text-xs text-dark-400">Start the EagleEye local tool on the affected device and paste the token it prints. It only runs signed steps for that device.</p>
          {pem && (
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <button type="button" className="btn-secondary" onClick={copyKey}>{keyCopy === 'copied' ? 'Copied' : 'Copy public key'}</button>
                <span className="text-xs text-dark-400">Save it as <code className="text-dark-200">grant-public.pem</code> and start the tool with <code className="text-dark-200">--public-key grant-public.pem</code>.</span>
              </div>
              {keyCopy === 'manual' && (
                <textarea className="input-field w-full font-mono text-xs" rows={4} readOnly aria-label="Grant public key" value={pem}
                  onFocus={(e) => e.target.select()} />
              )}
            </div>
          )}
          <div className="flex flex-wrap gap-2">
            <input className="input-field w-56" aria-label="Local tool address" value={address} onChange={(e) => setAddress(e.target.value)} />
            <input className="input-field w-64" type="password" autoComplete="off" aria-label="Local tool token" placeholder="Token" value={token} onChange={(e) => setToken(e.target.value)} />
            <button type="button" className="btn-secondary" disabled={busy || !token.trim()} onClick={connect}>{connected ? 'Reconnect' : 'Connect'}</button>
          </div>
          {connected && <p className="text-xs text-green-400">Connected to {conn.hostname || 'the local tool'}{conn.elevated ? '' : ' (not elevated: blocking a port or stopping a service will be refused)'}.</p>}
        </div>

        {!run && <button type="button" className="btn-primary" disabled={busy} onClick={() => act(openRun)}>Show fix steps</button>}

        {run && (
          <>
            {run.target?.hostname && <p className="text-xs text-dark-400">Target device: {run.target.hostname}. The local tool refuses the steps if it runs on another machine.</p>}
            {connected && run.target?.hostname && !sameDevice(conn.hostname, run.target.hostname) && (
              <p className="text-xs text-amber-400">{notYourDeviceText(run.target.hostname)}</p>
            )}
            {line && <p className="text-dark-200">{line}</p>}
            <ol className="space-y-2">
              {steps.map((s, i) => {
                const state = stepState(s, session)
                const open = !s.result && run.run_status === 'running'
                const rb = rollbackNote(s)
                return (
                  <li key={s.step_id} className="flex gap-3">
                    <input type="checkbox" className="mt-1 h-4 w-4 shrink-0" aria-label={`Run step ${i + 1}`}
                      disabled={!open || busy} checked={!!ticked[s.step_id]}
                      onChange={(e) => setTicked((t) => ({ ...t, [s.step_id]: e.target.checked }))} />
                    <div className="min-w-0 flex-1">
                      <p className="text-dark-100 break-words">{i + 1}. {s.text}</p>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs">
                        <span className={`rounded border px-1.5 ${TONE[state] || TONE.pending}`}>{state}</span>
                        <span className="rounded border border-dark-600 px-1.5 text-dark-300">{kindBadge(s.kind).text}</span>
                        {s.local && <span className={`rounded border px-1.5 ${RISK_STYLE[s.risk] || RISK_STYLE.low}`}>{s.risk} risk</span>}
                        {s.reboot && <span className="rounded border border-amber-500/30 px-1.5 text-amber-400">Restarts the device</span>}
                      </div>
                      {rb && <p className={`mt-1 text-xs break-words ${s.rollback ? 'text-dark-400' : 'text-amber-400'}`}>{rb}</p>}
                      {seen[s.step_id] && <p className="mt-1 text-xs break-words text-dark-300">{seen[s.step_id]}</p>}
                    </div>
                  </li>
                )
              })}
            </ol>
            {error && <p className="text-red-400" role="alert">{error}</p>}
            <div className="flex flex-wrap gap-2">
              {run.run_status === 'awaiting_reconnect' ? (
                <button type="button" className="btn-primary" disabled={!canResume({ connected, runStatus: run.run_status, busy })}
                  title={connected ? '' : 'Reconnect your local tool first'}
                  onClick={() => act(async () => { await client.post(`/solve/runs/${run.run_id}/resume`); await openRun() })}>Resume</button>
              ) : (
                <button type="button" className="btn-primary" disabled={!canRun({ connected, steps, ticked, busy, runStatus: run.run_status, session })}
                  onClick={() => drive(steps)}>Run</button>
              )}
              {next && !busy && run.run_status === 'running' && reportChoices(next, sess).map((outcome) => (
                <button key={outcome} type="button" className="btn-secondary" onClick={() => act(() => report(next.step_id, outcome))}>{REPORT_LABEL[outcome]}</button>
              ))}
              {!['cancelled', 'completed'].includes(run.run_status) && (
                <button type="button" className="btn-secondary" disabled={busy} onClick={() => setDialog({ kind: 'cancel' })}>Cancel run</button>
              )}
            </div>
          </>
        )}
        {!run && error && <p className="text-red-400" role="alert">{error}</p>}
        {!run && staleRunId && (
          <button type="button" className="btn-secondary" disabled={busy}
            onClick={() => act(async () => { await client.post(`/solve/runs/${staleRunId}/cancel`); setStaleRunId(''); await openRun() })}>Cancel the old run and start again</button>
        )}
      </div>

      {dialog?.kind === 'confirm' && (
        <StepUpDialog title="Confirm a high-risk step" confirmLabel="Run step" danger idPrefix="solve-confirm"
          isReady={(a) => stepUpReady(a) && confirmOk(dialog.step, typed)}
          onCancel={() => setDialog(null)}
          onSubmit={async (body) => {
            const step = dialog.step
            if (!(await ensureLocal())) { setDialog(null); return }
            let data
            try {
              ;({ data } = await client.post(`/solve/runs/${run.run_id}/steps/${encodeURIComponent(step.step_id)}/grant`, { ...body, confirm_name: typed.trim() }))
            } catch (e) {
              if ([400, 401, 429].includes(statusOf(e))) throw e // wrong name, password or code: stay in the dialog
              setDialog(null)
              grantFailed(step, e)
              return
            }
            setDialog(null)
            await drive(steps, { step_id: step.step_id, grant: data.grant })
          }}>
          <p className="mb-3 text-sm text-dark-200 break-words">{dialog.step.text}</p>
          <label className="mb-3 block text-sm text-dark-300">
            Type the action name <code className="text-dark-100">{dialog.step.action_key}</code> to confirm
            <input className="input-field mt-1 w-full" autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} />
          </label>
        </StepUpDialog>
      )}

      {dialog?.kind === 'cancel' && run && (
        <ConfirmDialog title="Cancel this run?" confirmLabel="Cancel run" danger confirmDisabled={busy}
          onCancel={() => setDialog(null)}
          onConfirm={() => act(async () => {
            await client.post(`/solve/runs/${run.run_id}/cancel`)
            setDialog(null); setRun(null); setTicked({}); setSession({}); setSeen({})
          })}>
          <p className="text-sm text-dark-200">The run stops. Steps already done stay done on the device. Nothing is closed.</p>
        </ConfirmDialog>
      )}
    </div>
  )
}
