import { useCallback, useEffect, useState } from 'react'
import { ChevronDown, FileText } from 'lucide-react'
import client from '../../api/client'
import StepUpDialog from '../auth/StepUpDialog'
import { ConfirmDialog } from '../common/PageParts'
import { stepUpReady } from '../../utils/mfa.js'
import {
  CONTRACT_GUIDE, addDays, canRequestExtension, contractDateText, contractLabel, deletionText, extensionStatusText, isContractDate, malaysiaDate, nextYear,
} from '../../utils/tenantContract.js'

const TONES = {
  ok: 'text-green-400',
  warn: 'text-yellow-400',
  bad: 'text-red-400',
  none: 'text-dark-500',
}

/** The contract's state in a line (Tenants page cell, guide card). */
export function ContractState({ contract, className = '' }) {
  const l = contractLabel(contract)
  return <span className={`text-xs ${TONES[l.tone]} ${className}`}>{l.text}</span>
}

/**
 * "Contract and your data": the tenant's contract dates and the rule (frontend/src/utils/tenantContract.js), so the
 * tenant knows what happens when it ends. `contract` is GET /tenants/:id's contract; `deletionDueAt` a planned deletion.
 * `rulesOnly`: the rule alone (the platform superadmin's Tenants page: what every tenant reads).
 */
export function ContractGuide({ contract, deletionDueAt, defaultOpen = false, rulesOnly = false, tenantId = null }) {
  const [open, setOpen] = useState(defaultOpen)
  const start = contract?.start ? contractDateText(contract.start) : null
  const end = contract?.end ? contractDateText(contract.end) : null
  const deletion = deletionText(deletionDueAt)
  return (
    <section className="glass-card p-5" aria-labelledby="contract-guide-title">
      <div className="flex items-start gap-3">
        <FileText className="mt-0.5 h-5 w-5 shrink-0 text-accent-cyan" aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <h2 id="contract-guide-title" className="text-base font-semibold text-dark-50">{rulesOnly ? 'The contract rule' : 'Contract and your data'}</h2>
          {rulesOnly ? (
            <p className="mt-1 text-sm text-dark-400">What happens when a tenant&apos;s contract ends. Each tenant&apos;s superadmin reads this on their Tenant Management page, with their own dates.</p>
          ) : (<>
          <dl className="mt-2 grid grid-cols-1 gap-x-6 gap-y-1 text-sm sm:grid-cols-3">
            <div><dt className="text-xs text-dark-500">First day</dt><dd className="text-dark-100">{start ?? 'Not recorded'}</dd></div>
            <div><dt className="text-xs text-dark-500">Last day</dt><dd className="text-dark-100">{end ?? 'No end date'}</dd></div>
            <div><dt className="text-xs text-dark-500">Status</dt><dd><ContractState contract={contract} className="text-sm" /></dd></div>
          </dl>
          {deletion && <p className="mt-2 text-sm text-red-400">{deletion}. Contact the platform administrator to stop it.</p>}
          {!end && <p className="mt-2 text-xs text-dark-400">With no end date, nothing happens to your organisation by itself.</p>}
          {tenantId && <ExtensionRequest tenantId={tenantId} contract={contract} />}
          </>)}
          <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open} aria-controls="contract-guide-rules"
            className="mt-3 flex items-center gap-1 text-sm text-eagle-400 hover:text-eagle-300">
            <ChevronDown className={`h-4 w-4 transition-transform ${open ? 'rotate-180' : ''}`} aria-hidden="true" />
            {open ? 'Hide the contract rule' : 'How the contract rule works'}
          </button>
          {open && (
            <ol id="contract-guide-rules" className="mt-3 space-y-3">
              {CONTRACT_GUIDE.map((g, i) => (
                <li key={g.title} className="flex gap-3">
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-eagle-500/15 text-xs font-semibold text-eagle-400">{i + 1}</span>
                  <div className="min-w-0">
                    <h3 className="text-sm font-medium text-dark-50">{g.title}</h3>
                    <p className="mt-0.5 text-sm text-dark-300">{g.body}</p>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </div>
      </div>
    </section>
  )
}

/** The platform superadmin sets a tenant's contract dates (PUT /tenants/:id/contract). */
export function ContractDialog({ tenant, onClose, onSaved }) {
  const [start, setStart] = useState(tenant.contract?.start ?? '')
  const [end, setEnd] = useState(tenant.contract?.end ?? '')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const bad = (start && !isContractDate(start)) || (end && !isContractDate(end)) || (start && end && end < start)
  const save = async () => {
    if (bad || busy) return
    setBusy(true)
    setError('')
    try {
      const res = await client.put(`/tenants/${tenant.tenant_id}/contract`, { contract_start: start || null, contract_end: end || null })
      await onSaved(res.data)
    } catch (err) {
      const d = err?.response?.data?.detail
      setError(typeof d === 'string' && d ? d : 'Could not save the contract dates.')
      setBusy(false)
    }
  }
  return (
    <ConfirmDialog title={`Contract: ${tenant.name}`} confirmLabel={busy ? 'Saving…' : 'Save'} confirmDisabled={busy || !!bad}
      onConfirm={save} onCancel={() => { if (!busy) onClose() }}>
      <p className="text-sm text-dark-300">
        The last day is the last day of service. 30 days before it the tenant&apos;s users see a banner; 30 days after it
        the tenant is suspended, and 90 days after it its data is deleted. A later date undoes both. Leave the last day
        empty for no end date: nothing then happens by itself.
      </p>
      <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="contract-start" className="mb-1.5 block text-sm font-medium text-dark-200">First day</label>
          <input id="contract-start" type="date" value={start} onChange={(e) => setStart(e.target.value)} className="input-field w-full" />
        </div>
        <div>
          <label htmlFor="contract-end" className="mb-1.5 block text-sm font-medium text-dark-200">Last day</label>
          <input id="contract-end" type="date" value={end} min={start || undefined} onChange={(e) => setEnd(e.target.value)} className="input-field w-full" />
        </div>
      </div>
      {start && end && end < start && <p className="mt-2 text-xs text-red-400">The last day comes after the first.</p>}
      {error && <p role="alert" className="mt-3 rounded-lg border border-red-500/30 bg-red-500/10 p-2 text-xs text-red-400">{error}</p>}
    </ConfirmDialog>
  )
}

/**
 * Ask for a deactivated tenant's deletion (POST /tenants/:id/deletion): its name typed exactly, a reason, and the
 * caller's password and code. It falls due 30 days later and can be cancelled until then.
 */
export function DeleteTenantDialog({ tenant, onClose, onDone }) {
  const [name, setName] = useState('')
  const [reason, setReason] = useState('')
  const submit = async (stepUp) => {
    const res = await client.post(`/tenants/${tenant.tenant_id}/deletion`, { confirm_name: name, reason, ...stepUp })
    await onDone(res.data)
  }
  return (
    <StepUpDialog title={`Delete tenant: ${tenant.name}`} confirmLabel="Plan the deletion" danger idPrefix="delete-tenant"
      onSubmit={submit} onCancel={onClose} isReady={(s) => name === tenant.name && reason.trim() !== '' && stepUpReady(s)}>
      <p className="text-sm text-dark-300">
        In 30 days the tenant&apos;s data is deleted: devices, alerts, scans, software lists, reports, agents and
        integrations, and its users&apos; personal details. A record that the tenant existed and its audit log stay.
        You can cancel until then; after that it cannot be undone.
      </p>
      <div className="mt-4 space-y-3">
        <div>
          <label htmlFor="delete-tenant-name" className="mb-1.5 block text-sm font-medium text-dark-200">
            Type <span className="font-mono text-dark-50">{tenant.name}</span> to confirm
          </label>
          <input id="delete-tenant-name" type="text" value={name} onChange={(e) => setName(e.target.value)} className="input-field w-full" autoComplete="off" />
        </div>
        <div>
          <label htmlFor="delete-tenant-reason" className="mb-1.5 block text-sm font-medium text-dark-200">Reason</label>
          <input id="delete-tenant-reason" type="text" value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)}
            placeholder="e.g. Contract ended early at the customer's request" className="input-field w-full" autoComplete="off" />
        </div>
      </div>
    </StepUpDialog>
  )
}

const errorOf = (err, fallback) => {
  const d = err?.response?.data?.detail
  return typeof d === 'string' && d ? d : fallback
}

/**
 * The tenant superadmin's contract extension request (routes/contractRequests.ts): the latest one's state, and a
 * button to ask (while the contract runs or is in its grace) or to withdraw a waiting one.
 */
function ExtensionRequest({ tenantId, contract }) {
  const [latest, setLatest] = useState(null)
  const [asking, setAsking] = useState(false)
  const [error, setError] = useState('')
  const load = useCallback(() => client.get(`/tenants/${tenantId}/contract-requests`)
    .then((res) => setLatest(res.data.requests?.[0] ?? null)).catch(() => {}), [tenantId])
  useEffect(() => { load() }, [load])

  const withdraw = async () => {
    if (!confirm('Withdraw your extension request?')) return
    setError('')
    try {
      await client.post(`/tenants/${tenantId}/contract-requests/${latest.request_id}/withdraw`)
      await load()
    } catch (err) { setError(errorOf(err, 'Could not withdraw the request.')) }
  }

  const open = latest?.status === 'open'
  const status = extensionStatusText(latest)
  return (
    <div className="mt-3 rounded-lg border border-dark-700/60 bg-dark-800/40 p-3">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 text-sm">
          <p className="font-medium text-dark-100">Contract extension</p>
          {status ? (
            <p className={`text-xs ${latest.status === 'declined' ? 'text-red-400' : open ? 'text-yellow-400' : 'text-dark-400'}`}>
              {status}{latest.decision_note ? `. ${latest.decision_note}` : ''}
            </p>
          ) : (
            <p className="text-xs text-dark-400">Ask the platform administrator for a later last day. The price and terms are agreed with them directly.</p>
          )}
        </div>
        {open ? (
          <button type="button" onClick={withdraw} className="btn-secondary shrink-0 text-xs py-1.5">Withdraw request</button>
        ) : canRequestExtension(contract) ? (
          <button type="button" onClick={() => setAsking(true)} className="btn-primary shrink-0 text-xs py-1.5">Request extension</button>
        ) : null}
      </div>
      {error && <p role="alert" className="mt-2 text-xs text-red-400">{error}</p>}
      {asking && <RequestExtensionDialog tenantId={tenantId} contract={contract} onClose={() => setAsking(false)}
        onDone={async () => { setAsking(false); await load() }} />}
    </div>
  )
}

function RequestExtensionDialog({ tenantId, contract, onClose, onDone }) {
  const [end, setEnd] = useState(nextYear(contract.end))
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const min = addDays(contract.end, 1)
  const bad = !isContractDate(end) || end < min
  const send = async () => {
    if (bad || busy) return
    setBusy(true)
    setError('')
    try {
      await client.post(`/tenants/${tenantId}/contract-requests`, { requested_end: end, ...(message.trim() ? { message: message.trim() } : {}) })
      await onDone()
    } catch (err) {
      setError(errorOf(err, 'Could not send the request.'))
      setBusy(false)
    }
  }
  return (
    <ConfirmDialog title="Request a contract extension" confirmLabel={busy ? 'Sending…' : 'Send request'} confirmDisabled={busy || bad}
      onConfirm={send} onCancel={() => { if (!busy) onClose() }}>
      <p className="text-sm text-dark-300">
        The platform administrator is emailed and will contact you about the price and terms. Once they approve, the
        new last day is set here. Nothing changes until then; your current last day is {contractDateText(contract.end)}.
      </p>
      <div className="mt-4 space-y-3">
        <div>
          <label htmlFor="extension-end" className="mb-1.5 block text-sm font-medium text-dark-200">New last day</label>
          <input id="extension-end" type="date" value={end} min={min} onChange={(e) => setEnd(e.target.value)} className="input-field w-full" />
        </div>
        <div>
          <label htmlFor="extension-message" className="mb-1.5 block text-sm font-medium text-dark-200">Message (optional)</label>
          <input id="extension-message" type="text" value={message} maxLength={1000} onChange={(e) => setMessage(e.target.value)}
            placeholder="e.g. Renewing for one year; purchase order to follow" className="input-field w-full" autoComplete="off" />
        </div>
      </div>
      {error && <p role="alert" className="mt-3 rounded-lg border border-red-500/30 bg-red-500/10 p-2 text-xs text-red-400">{error}</p>}
    </ConfirmDialog>
  )
}

/**
 * The platform superadmin answers a tenant's extension request: approve (the last day asked for, or another agreed
 * one) or decline with a note. The tenant's requester is emailed either way.
 */
export function ReviewExtensionDialog({ tenant, onClose, onDone }) {
  const r = tenant.extension_request
  const [decision, setDecision] = useState('approve')
  const [end, setEnd] = useState(r.requested_end)
  const [note, setNote] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const today = malaysiaDate()
  const bad = decision === 'approve' ? (!isContractDate(end) || end < today) : !note.trim()
  const send = async () => {
    if (bad || busy) return
    setBusy(true)
    setError('')
    try {
      const base = `/tenants/${tenant.tenant_id}/contract-requests/${r.request_id}`
      const res = decision === 'approve'
        ? await client.post(`${base}/approve`, { contract_end: end, ...(note.trim() ? { note: note.trim() } : {}) })
        : await client.post(`${base}/decline`, { note: note.trim() })
      await onDone(decision, res.data)
    } catch (err) {
      setError(errorOf(err, 'Could not save the decision.'))
      setBusy(false)
    }
  }
  return (
    <ConfirmDialog title={`Contract extension: ${tenant.name}`} confirmLabel={busy ? 'Saving…' : decision === 'approve' ? 'Approve' : 'Decline'}
      danger={decision === 'decline'} confirmDisabled={busy || bad} onConfirm={send} onCancel={() => { if (!busy) onClose() }}>
      <dl className="grid grid-cols-1 gap-2 text-sm sm:grid-cols-2">
        <div><dt className="text-xs text-dark-500">Asked by</dt><dd className="text-dark-100">{r.requested_by ?? 'A former user'}</dd></div>
        <div><dt className="text-xs text-dark-500">Asked on</dt><dd className="text-dark-100">{r.created_at ? contractDateText(malaysiaDate(new Date(r.created_at))) : '—'}</dd></div>
        <div><dt className="text-xs text-dark-500">Current last day</dt><dd className="text-dark-100">{r.current_end ? contractDateText(r.current_end) : '—'}</dd></div>
        <div><dt className="text-xs text-dark-500">Asked for</dt><dd className="text-dark-100">{contractDateText(r.requested_end)}</dd></div>
      </dl>
      {r.message && <p className="mt-3 rounded-lg border border-dark-700/60 bg-dark-800/40 p-2 text-sm text-dark-200">{r.message}</p>}
      <p className="mt-3 text-xs text-dark-400">Agree the price and terms with the tenant first; the system takes no payment.</p>
      <div className="mt-4 flex gap-1 rounded-lg border border-dark-700/50 bg-dark-800/60 p-1" role="radiogroup" aria-label="Decision">
        {[['approve', 'Approve'], ['decline', 'Decline']].map(([k, label]) => (
          <button key={k} type="button" role="radio" aria-checked={decision === k} onClick={() => { setDecision(k); setError('') }}
            className={`flex-1 rounded-md py-1.5 text-xs transition-colors ${decision === k ? 'bg-eagle-500/20 text-eagle-400' : 'text-dark-400 hover:text-dark-50'}`}>
            {label}
          </button>
        ))}
      </div>
      <div className="mt-3 space-y-3">
        {decision === 'approve' && (
          <div>
            <label htmlFor="review-end" className="mb-1.5 block text-sm font-medium text-dark-200">New last day</label>
            <input id="review-end" type="date" value={end} min={today} onChange={(e) => setEnd(e.target.value)} className="input-field w-full" />
          </div>
        )}
        <div>
          <label htmlFor="review-note" className="mb-1.5 block text-sm font-medium text-dark-200">
            {decision === 'approve' ? 'Note to the tenant (optional)' : 'Why (sent to the tenant)'}
          </label>
          <input id="review-note" type="text" value={note} maxLength={1000} onChange={(e) => setNote(e.target.value)} className="input-field w-full" autoComplete="off" />
        </div>
      </div>
      {error && <p role="alert" className="mt-3 rounded-lg border border-red-500/30 bg-red-500/10 p-2 text-xs text-red-400">{error}</p>}
    </ConfirmDialog>
  )
}
