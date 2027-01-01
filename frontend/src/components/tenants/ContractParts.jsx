import { useState } from 'react'
import { ChevronDown, FileText } from 'lucide-react'
import client from '../../api/client'
import StepUpDialog from '../auth/StepUpDialog'
import { ConfirmDialog } from '../common/PageParts'
import { stepUpReady } from '../../utils/mfa.js'
import { CONTRACT_GUIDE, contractDateText, contractLabel, deletionText, isContractDate } from '../../utils/tenantContract.js'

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
export function ContractGuide({ contract, deletionDueAt, defaultOpen = false, rulesOnly = false }) {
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
