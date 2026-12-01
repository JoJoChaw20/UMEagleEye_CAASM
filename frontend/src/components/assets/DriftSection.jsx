// Drift detection on the asset page (backend services/drift.ts): the drift baseline with every field the
// check compares, the drift history (GET /assets/:id/drift: every change, with what happened to it), and
// "Set drift baseline", which lists what it accepts before it does (POST /assets/:id/baseline, dry run).
// Not the Security baseline (the RMiT checks, BaselineSection.jsx).
import { useCallback, useEffect, useState } from 'react'
import { Bookmark, History, Save, X } from 'lucide-react'
import client from '../../api/client'
import { Section, Field, Empty, fmtDateTime } from './DetailParts'
import { timeAgo } from '../common/alertMeta'

// asset_drift.field, in words
export const DRIFT_FIELD = {
  port: 'Open port (network scan)', agent_port: 'Listening port (agent)', os_version: 'OS version', hostname: 'Hostname',
  mac_address: 'MAC address', internet_facing: 'Internet-facing', device_type: 'Device type', firmware: 'Firmware',
  local_admins: 'Local administrators', software: 'Software',
}
const OUTCOME = {
  alerted:  ['Alert raised', 'border-amber-500/40 bg-amber-500/10 text-amber-300'],
  recorded: ['Recorded', 'border-dark-600 bg-dark-700/50 text-dark-300'],
  accepted: ['Accepted', 'border-green-500/30 bg-green-500/10 text-green-300'],
  reverted: ['Changed back', 'border-dark-600 bg-dark-700/50 text-dark-300'],
}
const SOURCE = { scan: 'a network scan', agent: 'the agent', network_agent: 'the network agent', person: 'a person' }
const list = (v) => (Array.isArray(v) && v.length ? v.join(', ') : null)

/** What changed, in one line: "80 opened", "pc → pc-2", "7-Zip 23 installed". */
export function changeText(r) {
  if (r.field === 'port' || r.field === 'agent_port') {
    if (r.to && r.from) return `${r.to} opened, ${r.from} closed`
    return r.to ? `${r.to} opened` : `${r.from} closed`
  }
  if (r.field === 'software') return r.from && r.to ? `${r.from} → ${r.to}` : r.to ? (r.to.startsWith('and ') ? r.to : `${r.to} installed`) : `${r.from} removed`
  if (r.field === 'local_admins' && !r.to) return `${r.from} removed`
  if (r.from == null) return r.to
  return `${r.from} → ${r.to ?? 'none'}`
}

/** The confirmation of "Set drift baseline": what it accepts, then the write. */
export function SetDriftBaselineModal({ assetId, name, onClose, onDone }) {
  const [preview, setPreview] = useState(null)
  const [error, setError] = useState(null)
  const [saving, setSaving] = useState(false)
  useEffect(() => {
    client.post(`/assets/${assetId}/baseline`, { dry_run: true })
      .then((r) => setPreview(r.data)).catch((err) => setError(err?.response?.data?.detail || 'Could not read the current state'))
  }, [assetId])
  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])
  const save = async () => {
    setSaving(true)
    try {
      const r = await client.post(`/assets/${assetId}/baseline`, {})
      onDone?.(r.data.changes?.length ?? 0)
      onClose()
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to set the drift baseline')
      setSaving(false)
    }
  }
  const changes = preview?.changes ?? []
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-dark-950/70 p-4">
      <div role="dialog" aria-modal="true" aria-labelledby="drift-baseline-title" className="glass-card w-full max-w-lg p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h2 id="drift-baseline-title" className="text-lg font-semibold text-dark-50">Set drift baseline{name ? ` of ${name}` : ''}</h2>
          <button type="button" onClick={onClose} aria-label="Close" className="text-dark-400 hover:text-dark-100"><X className="w-5 h-5" /></button>
        </div>
        <p className="text-sm text-dark-300">
          Its current state becomes what drift is compared against: open ports, the agent's listening ports, OS version, hostname,
          MAC address, exposure, device type, firmware and local administrators. Open drift alerts for these changes close at the next check.
          Recorded in the audit log and the drift history.
        </p>
        {error && <p className="text-sm text-red-400">{error}</p>}
        {!preview && !error ? <p className="text-sm text-dark-400">Reading the current state…</p> : preview && (
          changes.length ? (
            <div>
              <p className="mb-1.5 text-xs text-dark-400">{preview.had_baseline ? 'Accepted as the new normal:' : 'No drift baseline yet. It starts with:'}</p>
              <ul className="max-h-60 space-y-1 overflow-y-auto rounded-lg border border-dark-700/60 p-2 text-sm">
                {changes.map((ch, i) => (
                  <li key={i} className="flex justify-between gap-3"><span className="text-dark-400">{DRIFT_FIELD[ch.field] ?? ch.field}</span>
                    <span className="text-right text-dark-100 break-all">{changeText(ch)}</span></li>
                ))}
              </ul>
            </div>
          ) : <p className="text-sm text-dark-300">Nothing differs from the drift baseline: setting it again only renews its date.</p>
        )}
        <div className="flex gap-3">
          <button type="button" onClick={onClose} className="btn-secondary flex-1 text-sm">Cancel</button>
          <button type="button" onClick={save} disabled={!preview || saving} className="btn-primary flex-1 text-sm flex items-center justify-center gap-2">
            <Save className="w-4 h-4" /> {saving ? 'Saving…' : changes.length ? `Accept ${changes.length} ${changes.length === 1 ? 'change' : 'changes'}` : 'Set drift baseline'}
          </button>
        </div>
      </div>
    </div>
  )
}

export default function DriftSection({ assetId, baseline, phone, version }) {
  const [history, setHistory] = useState(null)
  const load = useCallback(() => {
    client.get(`/assets/${assetId}/drift`, { params: { limit: 30 } }).then((r) => setHistory(r.data.items || [])).catch(() => setHistory([]))
  }, [assetId])
  useEffect(() => { load() }, [load, version])

  const b = baseline
  return (
    <>
      <Section icon={Bookmark} title="Drift baseline">
        {b ? (
          <dl>
            <Field label="Captured">{fmtDateTime(b.captured_at)}</Field>
            <Field label="Set">{b.auto_set ? 'Automatically, on first scan' : b.captured_from === 'manual' ? 'At creation' : 'By hand'}</Field>
            {!(phone && !b.ports?.length) && <Field label="Open ports (network scan)">{b.ports_known === false ? 'Not known yet (no active scan)' : (b.ports?.length ? b.ports.join(', ') : 'None')}</Field>}
            {b.agent_ports && <Field label="Listening ports (agent)">{list(b.agent_ports) ?? 'None'}</Field>}
            <Field label="OS version">{b.os_version}</Field>
            <Field label="Hostname">{b.hostname}</Field>
            <Field label="MAC address">{b.mac_address && <span className="font-mono text-xs">{b.mac_address}</span>}</Field>
            <Field label="Internet-facing">{b.is_internet_facing == null ? null : b.is_internet_facing ? 'Yes' : 'No'}</Field>
            <Field label="Device type">{b.device_type}</Field>
            {b.snmp_sysdescr && <Field label="Firmware">{b.snmp_sysdescr.slice(0, 120)}</Field>}
            {(b.local_admins || b.local_admin_count != null) && (
              <Field label="Local administrators">{list(b.local_admins) ?? `${b.local_admin_count} (names not collected)`}</Field>
            )}
          </dl>
        ) : <Empty>No drift baseline yet. Drift is tracked once one is set.</Empty>}
        <p className="mt-3 text-[11px] text-dark-500">Compared every 6 hours and after each scan and agent upload. A new service port or a new administrator raises an alert; an app's random port, software changes and OS upgrades are only recorded below.</p>
      </Section>

      <Section icon={History} title="Drift history">
        {history == null ? <p className="text-sm text-dark-400">Loading…</p> : history.length === 0 ? (
          <Empty>No changes recorded yet.</Empty>
        ) : (
          <ul className="divide-y divide-dark-700/40">
            {history.map((r) => {
              const [label, cls] = OUTCOME[r.outcome] ?? [r.outcome, OUTCOME.recorded[1]]
              return (
                <li key={r.drift_id} className="flex items-start justify-between gap-3 py-2 text-sm">
                  <span className="min-w-0">
                    <span className="text-dark-400">{DRIFT_FIELD[r.field] ?? r.field}: </span>
                    <span className="break-all text-dark-100">{changeText(r)}</span>
                    <span className="block text-[11px] text-dark-500">
                      {timeAgo(r.at)} · {r.outcome === 'accepted' ? `by ${r.by ?? 'a person'}` : `seen by ${SOURCE[r.source] ?? r.source}`}
                    </span>
                  </span>
                  <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[11px] ${cls}`}>{label}</span>
                </li>
              )
            })}
          </ul>
        )}
      </Section>
    </>
  )
}
