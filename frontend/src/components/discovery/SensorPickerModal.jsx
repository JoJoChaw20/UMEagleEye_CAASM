// Discovery page › Change: choose a network's discovery sensor (backend PUT /scans/networks/sensor). A window,
// not a drop-down, so a tenant with many agents on one network can search them and see each one's kind and
// state before choosing. "Automatic" gives the choice back to UMEagleEye (lib/discoverySensor.ts).
import { useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { Radio, Search, X } from 'lucide-react'
import { formatSeen } from '../../utils/time'

const STATE = {
  online: { label: 'Online', cls: 'text-green-400' },
  degraded: { label: 'Reporting late', cls: 'text-amber-300' },
  offline: { label: 'Offline', cls: 'text-dark-400' },
}
const RANK = { online: 0, degraded: 1, offline: 2 }

export default function SensorPickerModal({ network, discovery: d, onSave, onClose }) {
  const [query, setQuery] = useState('')
  const [choice, setChoice] = useState(d.chosen === 'manual' ? d.agent_id : '')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState(null)
  const searchRef = useRef(null)
  useEffect(() => {
    searchRef.current?.focus()
    const onKey = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const list = useMemo(() => {
    const q = query.trim().toLowerCase()
    return (d.candidates ?? [])
      .filter((c) => !q || c.name.toLowerCase().includes(q) || (c.local_ip ?? '').includes(q))
      .sort((a, b) => (RANK[a.liveness] ?? 3) - (RANK[b.liveness] ?? 3) || a.name.localeCompare(b.name))
  }, [d.candidates, query])

  const save = async () => {
    setSaving(true); setError(null)
    try { await onSave(choice || null) } catch (err) {
      setError(err?.response?.data?.detail || 'Could not change the discovery sensor')
      setSaving(false)
    }
  }
  const unchanged = choice === (d.chosen === 'manual' ? d.agent_id : '')

  return createPortal(
    <div className="fixed inset-0 z-[70] flex items-center justify-center bg-dark-950/70 p-4" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-labelledby="sensor-picker-title"
        className="glass-card w-full max-w-lg bg-dark-800 p-5 flex flex-col max-h-[85vh]" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <h3 id="sensor-picker-title" className="font-semibold text-dark-50 flex items-center gap-2">
              <Radio className="w-4 h-4 text-accent-cyan" /> Discovery sensor for <span className="font-mono">{network}</span>
            </h3>
            <p className="mt-1 text-xs text-dark-400">
              The agent that listens on this network and runs its network scans. The others on it only report their own
              inventory. A chosen agent is kept while it is away; meanwhile UMEagleEye's choice stands in.
            </p>
          </div>
          <button type="button" onClick={onClose} className="text-dark-400 hover:text-dark-50" aria-label="Close"><X className="w-5 h-5" /></button>
        </div>

        {(d.candidates?.length ?? 0) > 6 && (
          <label className="mt-4 flex items-center gap-2 input-field py-1.5">
            <Search className="w-4 h-4 text-dark-400" />
            <input ref={searchRef} value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search agents by name or address"
              className="flex-1 bg-transparent text-sm outline-none" aria-label="Search agents" />
          </label>
        )}

        <div className="mt-3 overflow-y-auto min-h-0 -mx-1 px-1 space-y-1" role="radiogroup" aria-label="Discovery sensor">
          <Option checked={choice === ''} onSelect={() => setChoice('')}>
            <span className="text-sm text-dark-100">Automatic</span>
            <span className="block text-[11px] text-dark-400">
              UMEagleEye chooses: a network agent first, then a server, a desktop, a laptop last; the one online.
              {d.chosen === 'auto' && d.name && <> Now: <b className="text-dark-200">{d.name}</b>.</>}
            </span>
          </Option>
          {list.map((c) => {
            const state = STATE[c.liveness] ?? STATE.offline
            const disabled = c.scanner === false
            return (
              <Option key={c.agent_id} checked={choice === c.agent_id} disabled={disabled} onSelect={() => setChoice(c.agent_id)}>
                <span className="flex items-center gap-2 flex-wrap">
                  <span className="text-sm text-dark-100">{c.name}</span>
                  <span className="text-[10px] px-1.5 py-0.5 rounded border border-dark-600/50 bg-dark-700/40 text-dark-300">
                    {c.kind === 'network' ? 'Network agent' : 'Computer'}
                  </span>
                  {c.agent_id === d.agent_id && <span className="text-[10px] text-accent-cyan">current sensor</span>}
                </span>
                <span className="block text-[11px] text-dark-400">
                  <span className={state.cls}>{state.label}</span>
                  {c.local_ip && <> · <span className="font-mono">{c.local_ip}</span></>}
                  {c.last_heartbeat && <> · last check-in {formatSeen(c.last_heartbeat).text}</>}
                  {disabled && <span className="text-amber-300"> · its Scanner role is off (Agents page)</span>}
                </span>
              </Option>
            )
          })}
          {list.length === 0 && <p className="text-sm text-dark-400 px-2 py-3">No agent matches "{query}".</p>}
        </div>

        {error && <p className="mt-3 text-xs text-red-400">{error}</p>}
        <div className="mt-4 flex justify-end gap-2">
          <button type="button" onClick={onClose} className="btn-secondary text-sm py-1.5">Cancel</button>
          <button type="button" onClick={save} disabled={saving || unchanged} className="btn-primary text-sm py-1.5 disabled:opacity-50">
            {saving ? 'Saving…' : 'Save'}
          </button>
        </div>
      </div>
    </div>,
    document.body,
  )
}

function Option({ checked, disabled, onSelect, children }) {
  return (
    <button type="button" role="radio" aria-checked={checked} disabled={disabled} onClick={onSelect}
      className={`w-full text-left flex items-start gap-3 rounded-lg border px-3 py-2 transition-colors disabled:opacity-50 disabled:cursor-not-allowed ${
        checked ? 'border-eagle-500/50 bg-eagle-500/10' : 'border-dark-700/60 hover:bg-dark-700/30'}`}>
      <span className={`mt-1 h-3.5 w-3.5 shrink-0 rounded-full border ${checked ? 'border-eagle-400 bg-eagle-400 ring-2 ring-eagle-400/30' : 'border-dark-500'}`} />
      <span className="min-w-0">{children}</span>
    </button>
  )
}
