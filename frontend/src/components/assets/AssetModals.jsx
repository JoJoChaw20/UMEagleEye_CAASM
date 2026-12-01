// Add / Edit / CSV-import modals for the Inventory page.
import { useState, useEffect, useRef } from 'react'
import { Plus, X, Save, ToggleLeft, ToggleRight, Upload, Download, FileText } from 'lucide-react'
import client from '../../api/client'
import { DEVICE_TYPE_META, LIFECYCLE_META } from './assetMeta'
import { IMPORTANCE, importanceLabel } from '../../utils/importance'

// Built from DEVICE_TYPE_META so a new type (e.g. mobile) can never be missing here: a
// value the list lacks makes the browser show the first option instead, and saving then
// silently writes the old value back.
function DeviceTypeOptions() {
  return Object.entries(DEVICE_TYPE_META).map(([value, m]) => <option key={value} value={value}>{m.label}</option>)
}

// What the organisation knows about an asset (serial, tag, where it is, its status). Kept in the
// form as text; tags as one comma-separated line.
const ORG_FIELDS = [
  ['serial_number', 'serialNumber', 'Serial number', '5CG1234XYZ'],
  ['model', 'model', 'Model', 'HP EliteBook 840 G8'],
  ['asset_tag', 'assetTag', 'Asset tag', 'UM-IT-0042'],
  ['department', 'department', 'Department', 'Finance'],
  ['location', 'location', 'Location', 'Level 3, Kuala Lumpur office'],
]
const orgForm = (asset) => ({
  ...Object.fromEntries(ORG_FIELDS.map(([k, col]) => [k, asset?.[col] ?? ''])),
  tags: (asset?.tags ?? []).join(', '),
  lifecycle: asset?.lifecycle ?? 'in_use',
})
const tagList = (text) => [...new Set(text.split(',').map((t) => t.trim()).filter(Boolean))]

function OrganisationFields({ form, set, showStatus = true }) {
  return (
    <fieldset className="space-y-3 rounded-lg border border-dark-700/70 p-3">
      <legend className="px-1 text-xs text-dark-400">What your organisation knows</legend>
      {showStatus && (
        <div>
          <label className="block text-xs text-dark-400 mb-1">Status</label>
          <select value={form.lifecycle} onChange={set('lifecycle')} className="input-field w-full text-sm">
            {Object.entries(LIFECYCLE_META).map(([k, m]) => <option key={k} value={k}>{m.label}</option>)}
          </select>
          {!LIFECYCLE_META[form.lifecycle]?.inService && (
            <p className="mt-1 text-[11px] text-dark-300">Left out of the counts and scores, and its open alerts close. If it is still seen on the network, an alert says so.</p>
          )}
        </div>
      )}
      <div className="grid grid-cols-2 gap-3">
        {ORG_FIELDS.map(([k, , label, ph]) => (
          <div key={k} className={k === 'location' ? 'col-span-2' : ''}>
            <label className="block text-xs text-dark-400 mb-1">{label}</label>
            <input type="text" value={form[k]} onChange={set(k)} placeholder={ph} className="input-field w-full text-sm" />
          </div>
        ))}
      </div>
      <div>
        <label className="block text-xs text-dark-400 mb-1">Tags <span className="text-dark-500">(separate with commas)</span></label>
        <input type="text" value={form.tags} onChange={set('tags')} placeholder="payroll, branch-penang" className="input-field w-full text-sm" />
      </div>
    </fieldset>
  )
}

// ── Add Asset Modal ───────────────────────────────────────────────
export function AddAssetModal({ onClose, onSave }) {
  const [form, setForm] = useState({
    ip_address: '',
    hostname: '',
    mac_address: '',
    owner: '',
    device_type: 'unknown',
    is_internet_facing: false,
    ...orgForm(null),
  })
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState(null)

  const handleSubmit = async (e) => {
    e.preventDefault()
    // An asset not on the network yet (a spare laptop, one in the register) may have no IP, but it
    // needs something to recognise it by
    if (!form.ip_address.trim() && !form.hostname.trim() && !form.serial_number.trim() && !form.asset_tag.trim() && !form.mac_address.trim()) {
      setError('Give at least an IP address, a name, a serial number, an asset tag or a MAC address'); return
    }
    setSaving(true)
    setError(null)
    try {
      // Empty organisation fields are left out (they would only say "not known")
      const { tags, lifecycle, ...rest } = form
      const body = Object.fromEntries(Object.entries(rest).filter(([k, v]) => !ORG_FIELDS.some(([f]) => f === k) || String(v).trim()))
      if (tagList(tags).length) body.tags = tagList(tags)
      if (lifecycle !== 'in_use') body.lifecycle = lifecycle
      await onSave(body)
      onClose()
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to create asset')
    } finally {
      setSaving(false)
    }
  }

  const set = (field) => (e) => setForm(f => ({ ...f, [field]: e.target?.value ?? e }))

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-dark-950/70 p-4">
      <div className="glass-card w-full max-w-md p-6 space-y-4 max-h-[90vh] overflow-y-auto">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold text-dark-50">Add Asset</h2>
          <button onClick={onClose} className="text-dark-400 hover:text-dark-50 transition-colors">
            <X className="w-5 h-5" />
          </button>
        </div>

        {error && <p className="text-red-400 text-sm bg-red-500/10 border border-red-500/30 rounded-lg p-3">{error}</p>}

        <form onSubmit={handleSubmit} className="space-y-3">
          <div>
            <label className="block text-xs text-dark-400 mb-1">IP Address</label>
            <input
              type="text"
              value={form.ip_address}
              onChange={set('ip_address')}
              placeholder="192.168.1.10"
              className="input-field w-full text-sm"
            />
            <p className="mt-1 text-[11px] text-dark-400">Leave empty for one that is not on the network yet; it is matched by its name, serial number or asset tag when an agent or scan finds it.</p>
          </div>

          <div>
            <label className="block text-xs text-dark-400 mb-1">Hostname</label>
            <input
              type="text"
              value={form.hostname}
              onChange={set('hostname')}
              placeholder="workstation-01"
              className="input-field w-full text-sm"
            />
          </div>

          <div>
            <label className="block text-xs text-dark-400 mb-1">MAC Address</label>
            <input
              type="text"
              value={form.mac_address}
              onChange={set('mac_address')}
              placeholder="AA:BB:CC:DD:EE:FF"
              className="input-field w-full text-sm"
            />
          </div>

          <div>
            <label className="block text-xs text-dark-400 mb-1">Owner</label>
            <input
              type="text"
              value={form.owner}
              onChange={set('owner')}
              placeholder="IT Dept / john.doe@company.com"
              className="input-field w-full text-sm"
            />
          </div>

          <div>
            <label className="block text-xs text-dark-400 mb-1">Device Type</label>
            <select value={form.device_type} onChange={set('device_type')} className="input-field w-full text-sm">
              <DeviceTypeOptions />
            </select>
          </div>

          <div className="flex items-center justify-between py-2">
            <label className="text-sm text-dark-300">Internet Facing</label>
            <button
              type="button"
              onClick={() => setForm(f => ({ ...f, is_internet_facing: !f.is_internet_facing }))}
              className="text-dark-400 hover:text-dark-50 transition-colors"
            >
              {form.is_internet_facing
                ? <ToggleRight className="w-7 h-7 text-eagle-400" />
                : <ToggleLeft className="w-7 h-7" />
              }
            </button>
          </div>

          <OrganisationFields form={form} set={set} />

          <div className="flex gap-3 pt-2">
            <button type="button" onClick={onClose} className="btn-secondary flex-1 text-sm">Cancel</button>
            <button type="submit" disabled={saving} className="btn-primary flex-1 text-sm flex items-center justify-center gap-2">
              {saving ? <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" /> : <Plus className="w-4 h-4" />}
              Add Asset
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

// ── Edit asset modal (owner, type, hostname, exposure) ────────────
export function EditAssetModal({ asset, onClose, onSave }) {
  const [form, setForm] = useState({
    owner: asset.owner ?? '',
    device_type: asset.deviceType ?? 'unknown',
    hostname: asset.hostname ?? '',
    is_internet_facing: !!asset.isInternetFacing,
    ...orgForm(asset),
  })
  const [updateBaseline, setUpdateBaseline] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState(null)

  // Drift-tracked fields editable here that actually changed (owner is not tracked).
  const driftChanged =
    form.hostname !== (asset.hostname ?? '') ||
    form.device_type !== (asset.deviceType ?? 'unknown') ||
    form.is_internet_facing !== !!asset.isInternetFacing
  const showBaselineOption = driftChanged && !!asset.baselineState

  const set = (field) => (e) => setForm(f => ({ ...f, [field]: e.target?.value ?? e }))

  const handleSubmit = async (e) => {
    e.preventDefault()
    setSaving(true); setError(null)
    try {
      // Send only what was changed: the server treats a sent exposure as an analyst
      // confirmation and a sent type as "set by hand", so untouched fields must stay out.
      const changes = {}
      if (form.owner !== (asset.owner ?? '')) changes.owner = form.owner
      if (form.device_type !== (asset.deviceType ?? 'unknown')) changes.device_type = form.device_type
      if (form.hostname !== (asset.hostname ?? '')) changes.hostname = form.hostname
      if (form.is_internet_facing !== !!asset.isInternetFacing) changes.is_internet_facing = form.is_internet_facing
      // what the organisation knows: a person's value (an emptied field means "not known")
      const was = orgForm(asset)
      for (const [k] of ORG_FIELDS) if (form[k].trim() !== String(was[k]).trim()) changes[k] = form[k]
      if (tagList(form.tags).join(',') !== tagList(was.tags).join(',')) changes.tags = tagList(form.tags)
      if (form.lifecycle !== was.lifecycle) changes.lifecycle = form.lifecycle
      if (Object.keys(changes).length) {
        await onSave({ ...changes, ...(showBaselineOption ? { update_baseline: updateBaseline } : {}) })
      }
      onClose()
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to save changes')
    } finally {
      setSaving(false)
    }
  }

  // Focus trap + Escape close — the Edit button is the single entry point.
  const modalRef = useRef(null)
  useEffect(() => {
    const el = modalRef.current
    if (!el) return
    const focusables = () => Array.from(
      el.querySelectorAll('button, input, select, textarea, [href], [tabindex]:not([tabindex="-1"])'),
    ).filter((n) => !n.disabled && n.offsetParent !== null)
    focusables()[0]?.focus()
    const onKey = (ev) => {
      if (ev.key === 'Escape') { ev.preventDefault(); onClose(); return }
      if (ev.key !== 'Tab') return
      const f = focusables()
      if (f.length === 0) return
      const first = f[0], last = f[f.length - 1]
      if (ev.shiftKey && document.activeElement === first) { ev.preventDefault(); last.focus() }
      else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus() }
    }
    el.addEventListener('keydown', onKey)
    return () => el.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-dark-950/70 p-4">
      <div ref={modalRef} role="dialog" aria-modal="true" aria-labelledby="edit-asset-title" className="glass-card w-full max-w-md p-6 space-y-4 max-h-[90vh] overflow-y-auto">
        <div className="flex items-center justify-between">
          <div>
            <h2 id="edit-asset-title" className="text-lg font-semibold text-dark-50">Edit Asset</h2>
            <p className="font-mono text-xs text-accent-cyan mt-0.5">{asset.ipAddress}</p>
          </div>
          <button type="button" onClick={onClose} aria-label="Close" className="text-dark-400 hover:text-dark-100 transition-colors"><X className="w-5 h-5" /></button>
        </div>

        {error && <p className="text-red-400 text-sm bg-red-500/10 border border-red-500/30 rounded-lg p-3">{error}</p>}

        <form onSubmit={handleSubmit} className="space-y-3">
          <div>
            <label className="block text-xs text-dark-400 mb-1">Hostname</label>
            <input type="text" value={form.hostname} onChange={set('hostname')} placeholder="workstation-01" className="input-field w-full text-sm" />
          </div>
          <div>
            <label className="block text-xs text-dark-400 mb-1">Device Type</label>
            <select value={form.device_type} onChange={set('device_type')} className="input-field w-full text-sm">
              <DeviceTypeOptions />
            </select>
          </div>
          <div>
            <label className="block text-xs text-dark-400 mb-1">Owner</label>
            <input type="text" value={form.owner} onChange={set('owner')} placeholder="IT Dept / john.doe@company.com" className="input-field w-full text-sm" />
          </div>
          <div className="flex items-center justify-between py-1">
            <label className="text-sm text-dark-300">Internet Facing</label>
            <button type="button" role="switch" aria-checked={form.is_internet_facing} aria-label="Internet facing"
              onClick={() => setForm(f => ({ ...f, is_internet_facing: !f.is_internet_facing }))}
              className="text-dark-400 hover:text-dark-100 transition-colors">
              {form.is_internet_facing ? <ToggleRight className="w-7 h-7 text-eagle-400" /> : <ToggleLeft className="w-7 h-7" />}
            </button>
          </div>

          <OrganisationFields form={form} set={set} />

          {/* Importance is worked out automatically; setting it by hand is on the asset page, with a reason */}
          <div className="rounded-lg border border-dark-700/70 bg-dark-900/40 px-3 py-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs text-dark-400">Importance</span>
              <span className="text-sm font-semibold text-dark-100">{importanceLabel(asset.criticalityScore)}{asset.criticalityOverride != null ? ' (set by hand)' : ''}</span>
            </div>
            <p className="mt-1 text-[11px] leading-relaxed text-dark-300">
              Worked out from the asset's type, role, personal data, exposure and services; it updates when you save.
              To set it by hand, use Importance on the asset page.
            </p>
          </div>

          {showBaselineOption && (
            <div className="rounded-lg border border-dark-700/70 bg-dark-900/30 p-3">
              <label className="flex items-start gap-2 text-xs text-dark-200 cursor-pointer">
                <input type="checkbox" checked={updateBaseline} onChange={(e) => setUpdateBaseline(e.target.checked)} className="mt-0.5 accent-eagle-500" />
                <span>Also update the baseline for the fields I changed</span>
              </label>
              <p className="mt-1.5 text-[11px] leading-relaxed text-dark-300">
                Unchecked, the next drift audit will flag this change as drift.
              </p>
            </div>
          )}

          <div className="flex gap-3 pt-1">
            <button type="button" onClick={onClose} className="btn-secondary flex-1 text-sm">Cancel</button>
            <button type="submit" disabled={saving} className="btn-primary flex-1 text-sm flex items-center justify-center gap-2">
              {saving ? <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" /> : <Save className="w-4 h-4" />}
              Save
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

// ── Bulk edit (the Inventory's selection) ─────────────────────────
// One field, one value, for every selected asset (backend POST /assets/bulk): a person's value, which no
// sensor or tool overwrites. An empty text clears the field.
const BULK_FIELDS = {
  owner: { label: 'Owner', placeholder: 'IT Dept / aina@company.com' },
  location: { label: 'Location', placeholder: 'Level 3, Kuala Lumpur office' },
  department: { label: 'Department', placeholder: 'Finance' },
  lifecycle: { label: 'Status' },
  importance: { label: 'Importance' },
}

export function BulkEditModal({ assets, onClose, onSaved }) {
  const [field, setField] = useState('owner')
  const [value, setValue] = useState('')
  const [reason, setReason] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState(null)
  const n = assets.length
  const isStatus = field === 'lifecycle'
  const status = isStatus ? (value || 'in_use') : null
  const isImportance = field === 'importance'
  const importance = isImportance ? (value || 'high') : null

  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const submit = async (e) => {
    e.preventDefault()
    setSaving(true); setError(null)
    try {
      const res = await client.post('/assets/bulk', isImportance
        ? { asset_ids: assets.map((a) => a.assetId), importance, ...(importance !== 'auto' ? { importance_reason: reason.trim() } : {}) }
        : { asset_ids: assets.map((a) => a.assetId), [field]: isStatus ? status : value })
      onSaved(res.data, BULK_FIELDS[field].label)
      onClose()
    } catch (err) {
      setError(err?.response?.data?.detail || err?.response?.data?.error?.issues?.[0]?.message || 'Failed to update the assets')
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-dark-950/70 p-4">
      <div role="dialog" aria-modal="true" aria-labelledby="bulk-edit-title" className="glass-card w-full max-w-md p-6 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 id="bulk-edit-title" className="text-lg font-semibold text-dark-50">Edit {n} {n === 1 ? 'asset' : 'assets'}</h2>
            <p className="text-xs text-dark-400 mt-0.5 line-clamp-2">{assets.slice(0, 4).map((a) => a.hostname || a.ipAddress || 'unnamed').join(', ')}{n > 4 ? ` and ${n - 4} more` : ''}</p>
          </div>
          <button type="button" onClick={onClose} aria-label="Close" className="text-dark-400 hover:text-dark-100 transition-colors"><X className="w-5 h-5" /></button>
        </div>
        {error && <p className="text-red-400 text-sm bg-red-500/10 border border-red-500/30 rounded-lg p-3">{error}</p>}
        <form onSubmit={submit} className="space-y-3">
          <div>
            <label htmlFor="bulk-field" className="block text-xs text-dark-400 mb-1">Set</label>
            <select id="bulk-field" value={field} onChange={(e) => { setField(e.target.value); setValue('') }} className="input-field w-full text-sm">
              {Object.entries(BULK_FIELDS).map(([k, m]) => <option key={k} value={k}>{m.label}</option>)}
            </select>
          </div>
          <div>
            <label htmlFor="bulk-value" className="block text-xs text-dark-400 mb-1">To</label>
            {isImportance ? (
              <>
                <select id="bulk-value" value={importance} onChange={(e) => setValue(e.target.value)} className="input-field w-full text-sm">
                  {Object.entries(IMPORTANCE).reverse().map(([k, m]) => <option key={k} value={k}>{m.label} (set by hand)</option>)}
                  <option value="auto">Automatic (worked out from their facts)</option>
                </select>
                {importance !== 'auto' && (
                  <input type="text" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={300} aria-label="Reason"
                    placeholder="Why, e.g. They run the payroll" className="input-field mt-2 w-full text-sm" />
                )}
              </>
            ) : isStatus ? (
              <select id="bulk-value" value={status} onChange={(e) => setValue(e.target.value)} className="input-field w-full text-sm">
                {Object.entries(LIFECYCLE_META).map(([k, m]) => <option key={k} value={k}>{m.label}</option>)}
              </select>
            ) : (
              <input id="bulk-value" type="text" value={value} onChange={(e) => setValue(e.target.value)} placeholder={BULK_FIELDS[field].placeholder}
                maxLength={field === 'owner' ? 255 : 128} className="input-field w-full text-sm" autoFocus />
            )}
            <p className="mt-1 text-[11px] text-dark-300">
              {isImportance
                ? (importance === 'auto'
                  ? 'Each goes back to the level worked out from its own facts.'
                  : 'Kept until someone sets it back to automatic, whatever scans and agents report. Recorded in the audit log.')
                : isStatus
                ? (LIFECYCLE_META[status]?.inService
                  ? 'Replaces the status of every selected asset.'
                  : 'They leave the counts and scores, and their open alerts close. Any of them seen on the network after now raises Retired but active.')
                : value.trim()
                  ? `Replaces the ${BULK_FIELDS[field].label.toLowerCase()} of every selected asset. No scan, agent or connected tool will overwrite it.`
                  : `Left empty: clears the ${BULK_FIELDS[field].label.toLowerCase()} of every selected asset.`}
            </p>
          </div>
          <div className="flex gap-3 pt-1">
            <button type="button" onClick={onClose} className="btn-secondary flex-1 text-sm">Cancel</button>
            <button type="submit" disabled={saving || (isImportance && importance !== 'auto' && reason.trim().length < 5)} className="btn-primary flex-1 text-sm flex items-center justify-center gap-2">
              {saving ? <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" /> : <Save className="w-4 h-4" />}
              Apply to {n}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

// ── Spreadsheet import (decision D2) ──────────────────────────────
// The organisation's own list, kept as a spreadsheet source (workers/src/routes/spreadsheets.ts): the
// first upload adds its devices or matches the ones UMEagleEye knows; a later version of the same file is
// compared with the last one (new, changed, gone) and shown before it is applied.
const TEMPLATE = [
  'Name,Asset tag,Serial number,IP address,MAC address,Device type,Manufacturer,Model,Owner,Department,Location,Status,Tags,OS,OS version',
  'FIN-LT-07,UM-0042,5CG1234XYZ,,00:0d:3a:12:34:56,Laptop,HP,EliteBook 840 G8,aina@example.com,Finance,KL office level 3,In use,"payroll, staff",Windows 11,23H2',
  'SRV-DB-01,UM-0007,,192.168.1.10,,Server,Dell,PowerEdge R250,IT team,IT,Server room,In use,,Ubuntu,22.04',
  'SPARE-03,UM-0103,PF3ABC12,,,Laptop,Lenovo,ThinkPad E14,,IT,Store room,In stock,,,',
].join('\r\n')
const FIELD_LABEL = {
  name: 'Name', ip: 'IP address', mac: 'MAC address', serial: 'Serial number', asset_tag: 'Asset tag', model: 'Model',
  manufacturer: 'Manufacturer', owner: 'Owner', location: 'Location', department: 'Department', status: 'Status',
  device_type: 'Device type', os: 'OS', os_version: 'OS version', tags: 'Tags',
}

export function ImportModal({ onClose, onImport }) {
  const [sheets, setSheets] = useState(null)
  const [choice, setChoice] = useState('new')
  const [newName, setNewName] = useState('Asset list')
  const [file, setFile] = useState(null)
  const [text, setText] = useState('')
  const [sheetId, setSheetId] = useState(null)        // the spreadsheet the preview ran against
  const [createdId, setCreatedId] = useState(null)    // one made for this preview (removed on Cancel)
  const [preview, setPreview] = useState(null)        // { parse, summary }
  const [result, setResult] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [parseInfo, setParseInfo] = useState(null)    // the file's problems when nothing could be read

  useEffect(() => {
    client.get('/spreadsheets').then((r) => {
      const list = r.data.spreadsheets ?? []
      setSheets(list)
      if (list.length) setChoice(list[0].spreadsheet_id)
    }).catch(() => setSheets([]))
  }, [])

  const downloadTemplate = () => {
    const url = URL.createObjectURL(new Blob([TEMPLATE], { type: 'text/csv' }))
    const a = document.createElement('a')
    a.href = url; a.download = 'umeagleeye-asset-list.csv'
    document.body.appendChild(a); a.click()
    document.body.removeChild(a); URL.revokeObjectURL(url)
  }

  const reset = () => { setPreview(null); setResult(null); setError(null); setParseInfo(null) }
  const handleFileChange = (e) => {
    const f = e.target.files?.[0]
    if (!f) return
    reset(); setFile(f)
    const reader = new FileReader()
    reader.onload = (ev) => setText(String(ev.target.result ?? ''))
    reader.readAsText(f)
  }

  const upload = async (id, apply) => (await client.post(`/spreadsheets/${id}/upload`, { csv: text, file_name: file?.name, apply })).data

  const handleCheck = async () => {
    if (!text) return
    setBusy(true); reset()
    try {
      let id = choice
      if (choice === 'new') {
        const made = createdId ? { spreadsheet_id: createdId, existing: false }
          : (await client.post('/spreadsheets', { name: newName.trim() || 'Asset list' })).data
        id = made.spreadsheet_id
        // only a list made for this preview is removed again on Cancel, never an existing one
        if (!made.existing) setCreatedId(id)
      }
      setSheetId(id)
      setPreview(await upload(id, false))
    } catch (err) {
      setError(err?.response?.data?.detail || 'The file could not be checked')
      setParseInfo(err?.response?.data?.parse ?? null)
    } finally { setBusy(false) }
  }

  const handleApply = async () => {
    setBusy(true); setError(null)
    try {
      setResult(await upload(sheetId, true))
      setCreatedId(null)                 // applied: it stays
      await onImport()
    } catch (err) {
      setError(err?.response?.data?.detail || 'The file could not be applied')
    } finally { setBusy(false) }
  }

  const handleClose = async () => {
    if (createdId && !result) await client.delete(`/spreadsheets/${createdId}`).catch(() => {})
    onClose()
  }

  const shown = result ?? preview
  const s = shown?.summary
  const p = shown?.parse ?? parseInfo
  // a "new" list whose name is already used is that list (the server does the same)
  const sameName = choice === 'new' ? (sheets ?? []).find((x) => x.name.trim().toLowerCase() === newName.trim().toLowerCase()) : null
  const target = sameName ? sameName.spreadsheet_id : choice
  const isNew = target === 'new' || !(sheets ?? []).find((x) => x.spreadsheet_id === target)?.last_upload_at

  const Count = ({ n, label, tone = 'text-dark-50' }) => (
    <div className="rounded-xl border border-dark-700/50 bg-dark-800/40 p-3 text-center">
      <p className={`text-2xl font-semibold tabular-nums ${tone}`}>{(n ?? 0).toLocaleString()}</p>
      <p className="mt-0.5 text-[11px] text-dark-400">{label}</p>
    </div>
  )

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-dark-950/70 p-4">
      <div className="glass-card w-full max-w-2xl p-6 space-y-4 max-h-[90vh] overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="sheet-title">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 id="sheet-title" className="text-lg font-semibold text-dark-50">Import your asset list</h2>
            <p className="text-xs text-dark-400 mt-0.5">
              Upload the list your organisation keeps in Excel (saved as CSV). UMEagleEye keeps it as a source: the devices it
              lists join your inventory, and a new version later shows what changed before anything is applied.
            </p>
          </div>
          <button onClick={handleClose} aria-label="Close" className="text-dark-400 hover:text-dark-50 transition-colors"><X className="w-5 h-5" /></button>
        </div>

        <div className="flex items-center justify-between gap-3 rounded-xl border border-dark-700/40 bg-dark-800/60 p-3">
          <div className="flex items-center gap-3">
            <FileText className="w-5 h-5 text-eagle-400 flex-shrink-0" />
            <p className="text-xs text-dark-300">Any column names work (Name, Serial number, Asset tag, IP address, Owner, Location…). The IP is optional;
              each row needs a name, serial number, asset tag, MAC or IP.</p>
          </div>
          <button onClick={downloadTemplate} className="btn-secondary text-sm flex items-center gap-2 shrink-0"><Download className="w-4 h-4" />Template</button>
        </div>

        {!result && (
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-xs text-dark-400 mb-1" htmlFor="sheet-choice">This file is</label>
              <select id="sheet-choice" value={choice} onChange={(e) => { setChoice(e.target.value); reset() }} className="input-field w-full text-sm" disabled={sheets == null}>
                {(sheets ?? []).map((x) => (
                  <option key={x.spreadsheet_id} value={x.spreadsheet_id}>
                    A new version of “{x.name}”{x.last_upload_at ? ` (last uploaded ${new Date(x.last_upload_at).toLocaleDateString()})` : ' (not applied yet)'}
                  </option>
                ))}
                <option value="new">A new list</option>
              </select>
            </div>
            {choice === 'new' && (
              <div>
                <label className="block text-xs text-dark-400 mb-1" htmlFor="sheet-name">Name of the list</label>
                <input id="sheet-name" value={newName} onChange={(e) => {
                  setNewName(e.target.value); reset()
                  // a list made for a preview under the old name goes; the next Check makes the right one
                  if (createdId) { client.delete(`/spreadsheets/${createdId}`).catch(() => {}); setCreatedId(null) }
                }} className="input-field w-full text-sm" maxLength={100} />
                {sameName && <p className="mt-1 text-[11px] text-amber-300">A list called “{sameName.name}” exists: this file will be a new version of it.</p>}
              </div>
            )}
            <div className="sm:col-span-2">
              <label className="block text-xs text-dark-400 mb-1" htmlFor="sheet-file">CSV file</label>
              <input id="sheet-file" type="file" accept=".csv,text/csv" onChange={handleFileChange}
                className="block w-full text-sm text-dark-300 file:mr-4 file:py-2 file:px-4 file:rounded-lg file:border-0 file:text-sm file:font-medium file:bg-eagle-500/20 file:text-eagle-400 hover:file:bg-eagle-500/30 cursor-pointer" />
            </div>
          </div>
        )}

        {error && <p className="text-red-400 text-sm bg-red-500/10 border border-red-500/30 rounded-lg p-3">{error}</p>}

        {s && (
          <div className="space-y-3">
            <p className="text-sm text-dark-200">
              {result ? 'Applied.' : 'Nothing has changed yet. Applying this file will:'}
              <span className="text-dark-400"> {p?.read?.toLocaleString()} of {p?.rows?.toLocaleString()} rows read.</span>
            </p>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <Count n={s.assets_created} label="devices added to My Assets" tone="text-green-400" />
              <Count n={s.matched} label="matched to devices UMEagleEye has seen" tone="text-eagle-400" />
              {!isNew && <Count n={s.changed} label="rows changed since the last version" />}
              {!isNew && <Count n={s.removed} label="rows gone from the list" tone={s.removed ? 'text-amber-400' : 'text-dark-50'} />}
            </div>
            {!isNew && s.removed > 0 && !result && (
              <p className="text-[11px] text-dark-400">Rows gone from the list are kept for 30 days, then forgotten. Their devices stay in the inventory.</p>
            )}
          </div>
        )}

        {p && (Object.keys(p.columns ?? {}).length > 0 || (p.ignored ?? []).length > 0) && (
          <div className="rounded-xl border border-dark-700/30 bg-dark-800/40 p-3 text-xs">
            <p className="text-dark-400">Columns read: <span className="text-dark-200">{Object.entries(p.columns ?? {}).map(([f, h]) => `${h} (${FIELD_LABEL[f] ?? f})`).join(', ') || 'none'}</span></p>
            {(p.ignored ?? []).length > 0 && <p className="mt-1 text-dark-500">Not used: {p.ignored.join(', ')}</p>}
          </div>
        )}
        {(p?.error_count ?? 0) > 0 && (
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3">
            <p className="text-xs font-medium text-amber-300 mb-1">{p.error_count} {p.error_count === 1 ? 'note' : 'notes'} about the file</p>
            <div className="max-h-32 space-y-0.5 overflow-y-auto">{p.errors.map((e, i) => <p key={i} className="text-xs text-dark-300">{e}</p>)}</div>
          </div>
        )}

        <div className="flex gap-3 pt-1">
          <button type="button" onClick={handleClose} className="btn-secondary flex-1 text-sm">{result ? 'Done' : 'Cancel'}</button>
          {!result && (preview
            ? <button onClick={handleApply} disabled={busy} className="btn-primary flex-1 text-sm flex items-center justify-center gap-2 disabled:opacity-50">
                {busy ? <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" /> : <Upload className="w-4 h-4" />}Apply this file
              </button>
            : <button onClick={handleCheck} disabled={!text || busy || sheets == null} className="btn-primary flex-1 text-sm flex items-center justify-center gap-2 disabled:opacity-50">
                {busy ? <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" /> : <FileText className="w-4 h-4" />}Check the file
              </button>)}
        </div>
      </div>
    </div>
  )
}
