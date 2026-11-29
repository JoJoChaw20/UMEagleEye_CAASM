// "Personal data" on the asset page (PDPA): what a person decided about this asset, and why UMEagleEye suggests
// it may hold personal data (backend lib/personalData.ts). Marked systems are counted on Frameworks › PDPA.
import { useState } from 'react'
import { Field } from './DetailParts'
import { PERSONAL_DATA, PersonalDataButtons, markPersonalData } from '../frameworks/PdpaPanels'
import { Badge } from '../threatintel/tiParts'

// USB storage on a computer with an agent (backend lib/removableMedia.ts): shown, never scored
const USB = {
  blocked: { label: 'Blocked', cls: 'border-green-500/40 bg-green-500/10 text-green-300' },
  read_only: { label: 'Copying blocked (read only)', cls: 'border-green-500/40 bg-green-500/10 text-green-300' },
  encryption_required: { label: 'Encrypted drives only', cls: 'border-sky-500/40 bg-sky-500/10 text-sky-300' },
  allowed: { label: 'Allowed', cls: 'border-dark-600 bg-dark-700/60 text-dark-200' },
  unknown: { label: 'Not reported yet', cls: 'border-dark-600 bg-dark-700/60 text-dark-400' },
}

export function UsbStorageField({ asset }) {
  const rm = asset.removable_media
  if (!rm) return null
  const s = USB[rm.state] ?? USB.unknown
  return (
    <Field label="USB storage">
      <Badge cls={s.cls}>{s.label}</Badge>
      <span className="mt-1 block text-[11px] text-dark-400">
        {rm.basis ?? 'Reported by agents updated on or after 29 November 2026'}
        {rm.state === 'allowed' && '. PDPA Standard 2015: personal data on USB drives needs written approval from top management and a record of each transfer.'}
      </span>
    </Field>
  )
}

export default function PersonalDataField({ asset, canEdit, onSaved }) {
  const [value, setValue] = useState(asset.personalData ?? null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const reasons = asset.personal_data_reasons ?? []

  const pick = async (v) => {
    setBusy(true); setError('')
    try { setValue(await markPersonalData(asset.assetId, v)); onSaved?.() } catch (err) { setError(err?.response?.data?.detail || 'Could not save') }
    setBusy(false)
  }
  return (
    <Field label="Personal data">
      {canEdit ? <PersonalDataButtons value={value} onPick={pick} busy={busy} />
        : value ? <Badge cls={PERSONAL_DATA[value].cls}>{PERSONAL_DATA[value].label}</Badge> : 'Not marked'}
      {value == null && reasons.length > 0 && (
        <span className="mt-1 block text-[11px] text-amber-300/90">May hold personal data: {reasons.join('; ')}</span>
      )}
      {value == null && !reasons.length && <span className="mt-1 block text-[11px] text-dark-400">Not marked. Mark it if it keeps customer or staff data (PDPA).</span>}
      {error && <span className="mt-1 block text-[11px] text-red-300">{error}</span>}
    </Field>
  )
}
