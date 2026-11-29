// "Personal data" on the asset page (PDPA): what a person decided about this asset, and why UMEagleEye suggests
// it may hold personal data (backend lib/personalData.ts). Marked systems are counted on Frameworks › PDPA.
import { useState } from 'react'
import { Field } from './DetailParts'
import { PERSONAL_DATA, PersonalDataButtons, markPersonalData } from '../frameworks/PdpaPanels'
import { Badge } from '../threatintel/tiParts'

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
