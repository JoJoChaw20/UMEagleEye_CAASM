// Asset page › Identification: what UMEagleEye makes of a device with no agent (backend
// lib/identification.ts, step 8c): its type, maker, model and OS, each with a confidence and the
// sources it rests on, and the evidence behind them. Read only; the type is set with Device type.
import { useState } from 'react'
import { Fingerprint } from 'lucide-react'
import client from '../../api/client'
import { Section, Field } from './DetailParts'
import { DEVICE_TYPE_META } from './assetMeta'

const CONF = {
  high: { label: 'High', cls: 'text-green-400 border-green-500/30 bg-green-500/10' },
  medium: { label: 'Medium', cls: 'text-amber-300 border-amber-500/30 bg-amber-500/10' },
  low: { label: 'Low', cls: 'text-dark-300 border-dark-600/50 bg-dark-700/40' },
}
const FIELD_LABEL = { type: 'Type', vendor: 'Maker', model: 'Model', os: 'Operating system' }

function Confidence({ level }) {
  const c = CONF[level]
  if (!c) return null
  return <span className={`ml-2 text-[10px] px-1.5 py-0.5 rounded border align-middle ${c.cls}`}>{c.label}</span>
}

// The AI's answer (step 9a) fills only what no rule could tell: always marked
const AiBadge = () => (
  <span className="ml-1.5 text-[10px] px-1.5 py-0.5 rounded border align-middle text-accent-cyan border-accent-cyan/30 bg-accent-cyan/10"
    title="Suggested by the AI from this device's evidence; no rule could tell. Set it by hand if it is wrong.">AI</span>
)

function Value({ v, type }) {
  if (!v) return <span className="text-dark-500">Not known yet</span>
  return (
    <span>
      {type ? (DEVICE_TYPE_META[v.value]?.label ?? v.value) : v.value}
      <Confidence level={v.confidence} />
      {v.ai && <AiBadge />}
      <span className="block text-[11px] text-dark-400 break-normal">from {v.sources.join(', ')}</span>
    </span>
  )
}

// canAsk: may ask the AI now (asset.edit, and the device has an address); onAsked: reload the page later
export default function IdentificationSection({ identification: id, assetId, canAsk, onAsked }) {
  const [open, setOpen] = useState(false)
  const [asked, setAsked] = useState(null)        // null | 'asking' | 'asked' | error text
  const ask = async () => {
    setAsked('asking')
    try {
      const { data } = await client.post('/assets/ai-identify', { asset_ids: [assetId] }, { timeout: 120_000 })
      if (!data.answered) { setAsked('The AI gave no answer this time; try again'); return }
      setAsked(null)
      onAsked?.()
    } catch (err) {
      setAsked(err?.response?.data?.detail || 'Could not ask the AI')
    }
  }
  if (!id) return null
  const known = ['type', 'vendor', 'model', 'os'].length - (id.open?.length ?? 0)
  return (
    <Section icon={Fingerprint} title="Identification" className="xl:col-span-1"
      right={id.confidence && <Confidence level={id.confidence} />}>
      {known === 0 ? (
        <p className="text-sm text-dark-400">
          Nothing says what this device is yet. A network scan by its network's discovery sensor asks it (UPnP,
          WS-Discovery, SNMP with your community), and listening hears what it announces.
        </p>
      ) : (
        <dl>
          <Field label="Type"><Value v={id.type} type /></Field>
          <Field label="Maker"><Value v={id.vendor} /></Field>
          <Field label="Model"><Value v={id.model_name} /></Field>
          <Field label="Operating system"><Value v={id.os} /></Field>
        </dl>
      )}
      {id.evidence?.length > 0 && (
        <div className="mt-3">
          <button type="button" onClick={() => setOpen((o) => !o)} className="text-xs text-eagle-400 hover:underline">
            {open ? 'Hide' : 'Show'} the evidence ({id.evidence.length})
          </button>
          {open && (
            <ul className="mt-2 space-y-1.5">
              {id.evidence.map((e, i) => (
                <li key={i} className="text-[11px] text-dark-300">
                  <span className="text-dark-400">{FIELD_LABEL[e.field] ?? e.field}:</span>{' '}
                  <span className="text-dark-100">{e.field === 'type' ? (DEVICE_TYPE_META[e.value]?.label ?? e.value) : e.value}</span>
                  <Confidence level={e.confidence} />
                  {e.source.startsWith('AI suggestion') && <AiBadge />}
                  <span className="block text-dark-400">{e.source}: {e.detail}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      {canAsk && id.open?.length > 0 && (
        <div className="mt-3 text-xs">
          <button type="button" onClick={ask} disabled={asked === 'asking'} className="text-eagle-400 hover:underline disabled:opacity-50">
            {asked === 'asking' ? 'Asking the AI (up to a minute)…' : `Ask the AI about ${id.open.map((f) => FIELD_LABEL[f]?.toLowerCase() ?? f).join(', ')}`}
          </button>
          {asked && asked !== 'asking' && <span className="block text-red-400">{asked}</span>}
        </div>
      )}
      <p className="mt-3 text-[11px] text-dark-500">
        High: the device named it itself, or two sources agree. Medium: one fingerprint or rule. Low: a guess, the
        AI's suggestion where no rule could tell, or sources that disagree.
      </p>
    </Section>
  )
}
