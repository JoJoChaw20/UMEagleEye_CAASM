// Integrations: other tools' inventories read through their APIs (backend routes/integrations.ts).
// The Tenant Superadmin connects Azure VMs (no stored secret: Azure trusts UMEagleEye's token issuer)
// and Snipe-IT (API token, stored encrypted, never shown again). Read-only: nothing is written back.
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertTriangle, Check, CheckCircle2, Cloud, Copy, Pencil, Plug, Plus, RefreshCw, Trash2, X, XCircle, Archive, FlaskConical } from 'lucide-react'
import client from '../api/client'
import { formatSeen } from '../utils/time'

const KINDS = {
  azure: { label: 'Azure virtual machines', short: 'Azure', icon: Cloud },
  snipeit: { label: 'Snipe-IT asset register', short: 'Snipe-IT', icon: Archive },
}
const errText = (err, fallback) => err?.response?.data?.detail || fallback

function CopyField({ label, value }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1500) } catch { /* no clipboard */ }
  }
  return (
    <div>
      <div className="text-xs text-dark-400">{label}</div>
      <div className="flex items-center gap-2 mt-0.5">
        <code className="flex-1 min-w-0 break-all text-xs bg-dark-800/60 border border-dark-600/50 rounded px-2 py-1.5 text-dark-100">{value}</code>
        <button type="button" onClick={copy} className="btn-secondary text-xs py-1.5 px-2" title="Copy">
          {copied ? <Check className="w-3.5 h-3.5 text-green-400" /> : <Copy className="w-3.5 h-3.5" />}
        </button>
      </div>
    </div>
  )
}

function AzureTrust({ trust }) {
  if (!trust) return <p className="text-sm text-amber-400">Azure is not set up on this server yet (no token issuer).</p>
  return (
    <div className="space-y-3 rounded-lg border border-dark-600/50 bg-dark-800/30 p-4">
      <p className="text-xs text-dark-300">
        In Azure: create a <b>user-assigned managed identity</b>, give it the <b>Reader</b> role on the resource group or subscription
        to read, then open it → <b>Federated credentials</b> → <b>Add credential</b> → scenario <b>Other</b>, and paste these three values.
        No password or secret is created or stored.
      </p>
      <CopyField label="Issuer URL" value={trust.issuer} />
      <CopyField label="Subject identifier" value={trust.subject} />
      <CopyField label="Audience" value={trust.audience} />
    </div>
  )
}

function IntegrationForm({ trust, existing, onSaved, onCancel }) {
  const [kind, setKind] = useState(existing?.kind ?? 'azure')
  const [name, setName] = useState(existing?.name ?? '')
  const [settings, setSettings] = useState(existing?.settings ?? {})
  const [secret, setSecret] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const field = (key) => ({ value: settings[key] ?? '', onChange: (e) => setSettings({ ...settings, [key]: e.target.value }) })

  const save = async (e) => {
    e.preventDefault()
    setSaving(true); setError('')
    try {
      const body = { name: name || KINDS[kind].label, settings, ...(secret ? { secret } : {}) }
      const { data } = existing
        ? await client.patch(`/integrations/${existing.integration_id}`, body)
        : await client.post('/integrations', { kind, ...body })
      onSaved(data)
    } catch (err) {
      setError(errText(err, 'Could not save the integration'))
    } finally { setSaving(false) }
  }

  return (
    <form onSubmit={save} className="glass-card p-6 space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="font-semibold text-dark-50">{existing ? `Edit ${existing.name}` : 'Connect a tool'}</h2>
        <button type="button" onClick={onCancel} className="text-dark-400 hover:text-dark-100"><X className="w-4 h-4" /></button>
      </div>
      {!existing && (
        <div className="flex gap-2 flex-wrap">
          {Object.entries(KINDS).map(([k, meta]) => (
            <button key={k} type="button" onClick={() => { setKind(k); setSettings({}) }}
              className={`px-3 py-2 rounded-lg border text-sm flex items-center gap-2 ${kind === k ? 'border-eagle-400 text-eagle-300 bg-eagle-500/10' : 'border-dark-600 text-dark-300'}`}>
              <meta.icon className="w-4 h-4" />{meta.label}
            </button>
          ))}
        </div>
      )}
      <label className="block text-sm text-dark-300">Name
        <input className="input-field w-full mt-1" value={name} onChange={(e) => setName(e.target.value)} placeholder={KINDS[kind].label} maxLength={100} />
      </label>
      {kind === 'azure' && (
        <>
          <AzureTrust trust={trust} />
          <div className="grid gap-3 md:grid-cols-3">
            <label className="block text-sm text-dark-300">Directory (tenant) ID
              <input className="input-field w-full mt-1 font-mono text-xs" {...field('directory_id')} placeholder="00000000-0000-…" required />
            </label>
            <label className="block text-sm text-dark-300">Managed identity client ID
              <input className="input-field w-full mt-1 font-mono text-xs" {...field('client_id')} placeholder="00000000-0000-…" required />
            </label>
            <label className="block text-sm text-dark-300">Subscription ID
              <input className="input-field w-full mt-1 font-mono text-xs" {...field('subscription_id')} placeholder="00000000-0000-…" required />
            </label>
          </div>
        </>
      )}
      {kind === 'snipeit' && (
        <div className="grid gap-3 md:grid-cols-2">
          <label className="block text-sm text-dark-300">Snipe-IT address
            <input className="input-field w-full mt-1" {...field('url')} placeholder="https://assets.example.com" required />
            <span className="text-xs text-dark-500">Must be reachable from the internet over https.</span>
          </label>
          <label className="block text-sm text-dark-300">API token {existing?.has_secret && <span className="text-dark-500">(stored, ends …{existing.secret_hint}; leave empty to keep)</span>}
            <input className="input-field w-full mt-1 font-mono text-xs" type="password" autoComplete="off" value={secret}
              onChange={(e) => setSecret(e.target.value)} required={!existing} placeholder="Personal access token" />
            <span className="text-xs text-dark-500">Create it in Snipe-IT → your account → Manage API keys. A read-only user is enough.</span>
          </label>
        </div>
      )}
      {error && <div className="flex items-center gap-2 text-sm text-red-400 bg-red-500/10 border border-red-500/30 rounded-lg p-3"><AlertTriangle className="w-4 h-4 flex-shrink-0" />{error}</div>}
      <div className="flex gap-2">
        <button type="submit" disabled={saving} className="btn-primary text-sm flex items-center gap-2"><Check className="w-4 h-4" />{saving ? 'Saving…' : 'Save'}</button>
        <button type="button" onClick={onCancel} className="btn-secondary text-sm">Cancel</button>
      </div>
    </form>
  )
}

const STATUS_STYLE = { active: 'text-green-400', inactive: 'text-dark-400', retired: 'text-amber-400', lost: 'text-red-400' }

function Records({ integration }) {
  const [state, setState] = useState('matched')
  const [page, setPage] = useState(1)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    client.get(`/integrations/${integration.integration_id}/records`, { params: { state, page, page_size: 25 } })
      .then((r) => { setData(r.data); setError('') })
      .catch((err) => setError(errText(err, 'Could not load the records')))
  }, [integration.integration_id, integration.last_sync_at, state, page])
  const counts = data?.states ?? {}
  const tabs = [['matched', 'Matched to an asset'], ['unmatched', 'Listed only'], ['removed', 'Removed from the tool']]
  const pages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1
  return (
    <div className="mt-4 space-y-3">
      <div className="flex gap-2 flex-wrap">
        {tabs.map(([k, label]) => (
          <button key={k} onClick={() => { setState(k); setPage(1) }}
            className={`text-xs px-2.5 py-1 rounded-md border ${state === k ? 'border-eagle-400 text-eagle-300' : 'border-dark-600 text-dark-400'}`}>
            {label} <span className="text-dark-500">{counts[k] ?? 0}</span>
          </button>
        ))}
      </div>
      {state === 'unmatched' && <p className="text-xs text-dark-400">Listed by the tool but not matched to anything UMEagleEye sees (by hardware ID, serial number or MAC). Not counted in scores or totals.</p>}
      {error && <p className="text-sm text-red-400">{error}</p>}
      {data && (data.records.length === 0 ? <p className="text-sm text-dark-500">None.</p> : (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead><tr className="text-left text-dark-400 border-b border-dark-600/50">
              <th className="py-2 pr-3">Name</th><th className="pr-3">Serial / hardware ID</th><th className="pr-3">MAC</th>
              <th className="pr-3">Status in the tool</th><th className="pr-3">Owner</th><th className="pr-3">UMEagleEye asset</th><th>Changed</th>
            </tr></thead>
            <tbody>
              {data.records.map((r) => {
                const d = r.data ?? {}
                return (
                  <tr key={r.record_id} className="border-b border-dark-700/40 align-top">
                    <td className="py-2 pr-3 text-dark-100">{d.url ? <a href={d.url} target="_blank" rel="noreferrer" className="hover:text-eagle-300">{d.name ?? r.external_id}</a> : (d.name ?? r.external_id)}
                      {d.asset_tag && <div className="text-dark-500">{d.asset_tag}</div>}</td>
                    <td className="pr-3 font-mono break-all">{d.serial ?? d.hardware_uuid ?? '—'}</td>
                    <td className="pr-3 font-mono">{(d.macs ?? []).join(', ') || '—'}</td>
                    <td className={`pr-3 ${STATUS_STYLE[d.status] ?? 'text-dark-400'}`}>{d.status_label ?? d.status ?? '—'}</td>
                    <td className="pr-3">{d.owner ?? '—'}</td>
                    <td className="pr-3">{r.asset_id
                      ? <Link to={`/inventory/${r.asset_id}`} className="text-eagle-300 hover:underline">{r.asset_hostname || r.asset_ip}</Link>
                      : <span className="text-dark-500">—</span>}
                      {r.matched_by && <div className="text-dark-500">by {r.matched_by.replace('_', ' ')}</div>}</td>
                    <td className="text-dark-400" title={formatSeen(r.removed_at ?? r.changed_at).title ?? ''}>{formatSeen(r.removed_at ?? r.changed_at).text}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      ))}
      {pages > 1 && (
        <div className="flex items-center gap-2 text-xs text-dark-400">
          <button disabled={page <= 1} onClick={() => setPage(page - 1)} className="btn-secondary text-xs py-1 px-2">Previous</button>
          Page {page} of {pages}
          <button disabled={page >= pages} onClick={() => setPage(page + 1)} className="btn-secondary text-xs py-1 px-2">Next</button>
        </div>
      )}
    </div>
  )
}

function IntegrationCard({ integration, trust, onChanged, onEdit }) {
  const [busy, setBusy] = useState('')
  const [note, setNote] = useState(null)
  const [showRecords, setShowRecords] = useState(false)
  const meta = KINDS[integration.kind] ?? { short: integration.kind, icon: Plug }
  const c = integration.last_counts ?? {}
  const seen = formatSeen(integration.last_sync_at, { nullText: 'never' })

  const run = async (what) => {
    setBusy(what); setNote(null)
    try {
      if (what === 'test') {
        const { data } = await client.post(`/integrations/${integration.integration_id}/test`)
        // A record with no name (Snipe-IT's sample data) is shown by its asset tag or serial instead
        const names = (data.sample ?? []).map((s) => s.name || s.asset_tag || s.serial).filter(Boolean)
        setNote(data.ok
          ? { ok: true, text: `Signed in and read ${data.count} record(s)${names.length ? `: ${names.join(', ')}` : ''}.` }
          : { ok: false, text: data.error })
      } else if (what === 'sync') {
        const { data } = await client.post(`/integrations/${integration.integration_id}/sync`)
        setNote(data.ok
          ? { ok: true, text: `Synced: ${data.records} record(s), ${data.matched} matched to an asset, ${data.added} new, ${data.changed} changed, ${data.removed} removed.` }
          : { ok: false, text: data.error })
        onChanged()
      } else if (what === 'toggle') {
        await client.patch(`/integrations/${integration.integration_id}`, { enabled: !integration.enabled })
        onChanged()
      } else if (what === 'delete') {
        if (!window.confirm(`Remove "${integration.name}"? Its records are deleted; your assets are not touched.`)) return
        await client.delete(`/integrations/${integration.integration_id}`)
        onChanged()
      }
    } catch (err) {
      setNote({ ok: false, text: errText(err, 'That did not work') })
    } finally { setBusy('') }
  }

  return (
    <div className="glass-card p-5">
      <div className="flex items-start justify-between gap-3 flex-wrap">
        <div className="flex items-start gap-3">
          <meta.icon className="w-5 h-5 text-accent-cyan mt-0.5" />
          <div>
            <div className="font-semibold text-dark-50">{integration.name} <span className="text-xs font-normal text-dark-400 ml-1">{meta.short}</span>
              {!integration.enabled && <span className="ml-2 text-xs text-amber-400">paused</span>}</div>
            <div className="text-xs text-dark-400 mt-0.5 break-all">
              {integration.kind === 'azure' ? `Subscription ${integration.settings?.subscription_id}` : integration.settings?.url}
              {integration.has_secret && ` · token …${integration.secret_hint}`}
            </div>
            <div className="text-xs mt-1 flex items-center gap-1.5">
              {integration.last_sync_at == null ? <span className="text-dark-500">Not synced yet</span>
                : integration.last_sync_ok
                  ? <><CheckCircle2 className="w-3.5 h-3.5 text-green-400" /><span className="text-dark-300" title={seen.title ?? ''}>Synced {seen.text}: {c.records ?? 0} record(s), {c.matched ?? 0} matched</span></>
                  : <><XCircle className="w-3.5 h-3.5 text-red-400" /><span className="text-red-300" title={seen.title ?? ''}>Last sync failed {seen.text}: {integration.last_error}</span></>}
            </div>
          </div>
        </div>
        <div className="flex gap-2 flex-wrap">
          <button onClick={() => run('test')} disabled={!!busy} className="btn-secondary text-xs py-1.5 px-3 flex items-center gap-1.5"><FlaskConical className="w-3.5 h-3.5" />{busy === 'test' ? 'Testing…' : 'Test'}</button>
          <button onClick={() => run('sync')} disabled={!!busy} className="btn-secondary text-xs py-1.5 px-3 flex items-center gap-1.5"><RefreshCw className={`w-3.5 h-3.5 ${busy === 'sync' ? 'animate-spin' : ''}`} />Sync now</button>
          <button onClick={() => setShowRecords(!showRecords)} className="btn-secondary text-xs py-1.5 px-3">{showRecords ? 'Hide records' : 'Records'}</button>
          <button onClick={() => onEdit(integration)} className="btn-secondary text-xs py-1.5 px-3" title="Edit"><Pencil className="w-3.5 h-3.5" /></button>
          <button onClick={() => run('toggle')} disabled={!!busy} className="btn-secondary text-xs py-1.5 px-3">{integration.enabled ? 'Pause' : 'Resume'}</button>
          <button onClick={() => run('delete')} disabled={!!busy} className="btn-secondary text-xs py-1.5 px-3 text-red-300" title="Remove"><Trash2 className="w-3.5 h-3.5" /></button>
        </div>
      </div>
      {note && <div className={`mt-3 text-sm rounded-lg p-3 border ${note.ok ? 'text-green-300 bg-green-500/10 border-green-500/30' : 'text-red-300 bg-red-500/10 border-red-500/30'}`}>{note.text}</div>}
      {integration.kind === 'azure' && showRecords && <details className="mt-3"><summary className="text-xs text-dark-400 cursor-pointer">Values Azure trusts</summary><div className="mt-2"><AzureTrust trust={trust} /></div></details>}
      {showRecords && <Records integration={integration} />}
    </div>
  )
}

export default function IntegrationsPage() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [form, setForm] = useState(null)   // null | 'new' | integration being edited

  const load = useCallback(async () => {
    try { const r = await client.get('/integrations'); setData(r.data); setError('') }
    catch (err) { setError(errText(err, 'Could not load the integrations')) }
  }, [])
  useEffect(() => { load() }, [load])

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="page-title">Integrations</h1>
          <p className="text-sm text-dark-400 mt-1 max-w-3xl">
            Read the inventories your other tools keep, and check them against what UMEagleEye's agents and scans see.
            UMEagleEye only reads: nothing is written back. Synced every night and with Sync now.
          </p>
        </div>
        {!form && <button onClick={() => setForm('new')} className="btn-primary text-sm flex items-center gap-2"><Plus className="w-4 h-4" />Connect a tool</button>}
      </div>
      {error && <p className="text-sm text-red-400">{error}</p>}
      {form && (
        <IntegrationForm trust={data?.azure_trust} existing={form === 'new' ? null : form}
          onCancel={() => setForm(null)} onSaved={() => { setForm(null); load() }} />
      )}
      {data && data.integrations.length === 0 && !form && (
        <div className="glass-card p-8 text-center text-sm text-dark-400">
          <Plug className="w-8 h-8 mx-auto mb-3 text-dark-500" />
          No tools connected yet. Connect Azure to bring in your cloud servers, or Snipe-IT to bring in your asset register.
        </div>
      )}
      {data?.integrations.map((i) => (
        <IntegrationCard key={i.integration_id} integration={i} trust={data.azure_trust} onChanged={load} onEdit={(x) => setForm(x)} />
      ))}
    </div>
  )
}
