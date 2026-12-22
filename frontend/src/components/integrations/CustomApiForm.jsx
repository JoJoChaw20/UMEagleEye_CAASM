// The custom API connector's part of the Integrations form (backend lib/integrations/custom.ts): where the list is and
// how to sign in, then "Test and map": UMEagleEye reads the first page (POST /integrations/preview, nothing stored) and
// suggests where the list of devices is, which key fills each field, the device's ID and how pages work; the person
// changes any of them and sees 5 devices as they will be stored. The form's settings are the connector's settings.
import { useState } from 'react'
import { FlaskConical, RefreshCw } from 'lucide-react'
import client from '../../api/client'

const FIELDS = [
  ['name', 'Name'], ['serial', 'Serial number'], ['asset_tag', 'Asset tag'], ['mac', 'MAC address(es)'], ['ip', 'IP address(es)'],
  ['owner', 'Owner'], ['location', 'Location'], ['department', 'Department'], ['status', 'Status'], ['device_type', 'Device type'],
  ['manufacturer', 'Manufacturer'], ['model', 'Model'], ['os', 'Operating system'], ['os_version', 'OS version'], ['tags', 'Tags'],
  ['last_seen', 'Last seen in the tool'],
]
const AUTHS = [
  ['bearer', 'Bearer token', 'Sent as Authorization: Bearer <token>'],
  ['header', 'API key in a header', 'Sent in the header you name, for example X-API-Key (or Authorization with "Token <key>" for NetBox)'],
  ['basic', 'User name and password', 'Sent as HTTP Basic sign-in'],
]
const PAGINGS = [
  ['none', 'One page (the whole list at once)'], ['next', 'A link to the next page in the answer'], ['link', 'A Link header (rel="next")'],
  ['page', 'Page number parameter'], ['offset', 'Offset and limit parameters'],
]
const errText = (err, fallback) => err?.response?.data?.detail || fallback

export const customReady = (form, existing) => {
  const s = form.settings
  return !!(s.url?.trim() && s.auth && s.id_path && Object.values(s.mapping ?? {}).some(Boolean) && (existing || form.secret.trim())
    && (s.auth !== 'header' || s.header_name?.trim()) && (s.auth !== 'basic' || s.username?.trim()))
}

export default function CustomApiForm({ form, setForm, existing }) {
  const s = form.settings
  const [preview, setPreview] = useState(null)
  const [testing, setTesting] = useState(false)
  const [error, setError] = useState('')
  const set = (patch) => setForm({ ...form, settings: { ...s, ...patch } })
  const input = (key) => ({ value: s[key] ?? '', onChange: (e) => set({ [key]: e.target.value }) })
  const paging = s.paging ?? { type: 'none' }
  const setPaging = (patch) => set({ paging: { ...paging, ...patch } })

  // reads the first page with what is filled in so far; a first test fills in the suggestions
  const test = async () => {
    setTesting(true); setError('')
    try {
      const body = { settings: s, ...(form.secret ? { secret: form.secret } : existing ? { integration_id: existing.integration_id } : {}) }
      const { data } = await client.post('/integrations/preview', body)
      if (!data.ok) { setError(data.error); setPreview(null); return }
      setPreview(data)
      const first = !s.id_path && !Object.keys(s.mapping ?? {}).length
      set({
        records_path: data.records_path,
        ...(first ? { id_path: data.suggested.id_path ?? '', mapping: data.suggested.mapping, paging: data.suggested.paging } : {}),
        category: s.category ?? 'register',
      })
    } catch (err) {
      setError(errText(err, 'Could not read the tool'))
    } finally { setTesting(false) }
  }

  const keys = preview?.keys ?? Object.values(s.mapping ?? {}).concat(s.id_path ? [s.id_path] : []).filter(Boolean).map((path) => ({ path, sample: '' }))
  const KeySelect = ({ value, onChange, label }) => (
    <select aria-label={label} className="input-field w-full text-xs" value={value ?? ''} onChange={(e) => onChange(e.target.value)}>
      <option value="">— not mapped —</option>
      {keys.map((k) => <option key={k.path} value={k.path}>{k.path}{k.sample ? `  (${k.sample})` : ''}</option>)}
      {value && !keys.some((k) => k.path === value) && <option value={value}>{value}</option>}
    </select>
  )

  return (
    <div className="space-y-4">
      <p className="text-xs text-dark-400">
        For any tool with a REST API that answers JSON. UMEagleEye reads the list of devices with a GET request, nightly
        and when you click Sync now; it never writes to the tool. Not supported yet: OAuth 2.0 sign-in, GraphQL or POST-only
        APIs, XML, and tools reachable only inside your network.
      </p>

      <label className="block text-sm text-dark-300">Address of the device list
        <input className="input-field mt-1 w-full font-mono text-xs" {...input('url')} placeholder="https://assets.example.com/api/v2/devices" />
        <span className="mt-1 block text-xs text-dark-500">The API endpoint that lists assets or devices, with https:// and a host name. Filters may be part of it (…?status=active).</span>
      </label>

      <fieldset className="space-y-2">
        <legend className="text-sm text-dark-300">How to sign in</legend>
        {AUTHS.map(([k, label, hint]) => (
          <label key={k} className="flex items-start gap-2 text-sm text-dark-200">
            <input type="radio" name="auth" className="mt-1" checked={s.auth === k} onChange={() => set({ auth: k })} />
            <span>{label}<span className="block text-xs text-dark-500">{hint}</span></span>
          </label>
        ))}
      </fieldset>
      {s.auth === 'header' && (
        <label className="block text-sm text-dark-300">Header name
          <input className="input-field mt-1 w-full font-mono text-xs" {...input('header_name')} placeholder="X-API-Key" />
        </label>
      )}
      {s.auth === 'basic' && (
        <label className="block text-sm text-dark-300">User name
          <input className="input-field mt-1 w-full" {...input('username')} autoComplete="off" />
        </label>
      )}
      <label className="block text-sm text-dark-300">
        {s.auth === 'basic' ? 'Password' : s.auth === 'header' ? 'Key' : 'Token'}{' '}
        {existing?.has_secret && <span className="text-dark-500">(stored, ends …{existing.secret_hint}; leave empty to keep it)</span>}
        <input className="input-field mt-1 w-full font-mono text-xs" type="password" autoComplete="off" value={form.secret}
          onChange={(e) => setForm({ ...form, secret: e.target.value })} />
        <span className="mt-1 block text-xs text-dark-500">Give it read-only access in the tool if it can. Stored encrypted and never shown again.</span>
      </label>

      <div className="flex items-center gap-2">
        <button type="button" onClick={test} disabled={testing || !s.url?.trim() || !s.auth || (!form.secret && !existing)}
          className="btn-secondary inline-flex items-center gap-2 text-sm disabled:opacity-50">
          {preview ? <RefreshCw className={`h-4 w-4 ${testing ? 'animate-spin' : ''}`} /> : <FlaskConical className="h-4 w-4" />}
          {testing ? 'Reading…' : preview ? 'Read again with these settings' : 'Test and map'}
        </button>
        {preview && <span className="text-xs text-dark-400">{preview.count} device{preview.count === 1 ? '' : 's'} on the first page</span>}
      </div>
      {error && <p className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">{error}</p>}

      {(preview || existing) && (
        <div className="space-y-4 rounded-lg border border-dark-700 p-3">
          <label className="block text-sm text-dark-300">Where the list is in the answer
            <input className="input-field mt-1 w-full font-mono text-xs" {...input('records_path')} placeholder="(the answer is the list)" />
          </label>
          <label className="block text-sm text-dark-300">The device's ID <span className="text-dark-500">(required: how the same device is known at the next sync)</span>
            <div className="mt-1"><KeySelect label="ID key" value={s.id_path} onChange={(v) => set({ id_path: v })} /></div>
          </label>

          <div>
            <p className="mb-1 text-sm text-dark-300">Fields <span className="text-dark-500">(suggested from the key names; change any)</span></p>
            <div className="grid grid-cols-[9rem_1fr] items-center gap-x-2 gap-y-1.5">
              {FIELDS.map(([f, label]) => (
                <div key={f} className="contents">
                  <span className="text-xs text-dark-300">{label}</span>
                  <KeySelect label={label} value={s.mapping?.[f]} onChange={(v) => set({ mapping: { ...(s.mapping ?? {}), [f]: v || undefined } })} />
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <label className="block text-sm text-dark-300">Pages
              <select className="input-field mt-1 w-full text-sm" value={paging.type}
                onChange={(e) => setPaging({ type: e.target.value, ...(e.target.value === 'page' ? { param: 'page', size: 100, start: 1 } : e.target.value === 'offset' ? { offset_param: 'offset', limit_param: 'limit', size: 100 } : e.target.value === 'next' ? { path: 'next' } : {}) })}>
                {PAGINGS.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
              </select>
            </label>
            {paging.type === 'next' && (
              <label className="block text-xs text-dark-400">Where the next page's link is
                <input className="input-field mt-1 w-full font-mono text-xs" value={paging.path ?? ''} onChange={(e) => setPaging({ path: e.target.value })} placeholder="next, links.next" />
              </label>
            )}
            {(paging.type === 'page' || paging.type === 'offset') && (
              <div className="grid grid-cols-3 gap-2">
                <label className="text-xs text-dark-400">{paging.type === 'page' ? 'Page parameter' : 'Offset parameter'}
                  <input className="input-field mt-1 w-full font-mono text-xs" value={(paging.type === 'page' ? paging.param : paging.offset_param) ?? ''}
                    onChange={(e) => setPaging(paging.type === 'page' ? { param: e.target.value } : { offset_param: e.target.value })} />
                </label>
                <label className="text-xs text-dark-400">{paging.type === 'page' ? 'Page size parameter' : 'Limit parameter'}
                  <input className="input-field mt-1 w-full font-mono text-xs" value={(paging.type === 'page' ? paging.size_param : paging.limit_param) ?? ''}
                    onChange={(e) => setPaging(paging.type === 'page' ? { size_param: e.target.value } : { limit_param: e.target.value })} placeholder={paging.type === 'page' ? 'per_page' : 'limit'} />
                </label>
                <label className="text-xs text-dark-400">Page size
                  <input type="number" min="1" max="1000" className="input-field mt-1 w-full text-xs" value={paging.size ?? 100} onChange={(e) => setPaging({ size: Number(e.target.value) })} />
                </label>
              </div>
            )}
            <p className="text-xs text-dark-500">At most 40 pages and 20,000 devices a sync; a longer list is read in part and said so.</p>
          </div>

          <fieldset className="space-y-1">
            <legend className="text-sm text-dark-300">What this list is</legend>
            <label className="flex items-start gap-2 text-sm text-dark-200">
              <input type="radio" name="category" className="mt-1" checked={(s.category ?? 'register') === 'register'} onChange={() => set({ category: 'register' })} />
              <span>An asset register<span className="block text-xs text-dark-500">It lists everything the organisation owns: a device seen on the network but not in it is flagged "Not in any register".</span></span>
            </label>
            <label className="flex items-start gap-2 text-sm text-dark-200">
              <input type="radio" name="category" className="mt-1" checked={s.category === 'source'} onChange={() => set({ category: 'source' })} />
              <span>Another source<span className="block text-xs text-dark-500">A partial list (a monitoring tool, one department's devices): its devices add evidence, nothing is flagged for being missing from it.</span></span>
            </label>
          </fieldset>

          {preview?.sample?.length > 0 && (
            <div>
              <p className="mb-1 text-sm text-dark-300">How the first devices will be stored <span className="text-dark-500">(click Read again after a change)</span></p>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead><tr className="text-dark-400 border-b border-dark-700/60">
                    <th className="py-1 text-left font-medium">ID</th><th className="py-1 text-left font-medium">Name</th><th className="py-1 text-left font-medium">Serial</th>
                    <th className="py-1 text-left font-medium">IP</th><th className="py-1 text-left font-medium">MAC</th><th className="py-1 text-left font-medium">Status</th>
                  </tr></thead>
                  <tbody>
                    {preview.sample.map((r) => (
                      <tr key={r.external_id} className="border-b border-dark-700/30">
                        <td className="py-1 pr-2 font-mono text-dark-300">{r.external_id}</td><td className="py-1 pr-2 text-dark-100">{r.name ?? '—'}</td>
                        <td className="py-1 pr-2 text-dark-300">{r.serial ?? '—'}</td><td className="py-1 pr-2 font-mono text-dark-300">{r.ips.join(', ') || '—'}</td>
                        <td className="py-1 pr-2 font-mono text-dark-300">{r.macs.join(', ') || '—'}</td><td className="py-1 text-dark-300">{r.status_label ?? '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {preview.no_id > 0 && <p className="mt-1 text-xs text-amber-400">{preview.no_id} device{preview.no_id === 1 ? '' : 's'} on this page had no value at the ID key and will be skipped.</p>}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
