// Inventory › Listed only: records a connected tool lists that match nothing UMEagleEye sees (by hardware
// ID, serial number or MAC). Shown from the tools' records (backend GET /sources/listed), never made into
// assets, so they are in no score or total. "Not seen" = the tool says it is in use.
import { useEffect, useState } from 'react'
import { Search, Archive, Cloud, Plug } from 'lucide-react'
import client from '../../api/client'
import { formatSeen } from '../../utils/time'

export const TOOL_META = {
  azure: { label: 'Azure', icon: Cloud },
  snipeit: { label: 'Snipe-IT', icon: Archive },
}
export const toolMeta = (kind) => TOOL_META[kind] ?? { label: kind, icon: Plug }

const STATUS_STYLE = { active: 'text-green-400', inactive: 'text-dark-400', retired: 'text-amber-400', lost: 'text-red-400' }
const PAGE = 25

export default function ListedOnly({ tenantId, counts }) {
  const [check, setCheck] = useState('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')

  useEffect(() => {
    const t = setTimeout(() => {
      const params = { page, limit: PAGE }
      if (check) params.check = check
      if (search) params.search = search
      if (tenantId) params.tenant_id = tenantId
      client.get('/sources/listed', { params })
        .then((r) => { setData(r.data); setError('') })
        .catch((err) => setError(err?.response?.data?.detail || 'Could not load the listed-only records'))
    }, search ? 300 : 0)
    return () => clearTimeout(t)
  }, [check, search, page, tenantId])

  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE)) : 1
  return (
    <div className="space-y-4">
      <p className="text-sm text-dark-400 max-w-3xl">
        Listed by a connected tool but not matched to anything UMEagleEye's agents and scans see. A device in use that never
        appears may be away from the office, switched off, on a network without an agent, or a record to retire.
        These are not counted in scores or totals.
      </p>
      <div className="flex items-center gap-3 flex-wrap">
        <div className="relative">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-dark-400" />
          <input value={search} onChange={(e) => { setSearch(e.target.value); setPage(1) }} placeholder="Search name, serial, tag or owner"
            className="input-field w-full pl-10 text-sm sm:w-80" aria-label="Search listed-only records" />
        </div>
        <select value={check} onChange={(e) => { setCheck(e.target.value); setPage(1) }} className="input-field text-sm py-1.5 w-60" aria-label="Check">
          <option value="">All listed only{counts ? ` (${counts.total})` : ''}</option>
          <option value="not_seen">In use per the tool, not seen{counts ? ` (${counts.not_seen})` : ''}</option>
          <option value="no_agent">Computers in use, no agent{counts ? ` (${counts.no_agent})` : ''}</option>
        </select>
        <span className="text-dark-400 text-sm ml-auto">{data?.total ?? 0} records</span>
      </div>
      {error && <p className="text-sm text-red-400">{error}</p>}
      <div className="glass-card overflow-x-auto">
        {!data ? <div className="py-16 text-center text-dark-400 text-sm">Loading…</div>
          : data.items.length === 0 ? <div className="py-16 text-center text-dark-400 text-sm">Nothing listed only: every record matches something UMEagleEye sees.</div>
            : (
              <table className="data-table">
                <thead><tr><th>Tool</th><th>Name</th><th>Serial / hardware ID</th><th>MAC / IP</th><th>Status in the tool</th><th>Owner / location</th><th>In UMEagleEye since</th></tr></thead>
                <tbody>
                  {data.items.map((r) => {
                    const d = r.data ?? {}
                    const meta = toolMeta(r.kind)
                    const since = formatSeen(r.first_seen)
                    return (
                      <tr key={r.record_id}>
                        <td className="whitespace-nowrap"><span className="inline-flex items-center gap-1.5 text-xs text-dark-200"><meta.icon className="w-3.5 h-3.5 text-accent-cyan" />{r.integration_name}</span></td>
                        <td>
                          {d.url ? <a href={d.url} target="_blank" rel="noreferrer" className="font-medium text-dark-50 hover:text-eagle-400">{d.name || d.asset_tag || r.external_id}</a>
                            : <span className="font-medium text-dark-50">{d.name || d.asset_tag || r.external_id}</span>}
                          <div className="text-xs text-dark-500">{[d.asset_tag && d.name ? d.asset_tag : null, d.model, d.device_type].filter(Boolean).join(' · ')}</div>
                        </td>
                        <td className="font-mono text-xs break-all max-w-[220px]">{d.serial || d.hardware_uuid || '—'}</td>
                        <td className="font-mono text-xs">{[...(d.macs ?? []), ...(d.ips ?? [])].join(', ') || '—'}</td>
                        <td className={`text-xs ${STATUS_STYLE[d.status] ?? 'text-dark-400'}`}>{d.status_label || d.status || '—'}</td>
                        <td className="text-xs text-dark-300">{d.owner || '—'}{d.location && <div className="text-dark-500">{d.location}</div>}</td>
                        <td className="text-xs text-dark-400" title={since.title ?? ''}>{since.text}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            )}
      </div>
      {pages > 1 && (
        <div className="flex items-center justify-center gap-2">
          <button onClick={() => setPage((p) => Math.max(1, p - 1))} disabled={page === 1} className="btn-secondary text-sm py-1 px-3 disabled:opacity-30">Previous</button>
          <span className="text-dark-400 text-sm">Page {page} of {pages}</span>
          <button onClick={() => setPage((p) => Math.min(pages, p + 1))} disabled={page === pages} className="btn-secondary text-sm py-1 px-3 disabled:opacity-30">Next</button>
        </div>
      )}
    </div>
  )
}
