// Inventory › Listed only: records a connected tool lists that match nothing UMEagleEye sees (by hardware
// ID, serial number or MAC). Shown from the tools' records (backend GET /sources/listed), never made into
// assets, so they are in no score or total. Built like the Threat Intelligence lists: one filter bar
// with counted chips and the total, the table with Previous / Next, and a row opening the side panel.
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Archive, Cloud, ExternalLink, FileSpreadsheet, ListX, Plug } from 'lucide-react'
import client from '../../api/client'
import { SidePanel, Spinner, ago } from '../common/PageParts'
import { ChipDivider, ClearFilters, EmptyState, FilterBar, FilterChip, ListPager, ListTotal, pageWithin } from '../common/ListParts'
import { Badge, SearchBox, useSettled } from '../threatintel/tiParts'

export const TOOL_META = {
  azure: { label: 'Azure', icon: Cloud },
  aws: { label: 'AWS', icon: Cloud },
  snipeit: { label: 'Snipe-IT', icon: Archive },
  spreadsheet: { label: 'Spreadsheet', icon: FileSpreadsheet },
}
export const toolMeta = (kind) => TOOL_META[kind] ?? { label: kind, icon: Plug }

// How a tool's record was tied to its asset (source_records.matched_by), in words
const MATCHED_BY = { hardware_uuid: 'matched by hardware ID', serial: 'matched by serial number', mac: 'matched by MAC address', cloud_mac: 'matched by cloud network card address', ip: 'matched by IP address', asset_tag: 'matched by asset tag', created: 'added to the inventory from this record' }
export const matchedByText = (v) => (v ? MATCHED_BY[v] ?? `matched by ${String(v).replaceAll('_', ' ')}` : '')

const STATUS_BADGE = {
  active:   { label: 'In use', cls: 'border-green-500/40 bg-green-500/10 text-green-300' },
  inactive: { label: 'Not in use', cls: 'border-dark-600 bg-dark-700/60 text-dark-300' },
  retired:  { label: 'Retired', cls: 'border-amber-500/40 bg-amber-500/10 text-amber-300' },
  lost:     { label: 'Lost', cls: 'border-red-500/40 bg-red-500/10 text-red-300' },
}
// What the tool says about each record: one choice (counts in the response under the same key), plus the
// Computers only toggle, which combines with any of them.
const STATUS_CHIPS = [
  ['', 'All', 'all', null],
  ['in_use', 'In use, not seen', 'in_use', 'The tool says it is in service (deployed, ready, pending, running), yet UMEagleEye has never seen it: the ones worth chasing'],
  ['not_in_use', 'Not in use', 'not_in_use', 'The tool says it is stopped, in repair, retired or lost: not seeing it is expected'],
]
const PAGE = 25
const nameOf = (r) => r.data?.name || r.data?.asset_tag || r.external_id

function RecordPanel({ record: r, onClose }) {
  const d = r.data ?? {}
  const meta = toolMeta(r.kind)
  const st = STATUS_BADGE[d.status]
  const rows = [
    ['Serial number', d.serial, true], ['Hardware ID', d.hardware_uuid, true], ['MAC address', (d.macs ?? []).join(', '), true],
    ['IP address', (d.ips ?? []).join(', '), true], ['Asset tag', d.asset_tag], ['Model', [d.manufacturer, d.model].filter(Boolean).join(' ')],
    ['Type', d.device_type], ['Operating system', [d.os, d.os_version].filter(Boolean).join(' ')], ['Owner', d.owner],
    ['Location', d.location], ['Status in the tool', d.status_label],
    ['Cloud', d.cloud ? `${d.cloud.provider} · ${d.cloud.provider === 'aws' ? d.cloud.account : d.cloud.resource_group} · ${d.cloud.region}${d.cloud.size ? ` · ${d.cloud.size}` : ''}` : null],
    ['Last change in the tool', d.last_seen_external],
  ].filter(([, v]) => v)
  return (
    <SidePanel title={nameOf(r)} subtitle={`Listed by ${r.integration_name} · not seen by UMEagleEye`} onClose={onClose}
      footer={d.url ? <a href={d.url} target="_blank" rel="noreferrer" className="btn-primary inline-flex items-center gap-1.5 text-sm">Open in {meta.label} <ExternalLink className="h-3.5 w-3.5" /></a> : null}>
      {st && <div><Badge cls={st.cls}>{st.label}</Badge></div>}
      <dl className="grid grid-cols-[10rem_1fr] gap-x-3 gap-y-1.5 text-sm">
        {rows.map(([label, value, mono]) => (
          <div key={label} className="contents">
            <dt className="text-dark-400">{label}</dt>
            <dd className={`break-all text-dark-100 ${mono ? 'font-mono text-xs' : ''}`}>{value}</dd>
          </div>
        ))}
        <dt className="text-dark-400">In UMEagleEye since</dt><dd className="text-dark-100">{ago(r.first_seen)}</dd>
      </dl>
      <p className="text-xs text-dark-400">
        UMEagleEye has not matched this record to a device it sees, by hardware ID, serial number or MAC (never by name alone).
        {d.status === 'active' || !d.status
          ? ' The tool says it is in use: it may be away from the office, switched off, on a network without an agent, or a record to retire.'
          : ' The tool does not list it as in use, so not seeing it is expected.'}
      </p>
    </SidePanel>
  )
}

export default function ListedOnly({ tenantId }) {
  const [status, setStatus] = useState('')
  const [computers, setComputers] = useState(false)
  const [q, setQ] = useState('')
  const search = useSettled(q.trim())
  const [page, setPage] = useState(1)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [open, setOpen] = useState(null)

  useEffect(() => { setPage(1) }, [status, computers, search])
  useEffect(() => {
    const params = { page, limit: PAGE }
    if (status) params.status = status
    if (computers) params.computers = '1'
    if (search) params.search = search
    if (tenantId) params.tenant_id = tenantId
    client.get('/sources/listed', { params })
      .then((r) => { setData(r.data); setError('') })
      .catch((err) => { setError(err?.response?.data?.detail || 'Could not load the listed-only records'); setData({ items: [], total: 0, counts: {} }) })
  }, [status, computers, search, page, tenantId])

  const total = data?.total ?? 0
  const filtered = !!(status || computers || search)
  const clear = () => { setQ(''); setStatus(''); setComputers(false) }
  return (
    <div className="space-y-3">
      <FilterBar>
        <SearchBox value={q} onChange={setQ} placeholder="Name, serial, tag or owner" label="Search listed-only records" />
        {STATUS_CHIPS.map(([k, label, key, hint]) => (
          <FilterChip key={label} pressed={status === k} onClick={() => setStatus(k)} count={data?.counts?.[key] ?? null} title={hint ?? undefined}>{label}</FilterChip>
        ))}
        <ChipDivider />
        <FilterChip pressed={computers} onClick={() => setComputers(!computers)} count={data?.counts?.computers ?? null}
          title="Servers and PCs only: in use but never seen, they are candidates for the EagleEye agent">Computers only</FilterChip>
        {filtered && <ClearFilters onClick={clear} />}
        <ListTotal><b>{total.toLocaleString()}</b> {total === 1 ? 'record' : 'records'} not seen by UMEagleEye</ListTotal>
      </FilterBar>
      {error && <p className="text-sm text-red-400">{error}</p>}
      <div className="glass-card overflow-hidden">
        {!data ? <Spinner className="py-20" /> : data.items.length === 0 ? (
          <EmptyState icon={ListX} title="No listed-only records" filtered={filtered} onClear={clear}>
            Every record your connected tools list matches something UMEagleEye's agents and scans see. Records that match nothing appear here,
            outside every score and total.
          </EmptyState>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead><tr><th>Name</th><th>Tool</th><th>Status in the tool</th><th>Serial / hardware ID</th><th>Owner / location</th><th>In UMEagleEye since</th></tr></thead>
                <tbody>
                  {data.items.map((r) => {
                    const d = r.data ?? {}
                    const meta = toolMeta(r.kind)
                    const st = STATUS_BADGE[d.status]
                    return (
                      <tr key={r.record_id} tabIndex={0} className="cursor-pointer hover:bg-dark-700/30" onClick={() => setOpen(r)}
                        onKeyDown={(e) => { if (e.key === 'Enter') setOpen(r) }}>
                        <td className="text-sm font-medium text-dark-100">{nameOf(r)}
                          <div className="text-[11px] font-normal text-dark-500">{[d.asset_tag && d.name ? d.asset_tag : null, d.model, d.device_type].filter(Boolean).join(' · ')}</div>
                          {r.asset_id && (
                            <Link to={`/inventory/${r.asset_id}`} onClick={(e) => e.stopPropagation()}
                              className="mt-0.5 inline-block text-[11px] font-normal text-eagle-400 hover:underline"
                              title="Added to the inventory from this record; it moves to matched once an agent or scan sees the device">In My Assets</Link>
                          )}</td>
                        <td className="whitespace-nowrap text-xs text-dark-300"><span className="inline-flex items-center gap-1.5"><meta.icon className="h-3.5 w-3.5 text-accent-cyan" />{r.integration_name}</span></td>
                        <td>{st ? <Badge cls={st.cls} title={d.status_label ?? ''}>{st.label}</Badge> : <span className="text-xs text-dark-500">—</span>}
                          {d.status_label && <div className="mt-0.5 text-[11px] text-dark-500">{d.status_label}</div>}</td>
                        <td className="max-w-[14rem] break-all font-mono text-xs text-dark-300">{d.serial || d.hardware_uuid || '—'}</td>
                        <td className="text-xs text-dark-300">{d.owner || '—'}{d.location && <div className="text-[11px] text-dark-500">{d.location}</div>}</td>
                        <td className="whitespace-nowrap text-xs text-dark-400">{ago(r.first_seen)}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            <ListPager page={pageWithin(page, PAGE, total)} pageSize={PAGE} total={total} one="record" onChange={setPage} />
          </>
        )}
      </div>
      {open && <RecordPanel record={open} onClose={() => setOpen(null)} />}
    </div>
  )
}
