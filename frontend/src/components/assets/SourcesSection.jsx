// Asset page › Sources: every connected tool's view of this device next to what UMEagleEye sees
// (backend GET /sources/asset/:id). A value a tool disagrees on is marked amber; nothing is merged or
// hidden. Not shown for a device no connected tool lists.
import { useEffect, useState } from 'react'
import { Link2 } from 'lucide-react'
import client from '../../api/client'
import { Section } from './DetailParts'
import { toolMeta } from './ListedOnly'
import { formatSeen } from '../../utils/time'

const STATUS_STYLE = { active: 'text-green-400', inactive: 'text-dark-400', retired: 'text-amber-400', lost: 'text-red-400' }
const MONO = new Set(['serial', 'hardware_uuid', 'mac'])
const norm = (v) => String(v ?? '').trim().toLowerCase().replace(/[\s:-]/g, '')

// SMBIOS stores a UUID's first three groups little-endian, and systems disagree on swapping them, so
// be9391a1-3ae1-44e1-… and a19193be-e13a-e144-… are one ID (as the backend's lib/machineIdentity.ts treats them).
function swapUuid(v) {
  const p = String(v ?? '').trim().toLowerCase().replace(/^\{|\}$/g, '').split('-')
  if (p.length !== 5) return null
  const rev = (s) => (s.match(/../g) ?? []).reverse().join('')
  return [rev(p[0]), rev(p[1]), rev(p[2]), p[3], p[4]].join('-')
}
const sameUuid = (a, b) => {
  const x = String(a ?? '').trim().toLowerCase().replace(/^\{|\}$/g, ''), y = String(b ?? '').trim().toLowerCase().replace(/^\{|\}$/g, '')
  return x === y ? 'same' : swapUuid(x) === y ? 'swapped' : null
}

export default function SourcesSection({ asset, inv }) {
  const [sources, setSources] = useState(null)
  useEffect(() => {
    client.get(`/sources/asset/${asset.assetId}`).then((r) => setSources(r.data.sources)).catch(() => setSources([]))
  }, [asset.assetId])
  if (!sources?.length) return null

  const seen = formatSeen([asset.lastScanned, asset.inventoryCollectedAt].filter(Boolean).sort().pop() ?? null, { nullText: 'never' })
  const ours = {
    name: asset.hostname,
    serial: inv?.identity?.serial_number,
    hardware_uuid: inv?.identity?.smbios_uuid ?? inv?.identity?.hardware_uuid,
    mac: asset.macAddress,
    os: inv?.os?.name ?? asset.osInfo?.os_name ?? asset.osInfo?.name,
    owner: asset.owner,
  }
  const rows = [
    ['Name', 'name', (d) => d.name],
    ['Serial number', 'serial', (d) => d.serial],
    ['Hardware ID', 'hardware_uuid', (d) => d.hardware_uuid],
    ['MAC address', 'mac', (d) => (d.macs ?? []).join(', ') || null],
    ['Operating system', 'os', (d) => [d.os, d.os_version].filter(Boolean).join(' ') || null],
    ['Owner', 'owner', (d) => d.owner],
    ['Status', null, (d) => d.status_label || d.status],
    ['Asset tag', null, (d) => d.asset_tag],
    ['Location', null, (d) => d.location],
    ['Model', null, (d) => [d.manufacturer, d.model].filter(Boolean).join(' ') || null],
  ]
  // A tool "disagrees" when both sides have a value and they differ (a MAC list agrees if ours is in it)
  const differs = (key, theirs) => {
    if (!key || !theirs || !ours[key]) return false
    if (key === 'mac') return !norm(theirs).includes(norm(ours.mac))
    if (key === 'hardware_uuid') return !sameUuid(theirs, ours.hardware_uuid)
    if (key === 'name') return !norm(theirs).startsWith(norm(ours.name)) && !norm(ours.name).startsWith(norm(theirs))
    return norm(theirs) !== norm(ours[key])
  }

  return (
    <Section icon={Link2} title="Sources" className="xl:col-span-3"
      right={<span className="text-xs text-dark-400">Seen by UMEagleEye {seen.text} · listed by {sources.length} connected tool{sources.length === 1 ? '' : 's'}</span>}>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs text-dark-400 border-b border-dark-700/50">
              <th className="py-2 pr-4 font-normal" />
              <th className="py-2 pr-4 font-medium text-dark-200">UMEagleEye</th>
              {sources.map((s) => {
                const m = toolMeta(s.kind)
                return (
                  <th key={s.record_id} className="py-2 pr-4 font-medium text-dark-200">
                    <span className="inline-flex items-center gap-1.5"><m.icon className="w-3.5 h-3.5 text-accent-cyan" />
                      {s.data?.url ? <a href={s.data.url} target="_blank" rel="noreferrer" className="hover:text-eagle-400">{s.integration_name}</a> : s.integration_name}</span>
                    <span className="block text-[11px] text-dark-500 font-normal">matched by {String(s.matched_by ?? '').replace('_', ' ')}</span>
                  </th>
                )
              })}
            </tr>
          </thead>
          <tbody>
            {rows.map(([label, key, pick]) => {
              const theirs = sources.map((s) => pick(s.data ?? {}))
              if (!theirs.some(Boolean) && !(key && ours[key])) return null
              return (
                <tr key={label} className="border-b border-dark-700/30 align-top">
                  <td className="py-1.5 pr-4 text-xs text-dark-400 whitespace-nowrap">{label}</td>
                  <td className={`py-1.5 pr-4 text-dark-100 break-all ${MONO.has(key) ? 'font-mono text-xs' : ''}`}>{key ? (ours[key] || <span className="text-dark-500">—</span>) : <span className="text-dark-500">—</span>}</td>
                  {sources.map((s, i) => {
                    const v = theirs[i]
                    const statusCls = key === null && label === 'Status' ? STATUS_STYLE[s.data?.status] : ''
                    return (
                      <td key={s.record_id} className={`py-1.5 pr-4 break-all ${MONO.has(key) ? 'font-mono text-xs' : ''} ${differs(key, v) ? 'text-amber-300' : statusCls || 'text-dark-100'}`}
                        title={differs(key, v) ? 'Differs from what UMEagleEye sees' : undefined}>
                        {v || <span className="text-dark-500">—</span>}
                        {key === 'hardware_uuid' && v && sameUuid(v, ours.hardware_uuid) === 'swapped' && (
                          <span className="block text-[11px] text-dark-500">same ID, first three groups in the other byte order</span>
                        )}
                      </td>
                    )
                  })}
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-[11px] text-dark-500">Amber: the tool's value differs from what UMEagleEye sees. UMEagleEye only reads the tools; correct a wrong value in the tool itself.</p>
    </Section>
  )
}
