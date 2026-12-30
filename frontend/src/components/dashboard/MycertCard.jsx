import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowRight, Shield, Flame, ExternalLink } from 'lucide-react'
import client from '../../api/client'
import PanelHeading from '../ui/PanelHeading'
import { dashboardHref } from './dashboardUtils'

const day = (ts) => (ts ? new Date(ts).toLocaleDateString([], { day: 'numeric', month: 'short' }) : '')

// MyCERT (CyberSecurity Malaysia), the main threat-intel source: how many of its advisories touch this
// organisation's devices, and the ones to look at first (an exploited CVE, then the most devices).
// GET /cti/mycert (workers/src/routes/cti.ts); tenantId: the superadmin's tenant picker.
// embedded: inside the Security exposure panel, no card of its own and the top 3
export default function MycertCard({ tenantId, embedded = false }) {
  const [data, setData] = useState(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let live = true
    const params = { affecting: '1', limit: 50 }
    if (tenantId) params.tenant_id = tenantId
    client.get('/cti/mycert', { params })
      .then((res) => { if (live) { setData(res.data); setFailed(false) } })
      .catch(() => { if (live) setFailed(true) })
    return () => { live = false }
  }, [tenantId])

  const s = data?.summary
  const top = [...(data?.items ?? [])]
    .sort((a, b) => (b.exploited_cves.length > 0) - (a.exploited_cves.length > 0) || b.devices - a.devices)
    .slice(0, embedded ? 3 : 4)

  return (
    <div className={embedded ? '' : 'glass-card p-5 lg:p-6'}>
      {embedded
        ? <p className="mb-2"><span className="text-sm font-semibold text-dark-100">MyCERT advisories</span><span className="ml-1.5 text-xs text-dark-400">· Malaysia's national CERT</span></p>
        : <PanelHeading title="MyCERT advisories" detail="Malaysia's national CERT: which of its advisories affect your devices." />}
      {failed ? <p className="py-4 text-sm text-dark-400">MyCERT advisories unavailable.</p>
        : !data ? <div className="h-16 animate-pulse rounded-lg bg-dark-700/35" /> : (
          <>
            <p className="flex items-baseline gap-2">
              <span className={`font-display text-3xl font-semibold leading-none tabular-nums ${s.affecting ? 'text-amber-400' : 'text-dark-100'}`}>{s.affecting}</span>
              <span className="text-sm font-semibold text-dark-200">of {s.total} affect your devices</span>
            </p>
            <ul className="mt-2 list-disc space-y-0.5 pl-5 text-xs text-dark-300 marker:text-dark-500">
              {s.exploited_affecting > 0 && <li className="font-semibold text-red-400">{s.exploited_affecting} with a flaw attackers are using now</li>}
              <li>{s.last_30d} published in the last 30 days{s.newest_at ? `, newest ${day(s.newest_at)}` : ''}</li>
            </ul>
            {top.length === 0 ? (
              <p className="mt-3 text-sm text-dark-400">None of MyCERT's advisories names software or indicators found on your devices.</p>
            ) : (
              <ul className="mt-3 divide-y divide-dark-700/50 border-t border-dark-700/50">
                {top.map((a) => (
                  <li key={a.event_id} className="py-2">
                    <span className="flex items-center gap-2">
                      <Shield className="h-3.5 w-3.5 flex-shrink-0 text-eagle-400" />
                      <span className="font-mono text-xs text-dark-300">{a.id.replace(/\.\d{6}$/, '')}</span>
                      {a.exploited_cves.length > 0 && <span className="inline-flex items-center gap-0.5 text-[11px] font-semibold text-red-400"><Flame className="h-3 w-3" />exploited</span>}
                      <span className="ml-auto whitespace-nowrap text-xs font-semibold text-amber-400">{a.devices} device{a.devices === 1 ? '' : 's'}</span>
                      {a.url && <a href={a.url} target="_blank" rel="noreferrer" className="text-dark-500 hover:text-eagle-400" title="Read it on MyCERT"><ExternalLink className="h-3.5 w-3.5" /></a>}
                    </span>
                    <span className="mt-1 line-clamp-2 text-sm leading-snug text-dark-200" title={a.headline}>{a.headline}</span>
                  </li>
                ))}
              </ul>
            )}
            <Link to={dashboardHref('/threat-intel', { affecting: '1' }, tenantId)} className="mt-2 inline-flex items-center gap-1 text-xs font-medium text-eagle-400 hover:text-eagle-300">All advisories that affect your devices <ArrowRight className="h-3.5 w-3.5" /></Link>
          </>
        )}
    </div>
  )
}
