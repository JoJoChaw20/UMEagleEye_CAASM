// "How the fix checks are doing" (Plan A): per verification playbook, over the last 30 or 90 days, how many checks ran,
// how many fixed the problem first time, how many found it still there, how many came back, and the median days to
// close. The Platform Superadmin sees totals across organisations (GET /playbooks/stats).
import { useEffect, useState } from 'react'
import { ShieldCheck } from 'lucide-react'
import client from '../../api/client'
import { fixCheckRows } from '../../utils/playbookView.js'

export default function FixCheckCard({ allOrganisations = false }) {
  const [days, setDays] = useState(30)
  const [stats, setStats] = useState(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let live = true
    client.get('/playbooks/stats', { params: { days } })
      .then(({ data }) => { if (live) { setStats(data); setFailed(false) } })
      .catch(() => { if (live) setFailed(true) })
    return () => { live = false }
  }, [days])

  const rows = fixCheckRows(stats)
  return (
    <div className="glass-card p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-dark-100">
          <ShieldCheck className="h-4 w-4 text-eagle-400" /> How the fix checks are doing{allOrganisations ? ' (all organisations)' : ''}
        </h2>
        <div className="flex gap-1" role="group" aria-label="Period">
          {[30, 90].map(d => (
            <button key={d} type="button" onClick={() => setDays(d)}
              className={`rounded-md border px-2 py-0.5 text-xs ${days === d ? 'border-eagle-500/50 bg-eagle-500/15 text-eagle-300' : 'border-dark-600 text-dark-400 hover:text-dark-200'}`}>
              Last {d} days
            </button>
          ))}
        </div>
      </div>
      {failed && <p className="text-xs text-red-400">The fix check results could not be loaded.</p>}
      {!failed && stats && rows.length === 0 && (
        <p className="text-xs text-dark-400">No fix checks in the last {days} days. When a scan no longer finds a problem, its fix check starts by itself; closing still needs your approval.</p>
      )}
      {rows.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="text-dark-400">
              <tr className="text-left">
                <th className="py-1 pr-3 font-medium">Fix check</th>
                <th className="py-1 pr-3 font-medium" title="Fix checks started in the period">Checks</th>
                <th className="py-1 pr-3 font-medium" title="The problem was gone and the advisory closed">Fixed first time</th>
                <th className="py-1 pr-3 font-medium" title="The problem was still there: the fix didn't work">Still there</th>
                <th className="py-1 pr-3 font-medium" title="Closed, then found again within 90 days">Came back</th>
                <th className="py-1 pr-3 font-medium" title="Started by UMEagleEye after a scan no longer found the problem">Started automatically</th>
                <th className="py-1 font-medium" title="Median time from start to close">Days to close</th>
              </tr>
            </thead>
            <tbody className="text-dark-100">
              {rows.map(r => (
                <tr key={r.id} className="border-t border-dark-700">
                  <td className="py-1.5 pr-3">{r.name}</td>
                  <td className="py-1.5 pr-3">{r.runs}</td>
                  <td className="py-1.5 pr-3 text-green-400">{r.fixed}</td>
                  <td className={`py-1.5 pr-3 ${r.stillThere ? 'text-amber-400' : ''}`}>{r.stillThere}</td>
                  <td className={`py-1.5 pr-3 ${r.cameBack ? 'text-red-400' : ''}`}>{r.cameBack}</td>
                  <td className="py-1.5 pr-3">{r.auto}</td>
                  <td className="py-1.5">{r.days}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
