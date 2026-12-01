// The merges into this asset that can still be undone (backend GET /assets/:id/merges, kept 30 days):
// which copies were merged, why, by whom, and Undo merge (POST /assets/merges/:id/undo), which puts
// the copies back with their alerts, addresses, history and sources.
import { useCallback, useEffect, useState } from 'react'
import { Layers, Undo2 } from 'lucide-react'
import client from '../../api/client'
import { timeAgo } from '../common/alertMeta'

export default function MergeHistory({ assetId, canUndo, onUndone }) {
  const [merges, setMerges] = useState([])
  const [busy, setBusy] = useState(null)
  const [error, setError] = useState(null)

  const load = useCallback(() => {
    client.get(`/assets/${assetId}/merges`).then((r) => setMerges(r.data.merges || [])).catch(() => setMerges([]))
  }, [assetId])
  useEffect(() => { setError(null); load() }, [load])

  const undo = async (m) => {
    const names = m.loser_names.join(', ')
    if (!window.confirm(`Undo this merge?\n\n${names} ${m.loser_count === 1 ? 'comes' : 'come'} back as ${m.loser_count === 1 ? 'a separate asset' : 'separate assets'}, with ${m.loser_count === 1 ? 'its' : 'their'} alerts, addresses, history and sources. Fields of this asset that nobody changed since the merge go back to what they were.\n\nTheir installed-software list comes back with their agent's next inventory.`)) return
    setBusy(m.merge_id); setError(null)
    try {
      await client.post(`/assets/merges/${m.merge_id}/undo`)
      load()
      onUndone?.(names)
    } catch (err) {
      setError(err?.response?.data?.detail || 'Could not undo the merge')
    } finally { setBusy(null) }
  }

  if (!merges.length) return null
  return (
    <div className="space-y-2">
      {merges.map((m) => {
        const why = m.reason ? `reason given: ${m.reason}` : (m.evidence ?? []).slice(0, 2).join('; ')
        return (
          <div key={m.merge_id} className="glass-card flex flex-wrap items-center gap-2 border-accent-cyan/30 px-4 py-2.5 text-sm">
            <Layers className="h-4 w-4 shrink-0 text-accent-cyan" />
            <span className="text-dark-200">
              Merged from <b className="text-dark-50">{m.loser_names.join(', ')}</b> {timeAgo(m.merged_at)}{m.merged_by ? ` by ${m.merged_by}` : ''}
              {why && <span className="text-dark-400"> · {why}</span>}
            </span>
            {canUndo && (
              <button type="button" onClick={() => undo(m)} disabled={busy === m.merge_id}
                title={`Possible until ${new Date(m.undo_until).toLocaleDateString()}`}
                className="btn-secondary ml-auto flex items-center gap-1.5 py-1 text-xs">
                <Undo2 className="h-3.5 w-3.5" /> {busy === m.merge_id ? 'Undoing…' : 'Undo merge'}
              </button>
            )}
          </div>
        )
      })}
      {error && <p className="text-sm text-red-400">{error}</p>}
    </div>
  )
}
