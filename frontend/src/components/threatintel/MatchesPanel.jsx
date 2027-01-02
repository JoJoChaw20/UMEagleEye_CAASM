// Matches: open threat-intel matches on your devices, one table like every other list (worst first), with
// search, severity and kind chips and pages of 20. The rows are alerts (GET /events?event_type=cti_match);
// the chip counts and "N matches on M devices" come from GET /cti/matches/summary. A row opens the match in
// the Threat Intelligence panel (MatchView), with the indicator's details and links to the alert and device.
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Crosshair, ExternalLink, ArrowRight } from 'lucide-react'
import client from '../../api/client'
import { SevBadge, timeAgo } from '../common/alertMeta'
import { DueLabel, PriorityTier } from '../common/triageViz'
import { Spinner } from '../common/PageParts'
import { ClearFilters, ChipDivider, EmptyState, FilterBar, FilterChip, ListPager, ListTotal, pageWithin } from '../common/ListParts'
import { SearchBox, useSettled } from './tiParts'
import { useTiPanel } from './tiPanelContext'
import { IndicatorBody } from './IndicatorPanel'
import { advisoryLineText } from '../../utils/advisoryLine'

const PAGE = 20
const SEVERITIES = ['critical', 'high', 'medium', 'low']
const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }

// details.match_kind (none: 'ioc', the oldest matches)
export const KIND = {
  sighting:          { label: 'Seen by an agent', hint: "The device's agent saw it look up or connect to a listed domain or IP, or run a listed program (possible compromise)" },
  ioc:               { label: 'On a device address or name', hint: "A device's public IP or host name is listed by a feed or event" },
  public_address:    { label: 'Our public address', hint: 'An address the organisation reaches the internet from is listed' },
  watchlist:         { label: 'Watched software', hint: 'Software a threat-intel event watches is installed on the device' },
  // Rule R12 (workers/src/lib/advisoryProducts.ts): stored as a watchlist kind, counted and filtered as 'advisory'
  // (workers/src/routes/events.ts MATCH_KINDS), so the chip says what the rows say
  advisory:          { label: 'Named in an advisory', hint: "A MyCERT advisory names this program, and the installed version is below the advisory's fixed version" },
  malicious_package: { label: 'Malicious package', hint: 'A package on the device was published as malware' },
}
// R12's key is "<advisory>:<product>" ("MA-1443.052026:firefox"), not an indicator, so it is shown as the advisory
// and never looked up.
const ADVISORY_KIND = KIND.advisory
const isAdvisoryMatch = (e) => e.details?.rule === 'R12'
const advisoryId = (d) => String(d.indicator_value ?? '').replace(/\.\d{6}:.*$/, '')
const kindOf = (e) => (isAdvisoryMatch(e) ? ADVISORY_KIND : KIND[e.details?.match_kind] ?? KIND.ioc)
const indicatorOf = (e) => (isAdvisoryMatch(e) ? `MyCERT ${advisoryId(e.details)}` : e.details?.indicator_value)
const deviceOf = (e) => e.asset_hostname || e.asset_ip || 'Unknown device'

export default function MatchesPanel({ showToast }) {
  const panel = useTiPanel()
  const [q, setQ] = useState('')
  const search = useSettled(q.trim())
  const [sev, setSev] = useState('')
  const [kind, setKind] = useState('')
  const [page, setPage] = useState(1)
  const [list, setList] = useState(null)
  const [summary, setSummary] = useState(null)

  useEffect(() => { setPage(1) }, [search, sev, kind])
  useEffect(() => {
    const filters = { ...(sev ? { severity: sev } : {}), ...(kind ? { match_kind: kind } : {}), ...(search ? { q: search } : {}) }
    setList(null)
    Promise.all([
      client.get('/events', { params: { event_type: 'cti_match', status: 'open', sort: 'priority', page, page_size: PAGE, ...filters } }),
      client.get('/cti/matches/summary', { params: filters }),
    ]).then(([l, s]) => { setList(l.data); setSummary(s.data) })
      .catch((err) => { showToast(err?.response?.data?.detail || 'Failed to load matches', 'error'); setList({ items: [], total: 0 }) })
  }, [search, sev, kind, page, panel.version]) // eslint-disable-line react-hooks/exhaustive-deps

  const filtered = !!(search || sev || kind)
  const clear = () => { setQ(''); setSev(''); setKind('') }
  const total = list?.total ?? 0
  const bySev = summary?.by_severity ?? {}
  const byKind = summary?.by_kind ?? {}
  const allCount = SEVERITIES.reduce((n, s) => n + (bySev[s] ?? 0), 0)
  const open = (e) => panel.open({ kind: 'match', alert: e, label: `${deviceOf(e)} ↔ ${indicatorOf(e) ?? ''}` })

  return (
    <div className="space-y-3">
      <FilterBar>
        <SearchBox value={q} onChange={setQ} placeholder="Device or indicator" />
        <FilterChip pressed={!sev} onClick={() => setSev('')} count={allCount}>All</FilterChip>
        {SEVERITIES.filter((s) => bySev[s] || sev === s).map((s) => (
          <FilterChip key={s} pressed={sev === s} onClick={() => setSev(s)} count={bySev[s] ?? 0}>{SEV_LABEL[s]}</FilterChip>
        ))}
        <ChipDivider />
        {Object.entries(KIND).filter(([k]) => byKind[k] || kind === k).map(([k, m]) => (
          <FilterChip key={k} pressed={kind === k} onClick={() => setKind(kind === k ? '' : k)} count={byKind[k] ?? 0} title={m.hint}>{m.label}</FilterChip>
        ))}
        {filtered && <ClearFilters onClick={clear} />}
        <ListTotal><b>{total.toLocaleString()}</b> {total === 1 ? 'match' : 'matches'} on <b>{(summary?.devices ?? 0).toLocaleString()}</b> {summary?.devices === 1 ? 'device' : 'devices'}</ListTotal>
      </FilterBar>

      <div className="glass-card overflow-hidden">
        {!list ? <Spinner className="py-20" /> : list.items.length === 0 ? (
          <EmptyState icon={Crosshair} title="No matches" filtered={filtered} onClear={clear}>
            None of your devices' public IPs, host names, installed software or traffic appear in threat intelligence right now.
            Private addresses (such as 192.168.x.x) are never matched.
          </EmptyState>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="data-table">
                {/* priority first (P1 a possible compromise, P4 watched software), then its deadline and who owns it, as on the Alerts page */}
                <thead><tr><th>Priority</th><th>Device</th><th>Indicator</th><th>How it matched</th><th>Listed by</th><th>Seen / due</th><th>Owner</th></tr></thead>
                <tbody>
                  {list.items.map((e) => (
                    <tr key={e.event_id} tabIndex={0} className="cursor-pointer hover:bg-dark-700/30" onClick={() => open(e)}
                      onKeyDown={(ev) => { if (ev.key === 'Enter') open(e) }}>
                      <td><div className="flex flex-col items-start gap-1"><PriorityTier score={e.priority_score} tier={e.tier} /><SevBadge sev={e.severity} /></div></td>
                      <td className="text-sm text-dark-100">{deviceOf(e)}{e.asset_hostname && e.asset_ip && <div className="font-mono text-[11px] text-dark-500">{e.asset_ip}</div>}</td>
                      <td className="max-w-[16rem] break-all font-mono text-xs text-accent-cyan">{indicatorOf(e)}</td>
                      <td className="text-xs text-dark-300" title={kindOf(e).hint}>{kindOf(e).label}
                        {e.details?.observed && <div className="max-w-[16rem] truncate font-mono text-[11px] text-dark-500">{e.details.observed}</div>}</td>
                      <td className="text-xs text-dark-300">{(e.details?.sources ?? []).join(', ') || '—'}</td>
                      <td className="whitespace-nowrap text-xs text-dark-400">{timeAgo(e.first_seen)}<div className="mt-0.5"><DueLabel e={e} /></div></td>
                      <td className="whitespace-nowrap text-xs">
                        {e.assignee_name ? <span className="text-dark-200">{e.assignee_name}</span>
                          : e.advisory_assignee ? <span className="text-dark-200" title="Assigned on its advisory">{e.advisory_assignee} <span className="text-dark-500">(advisory)</span></span>
                          : <span className="text-amber-400">Unassigned</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <ListPager page={pageWithin(page, PAGE, total)} pageSize={PAGE} total={total} one="match" many="matches" onChange={setPage} />
          </>
        )}
      </div>
      {/* the same alerts as this list (every threat-intel match), not the Alerts page's "Threat intel" quick filter,
          which keeps possible compromises only and leaves watched software and advisory-named programs out */}
      {total > 0 && <Link to="/alerts?type=cti_match" className="inline-block text-sm text-eagle-400 hover:underline">Work them on the Alerts page<ArrowRight aria-hidden="true" className="ml-1 inline h-3.5 w-3.5 align-[-3px]" /></Link>}
    </div>
  )
}

// An R12 match: the MyCERT advisory, its own affected line and each installed copy against its fix
// (details from workers/src/lib/advisoryProducts.ts r12Details). Shown instead of the indicator lookup,
// which would answer "not in threat intelligence" for the "<advisory>:<product>" key.
function AdvisoryMatch({ d }) {
  const title = (d.ti_event_titles ?? [])[0] ?? `MyCERT ${advisoryId(d)}`
  const line = advisoryLineText(d.advisory_line)
  const url = typeof d.advisory_url === 'string' && d.advisory_url.startsWith('https://www.mycert.org.my/') ? d.advisory_url : null
  const copies = Array.isArray(d.installed) && d.installed.length ? d.installed
    : [{ name: d.installed_name, version: d.installed_version, fixed_version: d.fixed_version, last_affected_version: d.last_affected_version }]
  return (
    <section>
      <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-dark-400">The advisory</h3>
      <div className="space-y-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
        <p className="font-semibold text-dark-100">
          {url ? <a href={url} target="_blank" rel="noreferrer" className="hover:underline">{title} <ExternalLink className="inline h-3.5 w-3.5 align-[-2px]" /></a> : title}
        </p>
        {line.text && (line.row
          ? <p className="text-xs text-dark-300">Affected, from the advisory&apos;s table: <span className="text-dark-100">{line.text}</span></p>
          : <p className="text-xs text-dark-300">Affected, in the advisory&apos;s words: <span className="text-dark-100">“{line.text}”</span></p>)}
        <ul className="space-y-1 text-xs text-dark-200">
          {copies.map((c, i) => (
            <li key={`${c.name}-${c.version}-${i}`}>
              <span className="font-mono">{c.name} {c.version}</span> installed · {c.fixed_version ? <>fixed in <span className="font-mono">{c.fixed_version}</span></> : <>affected up to <span className="font-mono">{c.last_affected_version}</span></>}
            </li>
          ))}
        </ul>
        <p className="text-xs text-dark-300">{d.exploited ? 'MyCERT says the flaw is being exploited: update now.' : 'An out-of-date program to update, not a sign of compromise.'}</p>
      </div>
    </section>
  )
}

// A match's view in the Threat Intelligence panel: how it matched, who lists it, what the indicator is.
export function MatchView({ view, setHead }) {
  const e = view.alert
  const d = e.details ?? {}
  useEffect(() => {
    setHead({
      title: <>{deviceOf(e)} <span className="text-dark-500">↔</span> <span className="break-all font-mono">{indicatorOf(e)}</span></>,
      subtitle: `Threat-intel match · ${kindOf(e).label}`,
      footer: (
        <div className="flex flex-wrap gap-2">
          <Link to={`/alerts?event=${e.event_id}`} className="btn-primary inline-flex items-center gap-1.5 text-sm">Open the alert <ExternalLink className="h-3.5 w-3.5" /></Link>
          <Link to={`/inventory/${e.asset_id}`} className="btn-secondary text-sm">Open the device</Link>
        </div>
      ),
    })
  }, [e, setHead])
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2"><SevBadge sev={e.severity} /><span className="text-xs text-dark-400">{e.status === 'in_progress' ? 'In progress' : 'Open'}</span></div>
      <dl className="grid grid-cols-[9rem_1fr] gap-x-3 gap-y-1.5 text-sm">
        <dt className="text-dark-400">How it matched</dt><dd className="text-dark-100">{kindOf(e).label}<span className="block text-xs text-dark-400">{kindOf(e).hint}</span></dd>
        {d.observed && <><dt className="text-dark-400">Seen as</dt><dd className="break-all font-mono text-xs text-dark-200">{d.observed}</dd></>}
        <dt className="text-dark-400">Listed by</dt><dd className="text-dark-100">{(d.sources ?? []).join(', ') || '—'}</dd>
        <dt className="text-dark-400">Device</dt><dd className="text-dark-100">{deviceOf(e)}{e.asset_ip && e.asset_hostname ? <span className="ml-1.5 font-mono text-xs text-dark-500">{e.asset_ip}</span> : null}</dd>
        <dt className="text-dark-400">Since</dt><dd className="text-dark-100">{timeAgo(e.first_seen)}</dd>
      </dl>
      {isAdvisoryMatch(e) ? <AdvisoryMatch d={d} /> : d.indicator_value && (
        <section>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-dark-400">What the indicator is</h3>
          <IndicatorBody value={d.indicator_value} />
        </section>
      )}
    </div>
  )
}
