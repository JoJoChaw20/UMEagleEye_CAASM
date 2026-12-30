import { Link } from 'react-router-dom'
import { ArrowDownRight, ArrowUpRight, Minus } from 'lucide-react'
import { Area, AreaChart, CartesianGrid, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import PostureGauge, { postureBand } from '../ui/PostureGauge'
import Sparkline from '../ui/Sparkline'
import { CHART_TOOLTIP_STYLE } from '../common/alertMeta'
import { dashboardHref, historicalScoreChange } from './dashboardUtils'

const number = (value) => value == null ? '—' : Number(value).toLocaleString()

// History points sorted oldest → newest, and the index of the last point at least
// 7 days old (the comparison the deltas use), for the sparkline guide.
function useSeries(history) {
  const points = [...history]
    .filter((p) => p.timestamp)
    .sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp))
  const cutoff = Date.now() - 7 * 86400000
  let weekAgo = -1
  points.forEach((p, i) => { if (new Date(p.timestamp).getTime() <= cutoff) weekAgo = i })
  return { points, weekAgo: weekAgo >= 0 ? weekAgo : null }
}

function Delta({ value, suffix = 'vs 7 days ago', goodWhenUp = true }) {
  if (value == null) return <span className="text-xs text-dark-500">No 7-day comparison yet</span>
  const good = value === 0 || goodWhenUp == null ? null : (value > 0) === goodWhenUp
  const Icon = value > 0 ? ArrowUpRight : value < 0 ? ArrowDownRight : Minus
  const tone = good == null ? 'text-dark-400' : good ? 'text-emerald-400' : 'text-red-400'
  return (
    <span className={`inline-flex items-center gap-1 text-xs font-medium ${tone}`}>
      <Icon className="h-3.5 w-3.5" />{value > 0 ? '+' : ''}{value} <span className="font-normal text-dark-400">{suffix}</span>
    </span>
  )
}

// Without onClick (the user may not open that page) the tile is not a link.
function Tile({ label, value, tone = 'neutral', detail, onClick, foot }) {
  const valueTone = tone === 'critical' ? 'text-red-400' : tone === 'warning' ? 'text-amber-400' : 'text-dark-50'
  const body = <>
    <span className="flex items-center justify-between gap-3">
      <span className="flex items-center gap-2.5"><span aria-hidden="true" className="trace-node transition-colors group-hover:bg-eagle-400" /><span className="text-sm font-medium text-dark-200">{label}</span></span>
      {onClick && <ArrowUpRight className="h-4 w-4 text-dark-600 transition-colors group-hover:text-eagle-400" />}
    </span>
    <span className={`mt-3 font-display text-[32px] font-semibold leading-none tabular-nums ${valueTone}`}>{value}</span>
    <span className="mt-2 min-h-[2.5em] text-xs leading-relaxed text-dark-400">{detail}</span>
    <span className="mt-auto pt-3">{foot}</span>
  </>
  const box = 'group flex min-w-0 flex-col rounded-xl border border-dark-700/80 bg-dark-800 p-5 text-left shadow-panel'
  return onClick
    ? <button type="button" onClick={onClick} className={`${box} transition-[border-color,transform] duration-200 ease-out hover:-translate-y-px hover:border-eagle-500/50`}>{body}</button>
    : <div className={box}>{body}</div>
}

function Meter({ parts, label }) {
  const total = parts.reduce((sum, p) => sum + p.value, 0)
  return (
    <span className="block" role="img" aria-label={label}>
      <span className="flex h-1.5 overflow-hidden rounded-full bg-dark-700/70">
        {total > 0 && parts.map((p) => p.value > 0 && (
          <span key={p.key} className={`${p.className} transition-[width] duration-700 ease-out`} style={{ width: `${(p.value / total) * 100}%` }} />
        ))}
      </span>
      <span className="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-dark-400">
        {parts.map((p) => (
          <span key={p.key} className="inline-flex items-center gap-1.5"><span className={`h-1.5 w-1.5 rounded-full ${p.className}`} />{p.label} {number(p.value)}</span>
        ))}
      </span>
    </span>
  )
}

// The posture score per day (GET /posture/history), with a guide at the 7-day comparison point.
function PostureTrendChart({ points, weekAgo, color }) {
  const data = points.map((p) => ({
    date: new Date(p.timestamp).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
    score: Number(p.overall_score),
  }))
  if (data.length < 2) return <div className="flex h-[150px] items-center justify-center text-xs text-dark-400">Not enough history to show a trend yet.</div>
  return (
    <div role="img" aria-label="Posture score over the last 30 days">
      <ResponsiveContainer width="100%" height={150}>
        <AreaChart data={data} margin={{ top: 6, right: 6, left: -22, bottom: 0 }}>
          <defs><linearGradient id="postureTrendFill" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor={color} stopOpacity={0.25} /><stop offset="95%" stopColor={color} stopOpacity={0} /></linearGradient></defs>
          <CartesianGrid vertical={false} stroke="rgb(var(--dark-700))" strokeDasharray="2 4" />
          <XAxis dataKey="date" minTickGap={28} tick={{ fill: 'rgb(var(--dark-400))', fontSize: 10 }} axisLine={false} tickLine={false} />
          <YAxis domain={[0, 100]} ticks={[0, 50, 100]} tick={{ fill: 'rgb(var(--dark-400))', fontSize: 10 }} axisLine={false} tickLine={false} />
          {weekAgo != null && <ReferenceLine x={data[weekAgo]?.date} stroke="rgb(var(--dark-500))" strokeDasharray="3 3" />}
          <Tooltip contentStyle={CHART_TOOLTIP_STYLE} formatter={(value) => [`${value}/100`, 'Posture score']} />
          <Area type="monotone" dataKey="score" stroke={color} fill="url(#postureTrendFill)" strokeWidth={2} dot={false}
            activeDot={{ r: 4, fill: 'rgb(var(--dark-800))', stroke: color, strokeWidth: 2 }} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

// Assets: the Inventory's My Assets and Discovered tabs (in service), and what connected tools list
// that UMEagleEye has not seen (Listed only, GET /sources/summary). Each row opens its tab.
function AssetsTile({ overview, sources, loading, assetDelta, tenantId, onAssets }) {
  const ph = loading ? '…' : '—'
  const mine = overview?.my_assets
  const discovered = overview?.discovered_assets
  const tools = Number(sources?.integrations ?? 0) > 0
  const rows = [
    { key: 'mine', label: 'My Assets', hint: 'Managed and tracked', value: mine, dot: 'bg-eagle-500' },
    { key: 'discovered', label: 'Discovered', hint: 'Found by scans, not yet added', value: discovered, dot: 'bg-series-5' },
    { key: 'listed', label: 'Listed only', hint: tools ? 'In connected tools, not seen yet' : sources ? 'No tool or spreadsheet connected' : loading ? '' : 'Unavailable', value: tools ? sources?.listed_only?.total : null, dot: tools ? 'bg-series-6' : 'bg-dark-500', off: !tools },
  ]
  const total = Number(mine ?? 0) + Number(discovered ?? 0)
  return (
    <div className="flex min-w-0 flex-col rounded-xl border border-dark-700/80 bg-dark-800 p-5 shadow-panel">
      <button type="button" onClick={onAssets ?? undefined} disabled={!onAssets} className="group flex flex-col text-left disabled:cursor-default">
        <span className="flex items-center justify-between gap-3">
          <span className="flex items-center gap-2.5"><span aria-hidden="true" className="trace-node transition-colors group-hover:bg-eagle-400" /><span className="text-sm font-medium text-dark-200">Assets</span></span>
          {onAssets && <ArrowUpRight className="h-4 w-4 text-dark-600 transition-colors group-hover:text-eagle-400" />}
        </span>
        <span className="mt-3 font-display text-[32px] font-semibold leading-none tabular-nums text-dark-50">{overview ? number(overview.known_assets) : ph}</span>
        <span className="mt-2 flex flex-wrap items-center gap-x-2 text-xs leading-relaxed text-dark-400">
          {overview ? <>{number(overview.new_assets_7d)} discovered in the last 7 days<span aria-hidden="true" className="text-dark-600">·</span><Delta value={assetDelta} goodWhenUp={null} suffix="in 7 days" /></> : 'Inventory unavailable'}
        </span>
      </button>
      {overview && total > 0 && (
        <span className="mt-3 flex h-1.5 overflow-hidden rounded-full bg-dark-700/70" role="img" aria-label={`${mine} in My Assets, ${discovered} discovered`}>
          <span className="bg-eagle-500 transition-[width] duration-700 ease-out" style={{ width: `${(Number(mine) / total) * 100}%` }} />
          <span className="bg-series-5 transition-[width] duration-700 ease-out" style={{ width: `${(Number(discovered) / total) * 100}%` }} />
        </span>
      )}
      <div className="-mx-2 mt-auto pt-2">
        {rows.map((r) => {
          const body = <>
            <span className="flex min-w-0 items-center gap-2"><span className={`h-2 w-2 flex-shrink-0 rounded-sm ${r.dot}`} /><span className="min-w-0"><span className="block text-xs font-medium text-dark-200 group-hover:text-eagle-400">{r.label}</span><span className="block truncate text-[11px] text-dark-500">{r.hint}</span></span></span>
            <span className="font-display text-base font-semibold tabular-nums text-dark-100">{r.off ? '—' : r.value == null ? ph : number(r.value)}</span>
          </>
          return r.off || !onAssets
            ? <div key={r.key} className="flex items-center justify-between gap-3 px-2 py-1.5">{body}</div>
            : <Link key={r.key} to={dashboardHref('/inventory', { scope: r.key }, tenantId)} className="group flex items-center justify-between gap-3 rounded-md px-2 py-1.5 transition-colors hover:bg-eagle-500/[0.05]">{body}</Link>
        })}
      </div>
    </div>
  )
}

export default function SecurityOverview({ summary, posture, history, sources, loading, tenantId, onAssets, onAlerts, onAgents }) {
  const overview = summary?.overview
  const collection = summary?.collection
  const surface = summary?.attack_surface
  const score = posture?.overall_score
  const delta = historicalScoreChange(history)
  const { points, weekAgo } = useSeries(history)
  const band = postureBand(loading ? null : score)

  const weekAgoAssets = weekAgo != null ? points[weekAgo]?.total_assets : null
  const assetDelta = overview?.known_assets != null && weekAgoAssets != null ? overview.known_assets - Number(weekAgoAssets) : null
  const online = Number(collection?.agents_online ?? 0)
  const degraded = Number(collection?.agents_degraded ?? 0)
  const offline = Number(collection?.agents_offline ?? 0)
  const down = offline + degraded
  const exposed = Number(overview?.high_risk_exposure_assets ?? 0)
  const facing = Number(surface?.internet_facing_total ?? 0)
  const ph = loading ? '…' : '—'

  return (
    <section aria-labelledby="overview-title" className="grid grid-cols-1 gap-4 xl:grid-cols-12">
      <h2 id="overview-title" className="sr-only">Organization security overview</h2>

      {/* Posture dial */}
      <div className="flex flex-col rounded-xl border border-dark-700/80 bg-dark-800 p-5 shadow-panel xl:col-span-4">
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2.5"><span aria-hidden="true" className="trace-node" /><h3 className="text-base font-semibold text-dark-50">Security posture</h3></div>
            <p className="mt-1 pl-[17.5px] text-xs text-dark-400">Scored live from open findings</p>
          </div>
          <span className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold ${band.chip} ${band.text}`}>{band.label}</span>
        </div>

        <div className="mt-4 flex flex-1 flex-col items-center justify-center">
          <PostureGauge score={score} loading={loading} />
          <div className="mt-2"><Delta value={delta?.delta ?? null} /></div>
        </div>

        <div className="mt-4 border-t border-dark-700/70 pt-3">
          <div className="mb-1.5 flex items-center justify-between text-[11px] text-dark-400">
            <span>Trend, last 30 days{delta ? <span className="text-dark-500"> · previous {delta.previous}</span> : null}</span>
            {weekAgo != null && <span className="inline-flex items-center gap-1.5"><span className="inline-block h-3 border-l border-dashed border-dark-500" />7 days ago</span>}
          </div>
          {loading ? <div className="h-[150px] animate-pulse rounded-lg bg-dark-700/35" />
            : <PostureTrendChart points={points} weekAgo={weekAgo} color={band.color} />}
          <div className="mt-3 flex items-center justify-between gap-2 text-xs">
            <span className="text-dark-400">
              Open critical <span className="font-semibold tabular-nums text-dark-100">{number(posture?.open_critical_events)}</span>
              <span aria-hidden="true" className="mx-1.5 text-dark-600">·</span>
              high <span className="font-semibold tabular-nums text-dark-100">{number(posture?.open_high_events)}</span>
            </span>
          </div>
          <p className="mt-2 text-[11px] leading-relaxed text-dark-500">History is rebuilt from asset creation dates and the findings open at each day's end; no points are invented.</p>
        </div>
      </div>

      {/* KPI tiles */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:col-span-8">
        <AssetsTile overview={overview} sources={sources} loading={loading} assetDelta={assetDelta} tenantId={tenantId} onAssets={onAssets} />

        <Tile label="Urgent issues" value={overview ? number(overview.urgent_issues) : ph} onClick={onAlerts}
          tone={overview?.urgent_issues > 0 ? 'critical' : 'neutral'}
          detail={overview ? `${number(overview.urgent_issues_new_7d)} new in 7 days · priority score 100 or more` : 'Priority data unavailable'}
          foot={<span className="block">
            <span className="mb-1 block text-[11px] text-dark-400">Open critical findings, 30 days</span>
            <Sparkline values={points.map((p) => p.open_critical_events)} height={28} markIndex={weekAgo} color="rgb(var(--sev-critical))" label="Open critical findings over the last 30 days" />
          </span>} />

        <Tile label="High-risk exposures" value={overview ? number(overview.high_risk_exposure_assets) : ph} onClick={onAlerts}
          tone={exposed > 0 ? 'warning' : 'neutral'}
          detail="Internet-facing assets with open critical or high findings"
          foot={<Meter label={`${exposed} of ${facing} internet-facing assets have high-risk findings`} parts={[
            { key: 'risk', label: 'High-risk', value: exposed, className: 'bg-amber-400' },
            { key: 'rest', label: 'Other internet-facing', value: Math.max(0, facing - exposed), className: 'bg-dark-500' },
          ]} />} />

        <Tile label="Agent health" onClick={onAgents}
          value={collection ? <span className="inline-flex items-center gap-3">{number(online)}<span className="text-xl text-dark-500">/ {number(collection.agents_total)}</span>{online > 0 && <span className="live-dot bg-accent-cyan" />}</span> : ph}
          tone={down > 0 ? 'warning' : 'neutral'}
          detail={!collection ? 'Agent status unavailable' : Number(collection.agents_total ?? 0) === 0 ? 'No agents registered yet. Add one on the Agents page.' : down > 0 ? `${number(down)} offline or reporting late` : 'Every registered agent is reporting'}
          foot={collection && <Meter label={`${online} online, ${degraded} late, ${offline} offline`} parts={[
            { key: 'on', label: 'Online', value: online, className: 'bg-accent-cyan' },
            { key: 'late', label: 'Late', value: degraded, className: 'bg-amber-400' },
            { key: 'off', label: 'Offline', value: offline, className: 'bg-red-400' },
          ]} />} />
      </div>
    </section>
  )
}
