import { useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertTriangle, ArrowDownRight, ArrowRight, ArrowUpRight, ChevronDown, Cpu, HelpCircle, Minus, Monitor, Router, Server, Smartphone } from 'lucide-react'
import PostureGauge, { postureBand } from '../ui/PostureGauge'
import Sparkline from '../ui/Sparkline'
import { dashboardHref, historicalScoreChange } from './dashboardUtils'
import { FINDING_META, findingHref } from '../assets/findingsMeta'
import { EVENT_TYPE_LABELS } from '../common/alertMeta'

const number = (value) => value == null ? '—' : Number(value).toLocaleString()

// Device types (GET /dashboard/summary attack_surface.device_mix): one clearly different hue each (the
// series palette's first three are all blues), and apart from the blue, amber and magenta of the asset scopes above
const TYPE_META = {
  workstation: { label: 'Workstations', hint: 'PCs and laptops', color: 'bg-emerald-500', text: 'text-emerald-400', tint: 'bg-emerald-500/10', icon: Monitor },
  server: { label: 'Servers', hint: 'Hosting services', color: 'bg-violet-500', text: 'text-violet-400', tint: 'bg-violet-500/10', icon: Server },
  network: { label: 'Network', hint: 'Routers, switches, access points', color: 'bg-orange-500', text: 'text-orange-400', tint: 'bg-orange-500/10', icon: Router },
  iot: { label: 'IoT', hint: 'Cameras, printers, smart devices', color: 'bg-cyan-400', text: 'text-cyan-400', tint: 'bg-cyan-400/10', icon: Cpu },
  mobile: { label: 'Mobile', hint: 'Phones and tablets', color: 'bg-pink-500', text: 'text-pink-400', tint: 'bg-pink-500/10', icon: Smartphone },
  unknown: { label: 'No type yet', hint: 'Not identified', color: 'bg-dark-500', text: 'text-dark-400', tint: 'bg-dark-500/10', icon: HelpCircle },
}
const TYPE_ORDER = ['workstation', 'server', 'network', 'iot', 'mobile', 'unknown']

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

// A link when the user may open the page, plain otherwise.
function Go({ to, className, title, children }) {
  return to ? <Link to={to} className={className} title={title}>{children}</Link> : <div className={className} title={title}>{children}</div>
}

// ── Needs attention now: the five figures that ask for action today ──
// The card shows a plain title, the figure and one short line; a click on the card shows the full
// sentence (what it counts, why it matters), and the arrow opens the list the figure counts.
// a figure inside a card's short line, in the card's tone
function Em({ n, tone }) {
  const cls = Number(n) > 0 ? (tone === 'critical' ? 'text-red-400' : 'text-amber-400') : 'text-dark-100'
  return <b className={`font-bold tabular-nums ${cls}`}>{number(n)}</b>
}

function Attention({ title, value, short, full, tone, to, ph }) {
  const [open, setOpen] = useState(false)
  const hot = Number(value ?? 0) > 0
  const valueTone = !hot ? 'text-dark-100' : tone === 'critical' ? 'text-red-400' : tone === 'warning' ? 'text-amber-400' : 'text-dark-50'
  return (
    <div className={`relative flex min-w-0 flex-col rounded-xl border bg-dark-800 shadow-panel transition-colors ${open ? 'z-20' : ''} ${hot && tone === 'critical' ? 'border-red-500/30' : 'border-dark-700/80'}`}
      onKeyDown={(e) => { if (e.key === 'Escape') setOpen(false) }}>
      <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open}
        className="flex flex-1 flex-col rounded-xl px-4 py-3.5 pr-11 text-left hover:bg-dark-900/40">
        <span className="text-lg font-semibold text-dark-50">{title}</span>
        <span className={`mt-1.5 font-display text-[32px] font-semibold leading-none tabular-nums ${valueTone}`}>{value == null ? ph : number(value)}</span>
        {/* the situation at first sight: bold and strong, the figure in it highlighted */}
        <span className="mt-2 text-[13px] font-semibold leading-snug text-dark-200">{short}</span>
        <span className="mt-auto inline-flex items-center gap-1 pt-2 text-[11px] font-medium text-eagle-400">
          {open ? 'Hide details' : 'What this means'}<ChevronDown className={`h-3 w-3 transition-transform ${open ? 'rotate-180' : ''}`} />
        </span>
      </button>
      {/* the full sentence opens over the cards below, so every card keeps the same size */}
      {open && <div role="note" className="absolute inset-x-0 top-full mt-1.5 rounded-xl border border-dark-600 bg-dark-800 p-3.5 text-[13px] leading-relaxed text-dark-200 shadow-lg">{full}</div>}
      {to && <Link to={to} aria-label={`Open the list: ${title}`} title="Open the list"
        className="absolute right-2.5 top-2.5 rounded-md p-1.5 text-dark-500 transition-colors hover:bg-eagle-500/10 hover:text-eagle-400">
        <ArrowUpRight className="h-4 w-4" />
      </Link>}
    </div>
  )
}

function NeedsAttention({ summary, findings, loading, tenantId, canAlerts, canAssets, monitoring }) {
  const o = summary?.overview
  const ft = summary?.fix_time
  const ph = loading ? '…' : '—'
  const fixes = ft?.overdue_fixes?.count
  // overdue change reviews other than new devices: those are the Unreviewed devices card, counted once
  const reviews = ft?.overdue && ft?.overdue_fixes ? ft.overdue.count - ft.overdue_fixes.count - (ft.new_device_reviews?.overdue ?? 0) : null
  const facing = summary?.attack_surface?.internet_facing_total
  return (
    <section aria-labelledby="attention-title">
      <h2 id="attention-title" className="mb-2.5 text-sm font-semibold uppercase tracking-[0.06em] text-dark-300">Needs attention now</h2>
      {/* the figures come from agents and scans: when monitoring is interrupted, say so where they are read */}
      {monitoring?.degraded && (
        <p role="status" className="mb-3 flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/[0.07] px-3 py-2 text-sm text-amber-300">
          <AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0" />
          <span><b className="font-semibold">Figures may be out of date for some devices.</b> Monitoring is interrupted: {monitoring.reasons.join('; ')}.</span>
        </p>
      )}
      <div className="grid auto-rows-fr grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
        <Attention title="Critical threats" value={o?.urgent_issues} tone="critical" ph={ph}
          short={o ? <><Em n={o.urgent_issues_new_7d} tone="critical" /> new this week</> : 'Unavailable'}
          full="Devices that may already be compromised (threat intelligence matched them, for example to a known malicious address or file) or that have a flaw attackers are actively using (on the CISA KEV list). Handle these first: by default, investigate within 24 hours and fix exploited flaws within 7 days if internet-facing, 14 days otherwise."
          to={canAlerts ? dashboardHref('/alerts', { tier_max: '2' }, tenantId) : null} />
        <Attention title="Exposed to the internet" value={o?.high_risk_exposure_assets} tone="warning" ph={ph}
          short={facing != null ? <>devices with a serious issue, of <Em n={facing} tone="warning" /> reachable from the internet</> : 'Unavailable'}
          full="Devices reachable from the internet that still have a critical or high security issue open. Anyone online can try to attack them, so they come before internal devices with the same issue. The arrow opens their issues; one device can have several."
          to={canAlerts ? dashboardHref('/alerts', { view: 'exposed' }, tenantId) : null} />
        <Attention title="Overdue security fixes" value={fixes} tone="critical" ph={ph}
          short={reviews != null ? <>past their deadline, plus <Em n={reviews} tone="warning" /> other overdue change reviews</> : 'Unavailable'}
          full={`Security issues not fixed within your agreed deadline (Alerts › SLA policy): possible compromises, exploited flaws, vulnerable software and exposures. Overdue change reviews (configuration changes, opened ports) are counted apart${reviews != null ? `: ${number(reviews)}` : ''}; new devices waiting for review are in Unreviewed devices, not counted twice.`}
          to={canAlerts ? dashboardHref('/alerts', { view: 'overdue-fix' }, tenantId) : null} />
        <Attention title="Unreviewed devices" value={o?.discovered_assets} tone="warning" ph={ph}
          short={o ? <>waiting for review, <Em n={o.new_assets_7d} tone="warning" /> found this week</> : 'Unavailable'}
          full="Devices that scans or network listening found but nobody has confirmed yet. Add the ones your organisation owns to My Assets so they are monitored and get an owner; the rest may be guests, personal devices or something that should not be there. Each starts with a review alert, which closes when the device is added, given an owner or gets an agent, or by itself after 14 days unseen; the device stays here until someone confirms it, and it is counted here only."
          to={canAssets ? dashboardHref('/inventory', { scope: 'discovered' }, tenantId) : null} />
        <Attention title="Retired devices still online" value={findings?.counts?.retired_active} tone="critical" ph={canAssets ? ph : '—'}
          short="marked retired but seen on the network in the last 7 days"
          full="Devices marked retired, lost or disposed (here or in a connected register) that were still seen on the network in the last 7 days. Either the record is wrong, or a device that should be gone is in use: check who has it."
          to={canAssets ? findingHref('retired_active', tenantId) : null} />
      </div>
    </section>
  )
}

// ── Asset estate: what we have, what is waiting, and where the inventory is incomplete ──
function Bar({ parts, label }) {
  const total = parts.reduce((s, p) => s + Number(p.value ?? 0), 0)
  return (
    <span className="flex h-2 overflow-hidden rounded-full bg-dark-700/60" role="img" aria-label={label}>
      {total > 0 && parts.map((p) => Number(p.value) > 0 && (
        <span key={p.key} className={`${p.color} transition-[width] duration-700 ease-out`} style={{ width: `${(Number(p.value) / total) * 100}%` }} title={`${p.label}: ${number(p.value)}`} />
      ))}
    </span>
  )
}

function AssetEstate({ summary, sources, findings, loading, tenantId, canAssets }) {
  const o = summary?.overview
  const mix = summary?.attack_surface?.device_mix
  const known = Number(o?.known_assets ?? 0)
  const mine = o?.my_assets
  const tools = Number(sources?.integrations ?? 0) > 0
  const ph = loading ? '…' : '—'
  const inv = (params) => canAssets ? dashboardHref('/inventory', params, tenantId) : null
  const scopes = [
    { key: 'mine', label: 'My Assets', hint: 'Managed and tracked', value: mine, color: 'bg-eagle-500', tone: 'text-dark-50' },
    { key: 'discovered', label: 'Discovered', hint: 'Found by scans, to review', value: o?.discovered_assets, color: 'bg-series-5', tone: Number(o?.discovered_assets) > 0 ? 'text-amber-400' : 'text-dark-50' },
    { key: 'listed', label: 'Listed only', hint: tools ? 'In connected tools, not seen yet' : sources ? 'No tool or spreadsheet connected' : 'Unavailable', value: tools ? sources?.listed_only?.total : null, color: tools ? 'bg-series-6' : 'bg-dark-500', tone: 'text-dark-50', off: !tools },
  ]
  // the known types by size, "no type yet" last
  const types = Object.entries(mix ?? {}).filter(([, n]) => Number(n) > 0)
    .sort((a, b) => (a[0] === 'unknown') - (b[0] === 'unknown') || b[1] - a[1])
  const unknown = Number(mix?.unknown ?? 0)
  const unknownPct = known ? Math.round((unknown / known) * 100) : 0
  const gaps = ['not_seen', 'no_owner', 'no_agent', ...(findings?.register_connected ? ['not_in_register'] : [])]
    .map((k) => ({ k, n: findings?.counts?.[k] }))
  const confirmed = findings?.confirmed

  return (
    <div className="flex flex-col rounded-xl border border-dark-700/80 bg-dark-800 p-5 shadow-panel xl:col-span-8">
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5"><span aria-hidden="true" className="trace-node" /><h3 className="text-lg font-semibold text-dark-50">Asset estate</h3></div>
          <p className="mt-1 pl-[17.5px] text-sm text-dark-400">
            {o ? <>{number(known)} devices in service{mine != null && known ? ` · ${Math.round((Number(mine) / known) * 100)}% in My Assets` : ''}</> : 'Inventory unavailable'}
          </p>
        </div>
        {canAssets && <Link to={dashboardHref('/inventory', { scope: 'any' }, tenantId)} className="inline-flex items-center gap-1 text-xs font-medium text-eagle-400 hover:text-eagle-300">Open inventory <ArrowRight className="h-3.5 w-3.5" /></Link>}
      </div>

      {/* membership: managed, waiting for review, listed elsewhere */}
      <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-3">
        {scopes.map((s) => (
          <Go key={s.key} to={s.off ? null : inv({ scope: s.key })}
            className={`rounded-lg border border-dark-700/60 px-3 py-2.5 ${s.off || !canAssets ? '' : 'transition-colors hover:border-dark-600 hover:bg-dark-900'}`}>
            <span className="flex items-center gap-2 text-sm font-semibold text-dark-200"><span className={`h-2.5 w-2.5 rounded-sm ${s.color}`} />{s.label}</span>
            <span className={`mt-1 block font-display text-2xl font-semibold tabular-nums ${s.tone}`}>{s.off ? '—' : s.value == null ? ph : number(s.value)}</span>
            <span className="block truncate text-xs text-dark-400">{s.hint}</span>
          </Go>
        ))}
      </div>
      {o && known > 0 && <div className="mt-2"><Bar label={`${number(mine)} in My Assets, ${number(o.discovered_assets)} discovered`}
        parts={[{ key: 'm', label: 'My Assets', value: mine, color: 'bg-eagle-500' }, { key: 'd', label: 'Discovered', value: o.discovered_assets, color: 'bg-series-5' }]} /></div>}

      {/* what the devices are; a large "no type yet" share means identification needs work */}
      <div className="mt-5">
        <div className="mb-1.5 flex flex-wrap items-baseline justify-between gap-2">
          <span className="text-xs font-medium text-dark-300">Device types</span>
          {unknownPct >= 25 && <Go to={inv({ device_type: 'unknown' })} className="text-xs text-amber-400 hover:underline">{number(unknown)} devices ({unknownPct}%) have no type yet: identify them</Go>}
        </div>
        {!mix ? <p className="text-xs text-dark-400">{loading ? 'Loading…' : 'Device types unavailable.'}</p>
          : known === 0 ? <p className="text-xs text-dark-400">No devices yet: run a discovery scan from an agent, or add assets in the Inventory.</p> : <>
            <Bar label="Devices by type" parts={types.map(([t, n]) => ({ key: t, label: TYPE_META[t]?.label ?? t, value: n, color: TYPE_META[t]?.color ?? 'bg-dark-400' }))} />
            {/* one tile per type, with its icon, count and share; a click opens those devices */}
            <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-3 2xl:grid-cols-6">
              {TYPE_ORDER.map((t) => {
                const m = TYPE_META[t]
                const n = Number(mix?.[t] ?? 0)
                const pct = known ? Math.round((n / known) * 100) : 0
                const Icon = m.icon
                return (
                  <Go key={t} to={n > 0 ? inv({ device_type: t }) : null} title={m.hint}
                    className={`group flex flex-col rounded-lg border border-dark-700/60 px-3 py-2.5 ${n > 0 && canAssets ? 'transition-colors hover:border-dark-600 hover:bg-dark-900' : ''} ${n > 0 ? '' : 'opacity-50'}`}>
                    <span className="flex items-center gap-2">
                      <span className={`flex h-8 w-8 flex-shrink-0 items-center justify-center rounded-md ${m.tint}`}><Icon className={`h-4 w-4 ${m.text}`} aria-hidden="true" /></span>
                      <span className="min-w-0">
                        <span className="block truncate text-sm font-semibold text-dark-200">{m.label}</span>
                        <span className="block truncate text-xs text-dark-400">{m.hint}</span>
                      </span>
                    </span>
                    <span className="mt-2 flex items-baseline justify-between gap-2">
                      <span className="font-display text-xl font-semibold tabular-nums text-dark-50">{number(n)}</span>
                      <span className="text-xs font-medium tabular-nums text-dark-300">{pct}%</span>
                    </span>
                    <span className="mt-1.5 flex h-1 overflow-hidden rounded-full bg-dark-700/60" aria-hidden="true">
                      <span className={`${m.color} transition-[width] duration-700 ease-out`} style={{ width: `${pct}%` }} />
                    </span>
                  </Go>
                )
              })}
            </div>
          </>}
      </div>

      {/* where the inventory is incomplete (GET /assets/findings, the Inventory's definitions) */}
      {canAssets && <div className="mt-5 border-t border-dark-700/60 pt-3">
        <div className="flex flex-wrap items-center gap-2">
          {gaps.map(({ k, n }) => (
            <Link key={k} to={findingHref(k, tenantId)} title={FINDING_META[k]?.definition}
              className="inline-flex items-center gap-1.5 rounded-md border border-dark-700/70 px-2.5 py-1 text-xs text-dark-300 transition-colors hover:border-eagle-500/50 hover:text-eagle-400">
              {FINDING_META[k]?.label ?? k}<span className={`font-semibold tabular-nums ${Number(n) > 0 ? 'text-amber-400' : 'text-dark-100'}`}>{findings ? number(n) : ph}</span>
            </Link>
          ))}
          {confirmed?.total > 0 && <span className="ml-auto text-xs text-dark-400" title="My Assets seen by two or more sources (agent, scan, listening, connected tool)">
            Confirmed by 2+ sources <span className="font-semibold tabular-nums text-dark-100">{confirmed.percent ?? 0}%</span> of My Assets
          </span>}
        </div>
      </div>}
    </div>
  )
}

// ── Why the score is what it is (GET /posture/current, version 2: docs/plans/2026-12-30-posture-score-v2.md) ──
// Three parts, each 0-100, and their weights: how much risk is open per device, how much of it is inside its fix
// target, and how much of the estate is watched. Act now sits beside the score, never inside it.
const pct = (n, d) => (d > 0 ? Math.round((100 * n) / d) : 0)
// the gauge's bands (ui/PostureGauge postureBand): 80 Good, 50 Needs attention, below At risk
const partTone = (v) => (v == null ? 'text-dark-400' : v >= 80 ? 'text-emerald-400' : v >= 50 ? 'text-amber-400' : 'text-red-400')
const partBar = (v) => (v == null ? 'bg-dark-600' : v >= 80 ? 'bg-emerald-500' : v >= 50 ? 'bg-amber-500' : 'bg-red-500')

function scoreParts(p) {
  const cp = p.coverage_parts ?? {}
  const mostly = (p.top_types ?? []).filter((t) => t.share > 0).slice(0, 2)
    .map((t) => `${EVENT_TYPE_LABELS[t.event_type] ?? t.event_type} ${t.share}%`).join(', ')
  const late = p.parts?.on_time == null ? null : 100 - p.parts.on_time
  return [
    {
      key: 'exposure', title: 'Open risk', weight: p.weights?.exposure ?? 0.5, value: p.parts?.exposure,
      points: [
        `${number(p.risk_per_100_devices)} risk points per 100 devices`,
        mostly && `Mostly ${mostly}`,
      ].filter(Boolean),
    },
    {
      key: 'on_time', title: 'Within deadline', weight: p.weights?.on_time ?? 0.25, value: p.parts?.on_time,
      points: [late > 0 ? `${late}% of the risk is past its fix target` : 'Nothing past its fix target'],
    },
    {
      key: 'coverage', title: 'Estate watched', weight: p.weights?.coverage ?? 0.25, value: p.parts?.coverage,
      points: p.parts?.coverage == null ? ['No devices yet'] : [
        cp.agents && `Agents reporting ${number(cp.agents.online)} of ${number(cp.agents.deployed)}`,
        cp.typed && `${pct(cp.typed.count, cp.typed.total)}% of devices have a type`,
        cp.seen_7d && `${pct(cp.seen_7d.count, cp.seen_7d.total)}% seen in the last 7 days`,
        cp.reviewed && `${pct(cp.reviewed.count, cp.reviewed.total)}% of devices confirmed in My Assets`,
      ].filter(Boolean),
    },
  ]
}

function ScoreParts({ posture, urgent, tenantId, canAlerts }) {
  const [how, setHow] = useState(false)
  if (!posture?.parts) return null
  const score = posture.overall_score
  const parts = scoreParts(posture)
  const actNow = posture.act_now ?? 0
  return (
    <div className="mt-4 border-t border-dark-700/60 pt-3">
      {/* outside the score: the most urgent of the Critical threats card's alerts (the same list), never averaged */}
      <Go to={actNow > 0 && canAlerts ? dashboardHref('/alerts', { tier_max: '2' }, tenantId) : null} title={actNow > 0 ? 'Open the critical threats' : undefined}
        className={`mb-3 flex items-center gap-2 rounded-lg border px-3 py-2 text-sm ${actNow > 0 ? 'border-red-500/30 bg-red-500/10 hover:bg-red-500/15' : 'border-dark-700/80 bg-dark-900/30'}`}>
        <AlertTriangle className={`h-4 w-4 flex-shrink-0 ${actNow > 0 ? 'text-red-400' : 'text-dark-500'}`} />
        <span className="min-w-0">
          <span className="font-semibold text-dark-100">Most urgent: </span>
          <b className={`font-display tabular-nums ${actNow > 0 ? 'text-red-400' : 'text-dark-100'}`}>{number(actNow)}</b>
          {urgent != null && <span className="font-semibold text-dark-100"> of the {number(urgent)} critical threats</span>}
          <span className="block text-xs text-dark-400">Possible compromises, and exploited flaws on internet-facing devices. Shown beside the score, not averaged into it.</span>
        </span>
      </Go>
      <p className="text-sm font-semibold text-dark-100">Why the score is {score}</p>
      {/* the sum at a glance: each part times its weight */}
      <p className="mt-1.5 flex flex-wrap items-center gap-1.5 text-xs tabular-nums text-dark-400">
        {parts.map((x, i) => (
          <span key={x.key} className="inline-flex items-center gap-1.5">
            {i > 0 && <span>+</span>}
            <span>{Math.round(x.weight * 100)}% × <b className={`font-display text-sm ${partTone(x.value)}`}>{x.value ?? '—'}</b></span>
          </span>
        ))}
        <span>=</span><b className="font-display text-sm text-dark-50">{score}</b>
      </p>
      <ul className="mt-3 space-y-3">
        {parts.map((x) => {
          const to = x.key === 'exposure' && canAlerts ? dashboardHref('/alerts', {}, tenantId) : null
          return (
            <li key={x.key}>
              <div className="flex items-baseline justify-between gap-2">
                <Go to={to} title={to ? 'Open the open alerts' : undefined} className={`text-sm font-semibold text-dark-100 ${to ? 'hover:text-eagle-400' : ''}`}>
                  {x.title} <span className="text-xs font-normal text-dark-400">· {Math.round(x.weight * 100)}% of the score</span>
                </Go>
                <b className={`font-display text-base tabular-nums ${partTone(x.value)}`}>{x.value ?? '—'}</b>
              </div>
              <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-dark-700/60" aria-hidden="true">
                <div className={`h-full rounded-full ${partBar(x.value)}`} style={{ width: `${x.value ?? 0}%` }} />
              </div>
              <ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs text-dark-300 marker:text-dark-500">
                {x.points.map((t) => <li key={t}>{t}</li>)}
              </ul>
            </li>
          )
        })}
      </ul>
      <button type="button" onClick={() => setHow((v) => !v)} aria-expanded={how}
        className="mt-3 inline-flex items-center gap-1 text-[11px] font-medium text-eagle-400">
        How this score is calculated<ChevronDown className={`h-3 w-3 transition-transform ${how ? 'rotate-180' : ''}`} />
      </button>
      {how && <div className="mt-2 space-y-1.5 rounded-lg border border-dark-700/80 bg-dark-900/30 p-3 text-xs leading-relaxed text-dark-300">
        <p>Each open alert weighs <b className="text-dark-100">severity × threat × device importance × internet exposure</b>. Threat is highest for a compromise, then a flaw known to be exploited, then by its chance of being exploited (EPSS).</p>
        <p><b className="text-dark-100">Open risk</b> is that weight per 100 devices seen in 30 days, on a curve: no risk is 100, and more devices share the same risk more lightly.</p>
        <p><b className="text-dark-100">Within deadline</b> is the share of that weight still inside its fix target (the SLA set for this organisation).</p>
        <p><b className="text-dark-100">Estate watched</b> averages agents reporting, devices with a known type, devices seen in the last 7 days, and devices confirmed in My Assets. A device nobody has confirmed counts here, not as risk.</p>
        <p>Score = 50% open risk + 25% within deadline + 25% estate watched. 80 or more is Good, 50 to 79 Needs attention, below 50 At risk. The past days are rebuilt from the alerts open then; the estate part uses today&apos;s value.</p>
      </div>}
    </div>
  )
}

// ── Posture: the score, its 7-day change, why it is that number, and a 30-day sparkline ──
function PostureCompact({ posture, urgent, history, loading, tenantId, canAlerts }) {
  const score = posture?.overall_score
  const delta = historicalScoreChange(history)
  const { points, weekAgo } = useSeries(history)
  const band = postureBand(loading ? null : score)
  return (
    <div className="flex flex-col rounded-xl border border-dark-700/80 bg-dark-800 p-5 shadow-panel xl:col-span-4">
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5"><span aria-hidden="true" className="trace-node" /><h3 className="text-lg font-semibold text-dark-50">Security posture</h3></div>
          <p className="mt-1 pl-[17.5px] text-sm text-dark-400">Open risk, fixes on time, estate watched</p>
        </div>
        <span className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold ${band.chip} ${band.text}`}>{band.label}</span>
      </div>
      <div className="mt-3 flex flex-col items-center">
        <PostureGauge score={score} loading={loading} />
        <div className="mt-1"><Delta value={delta?.delta ?? null} /></div>
      </div>
      {!loading && <ScoreParts posture={posture} urgent={urgent} tenantId={tenantId} canAlerts={canAlerts} />}
      <div className="mt-auto pt-4">
        <div className="mb-1.5 flex items-center justify-between text-xs">
          <span className="font-semibold text-dark-200">Score, last 30 days</span>
          {delta && <span className="text-dark-400">{delta.previous} a week ago</span>}
        </div>
        {loading ? <div className="h-9 animate-pulse rounded bg-dark-700/40" />
          : <Sparkline values={points.map((p) => p.overall_score)} min={0} max={100} height={36} markIndex={weekAgo} color={band.color} label="Posture score over the last 30 days" />}
        {/* the time axis: where the line starts, the 7-day mark, today */}
        {!loading && points.length > 1 && <div className="mt-1 flex items-center justify-between text-[11px] text-dark-400">
          <span>{new Date(points[0].timestamp).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}</span>
          {weekAgo != null && <span className="inline-flex items-center gap-1.5"><span className="inline-block h-3 border-l border-dashed border-dark-500" />7 days ago</span>}
          <span>Today</span>
        </div>}
      </div>
    </div>
  )
}

// The top of the dashboard after Data health: what needs action today, then the estate and the posture.
// children: shown between Needs attention and the estate (the Priority action centre: what to do first)
export default function SecurityOverview({ summary, posture, history, sources, findings, loading, tenantId, canAlerts, canAssets, monitoring, children }) {
  return (
    <>
      <NeedsAttention summary={summary} findings={findings} loading={loading} tenantId={tenantId} canAlerts={canAlerts} canAssets={canAssets} monitoring={monitoring} />
      {children}
      <section aria-labelledby="estate-title" className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <h2 id="estate-title" className="sr-only">Asset estate and security posture</h2>
        <AssetEstate summary={summary} sources={sources} findings={findings} loading={loading} tenantId={tenantId} canAssets={canAssets} />
        <PostureCompact posture={posture} urgent={summary?.overview?.urgent_issues} history={history} loading={loading} tenantId={tenantId} canAlerts={canAlerts} />
      </section>
    </>
  )
}
