// The computer's security baseline (GET /assets/:id baseline, workers/src/lib/baseline.ts), aligned with
// BNM RMiT: the checks grouped by the RMiT requirement they are evidence for (lib/rmitMap.ts, sent with the
// baseline), against the tenant's target. RMiT says what must be controlled, the CIS Benchmarks give each
// check's setting, UMEagleEye gives the score. Failed checks first, each with what passes, what the agent
// found, how to fix it, its RMiT paragraphs (an NCII tag on the Appendix 12 ones) and the CIS setting.
import { useEffect, useState } from 'react'
import { CheckCircle2, ChevronRight, HelpCircle, Lock, MinusCircle, ShieldCheck, XCircle } from 'lucide-react'
import { Section, Empty } from './DetailParts'
import { Badge } from '../threatintel/tiParts'
import { osLabel } from '../../utils/osLabel'

// An RMiT reference: direct (the paragraph names the control) or supports (one way to meet it); NCII:
// Appendix 12, binding only institutions designated National Critical Information Infrastructure
function RmitRef({ r }) {
  if (r.ncii) {
    return <Badge cls="border-amber-500/40 bg-amber-500/10 text-amber-300"
      title={`${r.link === 'direct' ? 'Named by' : 'Supports'} the NACSA Code of Practice in RMiT Appendix 12, which binds only institutions designated National Critical Information Infrastructure`}>
      NCII · {r.para}</Badge>
  }
  return r.link === 'direct'
    ? <Badge cls="border-eagle-500/40 bg-eagle-600/15 text-eagle-300" title="RMiT names this control">RMiT {r.para}</Badge>
    : <Badge title="One way to meet this RMiT paragraph">supports RMiT {r.para}</Badge>
}

const STATE = {
  fail: { icon: XCircle, cls: 'text-red-400', text: 'Failed' },
  pass: { icon: CheckCircle2, cls: 'text-green-400', text: 'Passed' },
  na: { icon: MinusCircle, cls: 'text-dark-400', text: 'Does not apply' },
  admin: { icon: Lock, cls: 'text-amber-400', text: 'Needs Administrator / root' },
  unknown: { icon: HelpCircle, cls: 'text-dark-400', text: 'Not reported' },
}
const ORDER = { fail: 0, admin: 1, unknown: 2, na: 3, pass: 4 }

function Check({ c }) {
  const [open, setOpen] = useState(false)
  const m = STATE[c.state] ?? STATE.unknown
  const Icon = m.icon
  return (
    <li className="py-1.5">
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open}
        className="w-full flex items-start gap-2 text-left">
        <Icon className={`w-4 h-4 mt-0.5 flex-shrink-0 ${m.cls}`} aria-hidden="true" />
        <span className="min-w-0 flex-1">
          <span className="flex items-center justify-between gap-2">
            <span className="text-sm text-dark-100">{c.label}</span>
            <span className={`text-[11px] whitespace-nowrap ${m.cls}`}>{m.text}</span>
          </span>
          {c.found && <span className="block text-[11px] text-dark-400 break-words">Found: {c.found}</span>}
        </span>
        <ChevronRight className={`w-3.5 h-3.5 mt-1 text-dark-500 transition-transform ${open ? 'rotate-90' : ''}`} aria-hidden="true" />
      </button>
      {open && (
        <dl className="ml-6 mt-1 space-y-1 text-[11px]">
          <div><dt className="inline text-dark-500">Passes when: </dt><dd className="inline text-dark-300">{c.expected}</dd></div>
          {c.state !== 'pass' && c.state !== 'na' && <div><dt className="inline text-dark-500">How to fix: </dt><dd className="inline text-dark-300 break-words">{c.fix}</dd></div>}
          {(c.rmit ?? []).length > 0 && (
            <div className="flex flex-wrap items-center gap-1"><dt className="text-dark-500">Evidence for:</dt>
              {c.rmit.map((r) => <dd key={r.para}><RmitRef r={r} /></dd>)}</div>
          )}
          {/* a check with no CIS recommendation (Linux endpoint protection) says so in its own words */}
          <div><dt className="inline text-dark-500">Setting from: </dt><dd className="inline text-dark-400">{c.cis.startsWith('Not in the CIS') ? c.cis : `CIS Benchmark, ${c.cis}`}</dd></div>
        </dl>
      )}
    </li>
  )
}

const SEV_CLS = { high: 'text-red-400', medium: 'text-amber-400', low: 'text-dark-300', unknown: 'text-dark-400' }

// OpenSCAP's CIS Level 1 result (agent-gui/eagleeye/openscap.py, inventory.openscap): its own rules and
// counts, beside the baseline and not part of it (Windows has no OpenSCAP; the baseline judges both alike).
export function OpenScapSection({ result: r }) {
  const [all, setAll] = useState(false)
  if (!r) return null
  if (r.status !== 'ok') {
    return (
      <Section icon={ShieldCheck} title="OpenSCAP (CIS Level 1)" className="xl:col-span-3">
        <p className="text-sm text-dark-300">{r.status === 'error' ? 'The last run failed: ' : 'Not run: '}{r.reason}</p>
      </Section>
    )
  }
  const c = r.counts ?? {}
  const judged = (c.pass ?? 0) + (c.fail ?? 0) + (c.error ?? 0)
  const pct = judged ? Math.floor((1000 * (c.pass ?? 0)) / judged) / 10 : null
  const failed = r.failed ?? []
  const shown = all ? failed : failed.slice(0, 15)
  return (
    <Section icon={ShieldCheck} title="OpenSCAP (CIS Level 1)" className="xl:col-span-3"
      right={<span className="text-xs text-dark-300">{pct == null ? '' : `${pct}% of ${judged} judged rules pass`}</span>}>
      <p className="text-[11px] text-dark-400 mb-3">
        {r.profile_title ?? r.profile_id} · SCAP Security Guide {r.content_version} ({r.content}) · run {new Date(r.ran_at * 1000).toLocaleString()} in {Math.round(r.duration_s ?? 0)} s.
        {' '}Its own rules and count, shown beside the security baseline; they do not change it.
      </p>
      <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs mb-3">
        <span className="text-green-400">{c.pass ?? 0} pass</span>
        <span className="text-red-400">{c.fail ?? 0} fail</span>
        {c.error > 0 && <span className="text-amber-400">{c.error} error</span>}
        <span className="text-dark-400">{c.notapplicable ?? 0} not applicable</span>
        {c.notchecked > 0 && <span className="text-dark-400">{c.notchecked} not checked</span>}
      </div>
      {failed.length > 0 && (
        <ul className="grid grid-cols-1 lg:grid-cols-2 gap-x-8 divide-y divide-dark-700/40 lg:divide-y-0">
          {shown.map((f) => (
            <li key={f.id} className="py-1.5 flex items-start justify-between gap-3 text-sm">
              <span className="text-dark-100">{f.title}{f.result === 'error' && <span className="text-amber-400 text-[11px]"> (could not be checked)</span>}</span>
              <span className={`text-[11px] whitespace-nowrap ${SEV_CLS[f.severity] ?? SEV_CLS.unknown}`}>{f.severity}</span>
            </li>
          ))}
        </ul>
      )}
      {failed.length > 15 && (
        <button type="button" onClick={() => setAll((a) => !a)} className="mt-2 text-xs text-eagle-400 hover:underline">
          {all ? 'Show fewer' : `Show all ${r.failed_total ?? failed.length} failed rules`}
        </button>
      )}
    </Section>
  )
}

export default function BaselineSection({ baseline }) {
  const [showPassed, setShowPassed] = useState(false)
  // Linked from a Below Security Baseline alert (#security-baseline): the router does not scroll to it
  useEffect(() => {
    if (window.location.hash === '#security-baseline') document.getElementById('security-baseline')?.scrollIntoView({ block: 'start' })
  }, [])
  if (!baseline) {
    return (
      <Section icon={ShieldCheck} title="Security baseline (BNM RMiT)" className="xl:col-span-3">
        <Empty>Not reported. The agent sends these checks from the build of 23 November 2026: update it from the Agents page.</Empty>
      </Section>
    )
  }
  const { percent, target, passed, judged, readable, total, assessed, checks, os, rmit } = baseline
  const groups = rmit?.groups ?? {}
  const below = assessed && target != null && percent < target
  const pctCls = !assessed ? 'text-dark-400' : below ? (percent < 80 ? 'text-red-400' : 'text-amber-400') : 'text-green-400'
  const shown = checks.filter((c) => showPassed || c.state !== 'pass').sort((a, b) => ORDER[a.state] - ORDER[b.state])
  // In the RMiT groups' order (hardening, the general paragraph, last); each with its passed / judged
  const byGroup = Object.keys(groups).map((g) => {
    const all = checks.filter((c) => c.group === g)
    return { g, list: shown.filter((c) => c.group === g), passed: all.filter((c) => c.state === 'pass').length, judged: all.filter((c) => c.state === 'pass' || c.state === 'fail').length }
  }).filter((x) => x.list.length)
  const passedCount = checks.filter((c) => c.state === 'pass').length
  // The summary must add up on screen: passed of scored, plus the ones that do not apply, = read
  const na = readable - judged
  const unread = total - readable

  return (
    <section id="security-baseline" className="xl:col-span-3 scroll-mt-4">
      <Section icon={ShieldCheck} title="Security baseline (BNM RMiT)"
        right={
          <span className="text-xs text-right">
            <span className={`font-semibold ${pctCls}`}>{assessed ? `${percent}%` : 'Not assessed'}</span>
            {target != null && <span className="text-dark-400"> · target {target}%</span>}
          </span>
        }>
        {assessed && (
          <div className="mb-3" aria-hidden="true">
            <div className="relative h-2 rounded-full bg-dark-700/60">
              <div className={`h-2 rounded-full ${below ? (percent < 80 ? 'bg-red-500/70' : 'bg-amber-500/70') : 'bg-green-500/70'}`} style={{ width: `${percent}%` }} />
              {target != null && <div className="absolute -top-1 h-4 w-0.5 bg-dark-100" style={{ left: `${target}%` }} title={`Target ${target}%`} />}
            </div>
          </div>
        )}
        <p className="text-[11px] text-dark-400 mb-2">
          {osLabel(os)}: {passed} of {judged} checks passed
          {na > 0 && ` (${na} more ${na === 1 ? 'does' : 'do'} not apply to this computer)`}
          {unread > 0 ? `; ${unread} could not be read and ${unread === 1 ? 'is' : 'are'} left out, never counted as passed.` : `; all ${total} could be read.`}
          {' '}Each check is mapped to the BNM RMiT requirement it supports; the settings come from the CIS Benchmarks (Level 1), and the
          percentage is UMEagleEye's, not a measure of RMiT compliance.
          {!assessed && ' Too few checks could be read for a score: run the agent as Administrator / root (its service does).'}
        </p>
        {/* full width: the RMiT requirements in two columns */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-x-8 gap-y-3 items-start">
          {byGroup.map(({ g, list, passed: p, judged: j }) => (
            <div key={g}>
              <div className="mb-0.5 flex items-baseline justify-between gap-2" title={groups[g]?.about}>
                <p className="text-[11px] uppercase tracking-wide text-dark-500">{groups[g]?.title ?? g}
                  <span className="ml-1.5 normal-case tracking-normal text-dark-600">RMiT {groups[g]?.paras}</span></p>
                {j > 0 && <span className={`whitespace-nowrap text-[11px] tabular-nums ${p < j ? 'text-amber-400' : 'text-green-400'}`}>{p} of {j}</span>}
              </div>
              <ul className="divide-y divide-dark-700/40">{list.map((c) => <Check key={c.id} c={c} />)}</ul>
            </div>
          ))}
        </div>
        {rmit?.issue && <p className="mt-3 text-[11px] text-dark-500">Mapped to {rmit.issue}. RMiT binds BNM-regulated financial institutions and is used here as the reference framework.</p>}
        {passedCount > 0 && (
          <button type="button" onClick={() => setShowPassed((s) => !s)} className="mt-3 text-xs text-eagle-400 hover:underline">
            {showPassed ? 'Hide passed checks' : `Show passed checks (${passedCount})`}
          </button>
        )}
      </Section>
    </section>
  )
}
