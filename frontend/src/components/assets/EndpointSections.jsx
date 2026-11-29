// Asset detail sections fed by the endpoint inventory an EagleEye agent reports from
// the machine itself (assets.endpointInventory + GET /assets/:id/software).
import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { HardDrive, ShieldCheck, Wrench, Radio, Package, Cable, CheckCircle2, XCircle, AlertTriangle, HelpCircle, Search } from 'lucide-react'
import { Section, Field, Empty, fmtDate, fmtDateTime, fmtBytes } from './DetailParts'
import { RISKY_PORTS } from '../common/alertMeta'
import SbomRunNote from '../common/SbomRunNote'

const FORM_FACTOR = { laptop: 'Laptop', desktop: 'Desktop', server: 'Server', virtual: 'Virtual machine', phone: 'Phone', tablet: 'Tablet', unknown: 'Unknown' }
const ROLE = { workstation: 'Workstation', server: 'Server', domain_controller: 'Domain controller' }

// The EagleEye app on a phone (mobile-agent/Inventory.kt) never reports a serial number, hardware ID,
// BIOS, domain, install date, update count or pending restart: a phone's cards leave those rows out
// instead of showing a dash for something nobody collects.
export const isPhone = (inv) => inv?.platform === 'android'

// ── Hardware ──
export function HardwareSection({ inv }) {
  const phone = isPhone(inv)
  const hw = inv.hardware || {}
  const cpu = (hw.cpus || [])[0]
  const disks = hw.disks || []
  return (
    <Section icon={HardDrive} title="Hardware">
      <dl>
        <Field label="Manufacturer">{hw.manufacturer}</Field>
        <Field label="Model">{hw.model}</Field>
        <Field label="Form factor">{FORM_FACTOR[hw.form_factor] ?? hw.form_factor}</Field>
        {!phone && <Field label="Serial number">{inv.identity?.serial_number}</Field>}
        {/* SMBIOS system UUID (macOS: the platform UUID); on an Azure VM it is the VM's id */}
        {!phone && <Field label="Hardware ID">
          {inv.identity?.smbios_uuid ?? inv.identity?.hardware_uuid
            ? <span className="font-mono text-xs lowercase">{inv.identity?.smbios_uuid ?? inv.identity?.hardware_uuid}</span>
            : null}
        </Field>}
        <Field label="Processor">
          {cpu ? <>{cpu.name}<span className="block text-[11px] text-dark-400">{phone ? `${cpu.cores} cores` : `${cpu.cores} cores, ${cpu.threads} threads`}{(hw.cpus || []).length > 1 ? ` × ${hw.cpus.length}` : ''}</span></> : null}
        </Field>
        <Field label="Memory">{fmtBytes(hw.memory_bytes)}</Field>
        <Field label="Storage">
          {disks.length ? disks.map((d, i) => (
            <span key={i} className="block">{fmtBytes(d.size_bytes)} {d.media && d.media !== 'Unspecified' ? d.media : ''} <span className="text-[11px] text-dark-400">{d.model}</span></span>
          )) : null}
        </Field>
        {!phone && <Field label="BIOS">{hw.bios ? `${hw.bios.vendor ?? ''} ${hw.bios.version ?? ''}`.trim() || null : null}</Field>}
      </dl>
    </Section>
  )
}

// ── OS (agent view) ──
export function AgentOsFields({ inv }) {
  const phone = isPhone(inv)
  const os = inv.os || {}
  const id = inv.identity || {}
  // "Android 15" already carries its version: no "Android 15 15"
  const version = os.display_version && !String(os.name ?? '').endsWith(os.display_version) ? ` ${os.display_version}` : ''
  return (
    <>
      <Field label="Operating system">
        {os.name}{version}
        {os.build && <span className="block text-[11px] text-dark-400">Build {os.build}{os.architecture ? ` · ${os.architecture}` : ''}</span>}
      </Field>
      {!phone && <Field label="Role">{ROLE[os.role] ?? os.role}</Field>}
      {!phone && <Field label="Domain">{id.part_of_domain ? id.domain : (id.workgroup ? `Workgroup ${id.workgroup}` : null)}</Field>}
      {!phone && <Field label="Installed">{os.install_date ? fmtDate(os.install_date) : null}</Field>}
      <Field label="Last boot">{os.last_boot ? fmtDateTime(os.last_boot) : null}</Field>
    </>
  )
}

// ── Patches ──
// The "Updates" posture check (server side, lib/endpointPosture.ts) decides the colour,
// so this panel and the posture score agree. A phone reports one thing here: its security patch level.
export function PatchesSection({ inv, checks }) {
  const phone = isPhone(inv)
  const p = inv.patches || {}
  const updates = (checks || []).find((c) => c.id === 'updates')
  const stale = updates?.state === 'warn' || updates?.state === 'bad'
  const late = updates?.state === 'bad'
  const age = p.days_since_last_patch != null ? `${p.days_since_last_patch} day${p.days_since_last_patch === 1 ? '' : 's'}` : null
  return (
    <Section icon={Wrench} title="Patches">
      <dl>
        {phone ? (
          <Field label="Security patch level">
            {p.last_patch_date
              ? <span className={stale ? 'text-amber-400' : ''}>{fmtDate(p.last_patch_date)}
                  {age && <span className="block text-[11px] text-dark-400">{age} old</span>}
                </span>
              : null}
          </Field>
        ) : (
          <>
            <Field label="Last update">
              {p.last_patch_id
                ? <span className={stale ? 'text-amber-400' : ''}>{p.last_patch_id}
                    <span className="block text-[11px] text-dark-400">{fmtDate(p.last_patch_date)} · {age} ago</span>
                  </span>
                : null}
            </Field>
            <Field label="Updates installed">{p.hotfix_count ?? null}</Field>
            <Field label="Restart pending">
              {p.pending_reboot == null ? null : p.pending_reboot ? <span className="text-amber-400">Yes</span> : 'No'}
            </Field>
          </>
        )}
      </dl>
      {stale && <p className={`mt-3 text-xs ${late ? 'text-red-400' : 'text-amber-400'}`}>{updates.detail ? `${updates.detail[0].toUpperCase()}${updates.detail.slice(1)}. ` : ''}{phone ? 'Look for a system update in the phone\'s Settings; if none comes, its maker may have stopped updating it.' : 'Check the updates on this machine.'}</p>}
    </Section>
  )
}

// ── Phone security checks (computers: the security baseline) ──
// The checks and the score are computed by the server from the agent's inventory
// (lib/endpointPosture.ts) and stored on the asset: one definition for this page, the
// dashboard and reports. Each check: good | bad | warn | unknown | admin.
const STATE_META = {
  good:    { icon: CheckCircle2,  cls: 'text-green-400', text: 'OK' },
  bad:     { icon: XCircle,       cls: 'text-red-400',   text: 'At risk' },
  warn:    { icon: AlertTriangle, cls: 'text-amber-400', text: 'Review' },
  unknown: { icon: HelpCircle,    cls: 'text-dark-400',  text: 'Unknown' },
  admin:   { icon: HelpCircle,    cls: 'text-dark-400',  text: 'Needs Administrator' },
}

// A phone's own checks (screen lock, root, USB debugging, patch age). Computers are judged by the security
// baseline (BaselineSection); this card shows for one only while its agent is older than the baseline.
export function SecuritySection({ inv, checks, score, title = 'Phone security checks' }) {
  if (!Array.isArray(checks)) {
    return (
      <Section icon={ShieldCheck} title={title}>
        <Empty>Not assessed yet. It is computed when the agent next reports.</Empty>
      </Section>
    )
  }
  const issues = checks.filter((c) => c.state === 'bad' || c.state === 'warn').length
  const unread = checks.filter((c) => c.state === 'unknown' || c.state === 'admin').length
  const scoreCls = score == null ? 'text-dark-400' : score >= 80 ? 'text-green-400' : score >= 50 ? 'text-amber-400' : 'text-red-400'
  return (
    <Section icon={ShieldCheck} title={title}
      right={
        <span className="text-xs text-right">
          <span className={`font-semibold ${scoreCls}`}>{score == null ? 'Unassessed' : `${score}/100`}</span>
          {issues > 0 && <span className="text-amber-400"> · {issues} to review</span>}
        </span>
      }>
      <p className="text-[11px] text-dark-400 mb-2">
        How well this {isPhone(inv) ? 'phone' : 'machine'} is protected, from {checks.length - unread} of {checks.length} checks the agent could read.
        {' '}Unread checks are left out, not counted as passed. This does not change the criticality.
      </p>
      <ul className="divide-y divide-dark-700/40">
        {checks.map((c) => {
          const m = STATE_META[c.state]
          const Icon = m.icon
          return (
            <li key={c.label} className="py-1.5 flex items-start gap-2">
              <Icon className={`w-4 h-4 mt-0.5 flex-shrink-0 ${m.cls}`} aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm text-dark-100">{c.label}</span>
                  <span className={`text-[11px] ${m.cls}`}>{m.text}</span>
                </div>
                {c.detail && <p className="text-[11px] text-dark-400 break-words">{c.detail}</p>}
              </div>
            </li>
          )
        })}
      </ul>
      {/* only for a check that needs it: a phone lists "mac" as unavailable, which no Administrator changes */}
      {checks.some((c) => c.state === 'admin') && (
        <p className="mt-3 text-[11px] text-dark-400">Run the agent as Administrator to read the checks marked "Needs Administrator".</p>
      )}
    </Section>
  )
}

// ── Listening services (from the machine itself) ──
const LOCAL_ONLY = /^(127\.|::1$)/

export function ListeningSection({ inv, className = '' }) {
  const [showAll, setShowAll] = useState(false)
  const all = inv.network?.listening || []
  // Ports only bound to loopback are not reachable from the network.
  const exposed = all.filter((l) => !LOCAL_ONLY.test(l.address || ''))
  const rows = showAll ? all : exposed
  return (
    <Section icon={Radio} title="Listening on this machine" className={className}
      right={
        <button onClick={() => setShowAll((v) => !v)} className="text-xs text-eagle-400 hover:underline">
          {showAll ? `Show network-reachable only (${exposed.length})` : `Show all ${all.length}, including local-only`}
        </button>
      }>
      {rows.length ? (
        <div className="overflow-x-auto max-h-80 overflow-y-auto">
          <table className="data-table">
            <thead><tr><th>Port</th><th>Address</th><th>Process</th><th>PID</th></tr></thead>
            <tbody>
              {rows.map((l) => (
                <tr key={`${l.protocol}/${l.address}/${l.port}`}>
                  <td className="font-mono text-sm whitespace-nowrap">
                    {l.port}/{l.protocol}
                    {l.protocol === 'tcp' && RISKY_PORTS[l.port] && <span className="ml-2 text-[11px] px-1.5 py-0.5 rounded border bg-red-500/10 text-red-400 border-red-500/30">{RISKY_PORTS[l.port]}</span>}
                  </td>
                  <td className="font-mono text-xs text-dark-300">{l.address}</td>
                  <td className="text-sm">
                    {l.process || (l.local_only ? <span className="text-[11px] text-dark-500" title="Not reachable from the network, so the program is not collected">local only</span> : '—')}
                  </td>
                  <td className="text-xs text-dark-400">{l.pid ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <Empty>No network-reachable listening ports.</Empty>}
    </Section>
  )
}

// ── Network interfaces ──
export function InterfacesSection({ inv }) {
  const nics = inv.network?.interfaces || []
  const physical = nics.filter((n) => n.physical)
  const others = nics.length - physical.length
  return (
    <Section icon={Cable} title="Network interfaces" right={others > 0 && <span className="text-xs text-dark-400">+{others} virtual/other</span>}>
      {physical.length ? (
        <ul className="divide-y divide-dark-700/40">
          {physical.map((n) => (
            <li key={`${n.name}-${n.mac}`} className="py-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm text-dark-100">{n.name}</span>
                <span className={`text-[11px] ${n.status === 'Up' ? 'text-green-400' : 'text-dark-400'}`}>{n.status}</span>
              </div>
              {n.mac && <div className="font-mono text-xs text-dark-300 lowercase">{n.mac}</div>}
              {(n.ipv4 || []).length > 0 && <div className="font-mono text-xs text-accent-cyan">{n.ipv4.join(', ')}</div>}
              {n.description && <div className="text-[11px] text-dark-500">{n.description}</div>}
            </li>
          ))}
        </ul>
      ) : <Empty>No physical network interfaces reported.</Empty>}
    </Section>
  )
}

// ── Software (agent inventory, with the SBOM summary as fallback) ──
// A phone: its apps (no publisher, every one installed by the user), sent only when the phones' setting
// "Send the list of installed apps" is on.
export function SoftwareSection({ software, sbom, inventoryAt, phone = false, className = '' }) {
  const [q, setQ] = useState('')
  const items = software?.items || []
  const filtered = useMemo(() => {
    const term = q.trim().toLowerCase()
    if (!term) return items
    return items.filter((s) => `${s.name} ${s.publisher || ''} ${s.version || ''}`.toLowerCase().includes(term))
  }, [items, q])
  const title = phone ? 'Installed apps' : 'Installed software'

  if (software === undefined) return <Section icon={Package} title={title} className={className}><Empty>Loading…</Empty></Section>

  if (!items.length) {
    return (
      <Section icon={Package} title={title} className={className}>
        {phone ? (
          <Empty>Not sent. The apps on a phone are personal, so the app lists them only when "Send the list of installed apps" is on in the phones' settings on the Agents page.</Empty>
        ) : sbom ? (
          <dl>
            <Field label="SBOM packages">{sbom.component_count ?? '—'}</Field>
            <Field label="Collected">{fmtDateTime(sbom.generated_at)}</Field>
            <Field label="Tool">{sbom.tool_used}</Field>
            <div className="pt-2"><Link to="/sbom" className="text-xs text-eagle-400 hover:underline">Open in SBOM</Link></div>
            <SbomRunNote run={sbom.run} compact />
          </dl>
        ) : <Empty>No software reported. Install the EagleEye agent on this machine to list its software.</Empty>}
      </Section>
    )
  }

  return (
    <Section icon={Package} title={title} className={className}
      right={<span className="text-xs text-dark-400">{items.length} {phone ? 'app' : 'application'}{items.length === 1 ? '' : 's'}{inventoryAt ? ` · ${fmtDate(inventoryAt)}` : ''}</span>}>
      <div className="relative mb-3">
        <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-dark-400" />
        <input type="text" value={q} onChange={(e) => setQ(e.target.value)} placeholder={phone ? 'Filter by name or version' : 'Filter by name, publisher or version'}
          className="input-field pl-10 text-sm w-full" aria-label={`Filter ${title.toLowerCase()}`} />
      </div>
      <div className="overflow-x-auto max-h-96 overflow-y-auto">
        <table className="data-table">
          <thead><tr><th>Name</th><th>Version</th>{!phone && <th>Publisher</th>}<th>Installed</th></tr></thead>
          <tbody>
            {filtered.map((s) => (
              <tr key={s.softwareId}>
                <td className="text-sm text-dark-100">{s.name}{!phone && s.scope === 'user' && <span className="ml-1.5 text-[11px] text-dark-400">(user)</span>}</td>
                <td className="font-mono text-xs text-dark-300">{s.version || '—'}</td>
                {!phone && <td className="text-sm text-dark-300">{s.publisher || '—'}</td>}
                <td className="text-xs text-dark-400 whitespace-nowrap">{s.installDate || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!filtered.length && <Empty>No {phone ? 'app' : 'software'} matches “{q}”.</Empty>}
      </div>
      {!phone && <SbomRunNote run={sbom?.run} compact />}
    </Section>
  )
}
