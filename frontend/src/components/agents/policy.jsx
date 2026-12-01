// Agent settings, set only on the dashboard (workers/src/lib/agentPolicy.ts): labels, groups
// and one input that shows where a value comes from. A setting left at "default" follows the
// tenant default, or the built-in default when the tenant set none. How an agent scans and
// listens is not a setting (2.6): its own engine and the built-in packet capture.
import { useState } from 'react'

export const ROLES = [
  { key: 'inventory', label: 'Inventory', help: "Reports its own computer: hardware, security settings, software, and the SBOM with its CVEs." },
  { key: 'sensor', label: 'Sensor', help: 'Listens passively on its network for the devices there (ARP, mDNS, NetBIOS, DHCP, SSDP, LLDP/CDP).' },
  { key: 'scanner', label: 'Scanner', help: 'Runs the active scans the dashboard sends it (New scan, new-device investigations).' },
  { key: 'collector', label: 'Collector', help: 'A network agent: reads the routers and switches over SNMP (ARP and MAC tables, CDP/LLDP neighbours) to find every device and the switch port it is on.' },
]

const hours = (s) => (s % 3600 === 0 ? `${s / 3600} h` : s % 60 === 0 ? `${s / 60} min` : `${s} s`)

// `advanced`: shown after "Show advanced settings" (intervals and limits).
export const GROUPS = [
  {
    title: 'Scanning',
    settings: [
      { key: 'scanner', label: 'Runs the scans sent from the dashboard', help: 'New scan and new-device investigations.' },
      {
        key: 'scan_ports', label: 'Scan depth', help: 'Which ports an active scan checks on each device.', options: {
          base: 'Standard: server and remote-access ports (13)', consumer: 'Extended: + phones, TVs, printers, cameras (36)',
          wide: 'Full: + server, directory and industrial ports (90)',
        },
      },
    ],
  },
  {
    title: 'Passive listening',
    settings: [
      { key: 'passive', label: 'Listen for devices on its network', help: 'ARP, mDNS, NetBIOS, DHCP, SSDP and LLDP/CDP: it sends nothing.' },
      { key: 'passive_interval', label: 'Upload what was heard every', unit: 's', format: hours, advanced: true },
    ],
  },
  {
    title: 'Inventory',
    settings: [
      {
        key: 'inventory', label: "Report this computer's inventory", labels: { mobile: "Report this phone's inventory" },
        help: 'Hardware, security settings, patches and installed software (also what each user installed for themselves); administrator accounts only as a count.',
        helps: { mobile: 'Model, Android version and patch level, screen lock, encryption and Wi-Fi address.' },
      },
      // a phone's own setting (a computer always reports its software)
      { key: 'inventory_user_software', label: 'Send the list of installed apps', help: 'The apps on the phone are personal: off unless set.' },
      { key: 'inventory_interval', label: 'Inventory every', unit: 's', format: hours, advanced: true },
    ],
  },
  {
    title: 'SBOM',
    settings: [
      { key: 'sbom', label: 'Build the SBOM and check it for CVEs' },
      { key: 'sbom_interval', label: 'SBOM every', unit: 's', format: hours, advanced: true },
    ],
  },
  {
    title: 'Threat sightings',
    settings: [
      {
        key: 'sightings', label: "Check this computer's lookups and connections against the threat list",
        help: "The agent keeps a copy of the tenant's bad domains and IPs (feeds and published events) and checks the computer's DNS answers and outbound connections against it on the computer. Only matches are sent; nothing else leaves the computer. Off unless set.",
      },
    ],
  },
  {
    title: 'OpenSCAP (Linux)',
    settings: [
      {
        key: 'openscap', os: 'linux', label: 'Run the CIS Level 1 profile of the SCAP Security Guide weekly',
        help: "Linux computers only (other agents do not show it). Needs OpenSCAP and SCAP Security Guide content for the computer's exact OS version (the distribution's ssg / scap-security-guide package, or a ComplianceAsCode release in the agent's scap-content folder). Takes minutes; the results are shown on the asset page beside the security baseline, which they do not change.",
      },
    ],
  },
  {
    title: 'Routers and switches',
    settings: [
      { key: 'network_poll', label: 'Read the routers and switches' },
      {
        key: 'network_seeds', label: 'Start from', placeholder: '10.0.0.1',
        help: 'The routers or switches it reads first, one address per line. Their SNMP credentials stay on the agent.',
      },
      {
        key: 'network_ranges', label: 'Allowed ranges', placeholder: '10.0.0.0/8',
        help: 'It follows CDP/LLDP neighbours only inside these ranges, one per line. With none, it reads only the seeds.',
      },
      { key: 'network_depth', label: 'Hops from a seed', unit: 'hops', advanced: true },
      { key: 'network_interval', label: 'Read every', unit: 's', format: hours, advanced: true },
    ],
  },
]

export const SOURCE_LABEL = {
  agent: 'set for this agent',
  // its discovery role (backend lib/discoverySensor.ts): the network's sensor listens, the others do not
  discovery: 'discovery sensor choice',
  tenant: 'tenant default',
  default: 'default',
}

// A setting's label and help for one kind of agent ("this phone's" instead of "this computer's").
export const labelOf = (meta, kind) => meta.labels?.[kind] ?? meta.label
export const helpOf = (meta, kind) => (meta.helps && kind in meta.helps ? meta.helps[kind] : meta.help)

// The label of a setting (for messages and fallbacks).
export function metaOf(key) {
  for (const g of GROUPS) {
    const m = g.settings.find((s) => s.key === key)
    if (m) return m
  }
  return { key, label: key }
}

export function show(meta, spec, value) {
  if (value === null || value === undefined) return '—'
  if (spec?.type === 'bool') return value ? 'On' : 'Off'
  if (spec?.type === 'list') return value.length ? value.join(', ') : 'none'
  if (meta.options) return meta.options[value]?.split(':')[0] ?? String(value)   // "Standard", not its description
  return meta.format ? meta.format(value) : String(value)
}

// One setting: "default" (no value set here) or a value. `fallback` describes what
// "default" means for it (e.g. "Tenant default: On"). `id` when one page shows a setting twice.
export function PolicyInput({ meta, spec, value, onChange, disabled, fallback, id = `policy-${meta.key}` }) {
  if (spec.type === 'list') return <ListInput id={id} meta={meta} value={value} onChange={onChange} disabled={disabled} fallback={fallback} />
  if (spec.type === 'int') {
    return (
      <div className="flex items-center gap-2">
        <input
          id={id} type="number" min={spec.min} max={spec.max} step={1} disabled={disabled}
          value={value ?? ''} placeholder={fallback}
          onChange={(e) => onChange(e.target.value === '' ? null : Number(e.target.value))}
          className="input-field w-40 text-sm" aria-label={meta.label}
        />
        <span className="text-xs text-dark-400">{meta.unit}{value != null && meta.format ? ` (${meta.format(value)})` : ''}</span>
      </div>
    )
  }
  const options = spec.type === 'bool' ? { true: 'On', false: 'Off' } : Object.fromEntries(spec.values.map((v) => [v, meta.options?.[v] ?? v]))
  return (
    <select
      id={id} disabled={disabled} aria-label={meta.label} className="input-field text-sm max-w-xs"
      value={value === null || value === undefined ? '' : String(value)}
      onChange={(e) => {
        const raw = e.target.value
        onChange(raw === '' ? null : spec.type === 'bool' ? raw === 'true' : raw)
      }}
    >
      <option value="">{fallback}</option>
      {Object.entries(options).map(([v, label]) => <option key={v} value={v}>{label}</option>)}
    </select>
  )
}

// A list of addresses or ranges, one per line (or comma-separated). Empty = default.
function ListInput({ id, meta, value, onChange, disabled, fallback }) {
  const [text, setText] = useState(() => (value ?? []).join('\n'))
  return (
    <textarea
      id={id} rows={3} disabled={disabled} aria-label={meta.label} className="input-field text-sm w-56 font-mono"
      value={text} placeholder={value == null ? `${fallback}\n(e.g. ${meta.placeholder})` : meta.placeholder}
      onChange={(e) => {
        setText(e.target.value)
        const items = e.target.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
        onChange(items.length ? items : null)
      }}
    />
  )
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/

// Whether a value is valid for its setting (ints and lists are typed freely).
export function invalid(spec, value) {
  if (value === null || value === undefined) return null
  if (spec.type === 'list') {
    if (value.length > spec.max) return `at most ${spec.max}`
    const bad = value.find((v) => {
      if (spec.item === 'ip') return !IPV4.test(v)
      const [ip, bits, extra] = v.split('/')
      return extra !== undefined || !IPV4.test(ip) || !/^\d{1,2}$/.test(bits ?? '') || Number(bits) > 32
    })
    return bad ? `${spec.item === 'ip' ? 'IPv4 addresses' : 'ranges like 10.0.0.0/8'} (not "${bad}")` : null
  }
  if (spec.type !== 'int') return null
  if (!Number.isInteger(value) || value < spec.min || value > spec.max) return `${spec.min} to ${spec.max}`
  return null
}

// Whether two values of a setting are the same (lists compare by their items).
export function same(a, b) {
  return JSON.stringify(a ?? null) === JSON.stringify(b ?? null)
}
