/**
 * One identification result per device (plan Part 5.2, step 8c): its type, maker, model and operating
 * system, each with a confidence (High / Medium / Low) and the evidence it rests on. PURE, computed on
 * read (GET /assets/:id), so it always follows the current rules. Tested in identification.test.ts.
 *
 * It combines what is already known about a device:
 *   - its own agent (inventory: maker, model, OS; the type the agent confirmed): high;
 *   - a type set by hand: high;
 *   - what the device said about itself when the sensor asked or listened (UPnP description, LLDP/CDP,
 *     WS-Discovery / ONVIF, SNMP, SMB): high for the maker and model it names, the type rules of
 *     deviceHints.ts at their own confidence;
 *   - Rapid7 Recog's fingerprints of its web page title, HTTP Server header, SNMP description, TLS
 *     certificate subject and DHCP vendor class (lib/recog.ts): medium;
 *   - the port classifier's type (open ports and OS) and the MAC manufacturer: low to medium.
 * Two independent sources that agree on the type raise medium to high; two that disagree at the same level
 * lower it one step. The AI's answer (os_info.ai_identification, step 9a) fills only a field the rules
 * leave open, always at Low and marked `ai`; what stays open after it is listed in `open`.
 */
import { deviceTypeHint, type HintConfidence, type HintType } from './deviceHints'
import { classifyMac } from './identity'
import { recognize, type RecogDb } from './recog'

export const IDENTIFY_MODEL = 1
export type Confidence = HintConfidence
export type IdField = 'type' | 'vendor' | 'model' | 'os'

export interface Evidence {
  field: IdField
  value: string
  confidence: Confidence
  /** what said it, in words: "its UPnP description", "Recog: web page title", "the MAC manufacturer" */
  source: string
  /** the fact itself, short: 'title "HP LaserJet MFP M428fdw"' */
  detail: string
}

export interface IdValue {
  value: string; confidence: Confidence; sources: string[]
  /** from the AI only (step 9a): no rule gave this field */
  ai?: boolean
}

export interface Identification {
  model: number
  type: IdValue | null
  vendor: IdValue | null
  model_name: IdValue | null
  os: IdValue | null
  /** the type's confidence (the maker's when no type is known); null when nothing is known */
  confidence: Confidence | null
  evidence: Evidence[]
  /** fields with no value: what the AI step may fill */
  open: IdField[]
}

export interface IdentifyInput {
  hostname?: string | null
  mac?: string | null
  /** the MAC manufacturer (assets.hardware_vendor) */
  macVendor?: string | null
  osInfo?: Record<string, unknown> | null
  deviceType?: string | null
  deviceTypeSource?: string | null
  /** the agent's inventory of this device (assets.endpoint_inventory) */
  inventory?: Record<string, unknown> | null
}

const RANK: Record<Confidence, number> = { low: 1, medium: 2, high: 3 }
const LEVEL: Confidence[] = ['low', 'low', 'medium', 'high']

const str = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const obj = (v: unknown): Record<string, unknown> | null =>
  (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null)
const clip = (s: string, n = 120) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

// Recog's hw.device words -> the dashboard's device types (the rest name no type)
const RECOG_DEVICE: Array<[RegExp, HintType]> = [
  [/^(Router|Broadband Router|Switch|Network Device|WAP|Wireless Controller|Firewall|Security Appliance|VPN|Networking|Network Appliance|Network Management Device|SD-WAN Appliance|IPS|Cable Modem|DSL Modem|DOCSIS Cable Modem)$/i, 'network'],
  [/^(Printer|Multifunction Device|Print Server|Scanner|IP Camera|Web Cam|DVR|Video Encoder|Video Decoder|VoIP|VoIP Gateway|Power Device|Light Bulb|Smart TV|IPTV|Media Receiver|AV Receiver|Network Audio|Video Conferencing|Access Control|Building Automation|Environment Control|Sensor|PLC|HMI Controller|Industrial Control|Relay Controller|Power Relay|Display Controller|Wireless Presenter|Whiteboard)$/i, 'iot'],
  [/^(NAS|Storage|Storage Appliance|Hypervisor|Tape Library|Media Server|VoIP Server)$/i, 'server'],
  [/^(Laptop|Desktop|Thin Client)$/i, 'workstation'],
]
const recogType = (device: string): HintType | null => RECOG_DEVICE.find(([re]) => re.test(device))?.[1] ?? null
// MAC makers that make the network chip, not the device around it (Wi-Fi cards, Wi-Fi and cellular modules)
const CHIP_MAKERS = /\b(AzureWave|Intel Corporate|Fugui|Hon Hai|Foxconn|AMPAK|Bilian|Quectel|Earda|Realtek|MediaTek|Liteon|Lite-On|Espressif|Tuya|Universal Global Scientific|USI|Murata|Broadcom|Qualcomm|Sierra Wireless|Fibocom|Telit)\b/i
// IEEE entries that name no maker (a block registered as "Private", e.g. GNS3's VPCS 00:50:79)
const NOT_A_MAKER = /^(private\b.*|ieee registration authority|unknown)$/i
// OS makers that say nothing about the device's maker
const GENERAL_OS_VENDOR = /^(Linux|Microsoft|Apple|Google|FreeBSD|OpenBSD|NetBSD|Debian|Ubuntu|Red Hat|Canonical|Oracle|SUSE|Wind River|BusyBox)$/i

interface Candidate extends Evidence { group: string }

/** The facts to fingerprint, each with the Recog database it goes to and how to say where it came from. */
function recogInputs(os: Record<string, unknown>): Array<{ db: RecogDb; text: string; source: string; detail: string }> {
  const out: Array<{ db: RecogDb; text: string; source: string; detail: string }> = []
  const services = Array.isArray(os['services']) ? os['services'] as Record<string, unknown>[] : []
  for (const s of services) {
    const facts = obj(s?.['facts'])
    const http = obj(facts?.['http'])
    const tls = obj(facts?.['tls'])
    const port = s?.['port']
    if (str(http?.['title'])) out.push({ db: 'html_title', text: str(http!['title']), source: 'Recog: web page title', detail: `port ${port} title "${clip(str(http!['title']), 80)}"` })
    if (str(http?.['server'])) out.push({ db: 'http_server', text: str(http!['server']), source: 'Recog: HTTP Server header', detail: `port ${port} Server "${clip(str(http!['server']), 80)}"` })
    if (str(tls?.['subject_cn'])) out.push({ db: 'x509_subject', text: `CN=${str(tls!['subject_cn'])}`, source: 'Recog: TLS certificate', detail: `port ${port} certificate CN "${clip(str(tls!['subject_cn']), 80)}"` })
  }
  if (str(os['snmp_sysdescr'])) out.push({ db: 'snmp', text: str(os['snmp_sysdescr']), source: 'Recog: SNMP description', detail: `SNMP "${clip(str(os['snmp_sysdescr']), 80)}"` })
  if (str(os['dhcp_vendor_class'])) out.push({ db: 'dhcp_vendor_class', text: str(os['dhcp_vendor_class']), source: 'Recog: DHCP vendor class', detail: `DHCP "${clip(str(os['dhcp_vendor_class']), 80)}"` })
  return out
}

export function identify(input: IdentifyInput): Identification {
  const os = input.osInfo ?? {}
  const c: Candidate[] = []
  const add = (field: IdField, value: string, confidence: Confidence, source: string, detail: string, group = source) => {
    const v = clip(value.trim())
    if (v) c.push({ field, value: v, confidence, source, detail, group })
  }

  // ── its own agent, and a person ──
  const inv = input.inventory ?? null
  const hw = obj(inv?.['hardware'])
  const invOs = obj(inv?.['os'])
  if (input.deviceTypeSource === 'manual' && input.deviceType && input.deviceType !== 'unknown') {
    add('type', input.deviceType, 'high', 'set by hand', 'an analyst chose it', 'manual')
  }
  if (input.deviceTypeSource === 'agent' && input.deviceType && input.deviceType !== 'unknown') {
    add('type', input.deviceType, 'high', 'its own agent', `form factor ${str(hw?.['form_factor']) || 'reported'}`, 'agent')
  }
  if (str(hw?.['manufacturer'])) add('vendor', str(hw!['manufacturer']), 'high', 'its own agent', 'hardware maker', 'agent')
  if (str(hw?.['model'])) add('model', str(hw!['model']), 'high', 'its own agent', 'hardware model', 'agent')
  if (str(invOs?.['name'])) add('os', [str(invOs!['name']), str(invOs!['version'])].filter(Boolean).join(' '), 'high', 'its own agent', 'operating system', 'agent')

  // ── what it said about itself ──
  const upnp = obj(os['upnp'])
  if (str(upnp?.['manufacturer'])) add('vendor', str(upnp!['manufacturer']), 'high', 'its UPnP description', 'manufacturer', 'upnp')
  const upnpModel = [str(upnp?.['model_name']), str(upnp?.['model_number']) !== str(upnp?.['model_name']) ? str(upnp?.['model_number']) : ''].filter(Boolean).join(' ')
  if (upnpModel) add('model', upnpModel, 'high', 'its UPnP description', 'model name and number', 'upnp')
  const link = obj(os['lldp'])
  const linkSource = `what it announced on the cable (${str(link?.['protocol']).toUpperCase() || 'LLDP'})`
  if (str(link?.['manufacturer'])) add('vendor', str(link!['manufacturer']), 'high', linkSource, 'manufacturer', 'lldp')
  if (str(link?.['model'])) add('model', str(link!['model']), 'high', linkSource, 'model / platform', 'lldp')
  if (str(os['onvif_hardware'])) add('model', str(os['onvif_hardware']), 'high', 'its ONVIF scopes (WS-Discovery)', 'camera hardware', 'wsd')
  if (str(os['name'])) add('os', str(os['name']), str(os['smb_computer_name']) ? 'high' : 'medium', 'what it answered over SMB or a scan', 'OS name', 'smb')
  const snmpVendor = str(os['snmp_vendor']) || str(obj(os['snmp_engine'])?.['vendor'])
  if (snmpVendor && !/^net-snmp/i.test(snmpVendor)) add('vendor', snmpVendor, 'medium', 'its SNMP agent', 'enterprise number', 'snmp')
  if (str(os['os_hint'])) add('os', str(os['os_hint']), 'low', 'a service banner', `banner names "${clip(str(os['os_hint']), 40)}"`, 'banner')
  if (str(os['dhcp_device_hint'])) add('os', str(os['dhcp_device_hint']), 'low', 'its DHCP request', 'device hint', 'dhcp')

  // ── the type rules (deviceHints.ts), at their own confidence ──
  const hint = deviceTypeHint({ hostname: input.hostname, mac: input.mac, vendor: input.macVendor, osInfo: os })
  if (hint?.type && hint.rule !== 'ai_guess') add('type', hint.type, hint.confidence, `rule: ${hint.label}`, hint.evidence, `hint:${hint.rule}`)

  // ── Recog fingerprints ──
  const seen = new Set<string>()
  for (const r of recogInputs(os)) {
    const m = recognize(r.db, r.text)
    if (!m) continue
    const key = `${r.db}|${JSON.stringify(m)}`
    if (seen.has(key)) continue
    seen.add(key)
    const group = `recog:${r.db}`
    // the device: its hardware's kind, or the kind its OS is made for (Cisco IOS: a router)
    const device = m['hw.device'] || m['os.device'] || ''
    const type = device ? recogType(device) : null
    if (type) add('type', type, 'medium', r.source, `${r.detail}: ${device}`, group)
    // the maker: the hardware's, or an embedded OS's maker (not a general one such as Linux or Microsoft)
    const osVendor = m['os.vendor'] && m['os.device'] && !GENERAL_OS_VENDOR.test(m['os.vendor']) ? m['os.vendor'] : ''
    if (m['hw.vendor'] || osVendor) add('vendor', m['hw.vendor'] || osVendor, 'medium', r.source, r.detail, group)
    if (m['hw.product']) add('model', m['hw.product'], 'medium', r.source, r.detail, group)
    const product = m['os.product'] || m['os.family'] || ''
    const version = m['os.version'] && !/^(none|-)$/i.test(m['os.version']) ? m['os.version'] : ''
    const vendorWord = m['os.vendor'] && !GENERAL_OS_VENDOR.test(m['os.vendor']) && !product.startsWith(m['os.vendor']) ? m['os.vendor'] : ''
    const osName = product ? [vendorWord, product, version].filter(Boolean).join(' ') : ''
    if (osName) add('os', osName, 'medium', r.source, r.detail, group)
  }

  // ── the port classifier and the MAC manufacturer (weak) ──
  if (input.deviceTypeSource !== 'manual' && input.deviceTypeSource !== 'agent' && input.deviceType && input.deviceType !== 'unknown') {
    add('type', input.deviceType, 'low', 'its open ports and OS', 'the scan classifier', 'ports')
  }
  const macClass = classifyMac(input.mac).macClass
  // A Wi-Fi or modem chip's maker is not the device's (a laptop with an Intel or AzureWave card, a TV box
  // with an AMPAK module): the field stays open for a better source (9c evaluation, 2 Dec: 10 wrong makers)
  if (str(input.macVendor) && macClass !== 'local' && !CHIP_MAKERS.test(str(input.macVendor)) && !NOT_A_MAKER.test(str(input.macVendor))) {
    add('vendor', str(input.macVendor), 'low', 'the MAC manufacturer', `MAC ${str(input.mac).slice(0, 8)}`, 'mac')
  }

  const pick = (field: IdField): IdValue | null => {
    const list = c.filter((x) => x.field === field)
    if (!list.length) return null
    // one score per value: its best source; equal values compare without case
    const byValue = new Map<string, { value: string; best: Confidence; groups: Set<string>; sources: string[] }>()
    for (const x of list) {
      const k = norm(field, x.value)
      const e = byValue.get(k) ?? { value: x.value, best: x.confidence, groups: new Set<string>(), sources: [] }
      if (RANK[x.confidence] > RANK[e.best]) { e.best = x.confidence; e.value = x.value }
      e.groups.add(x.group)
      if (!e.sources.includes(x.source)) e.sources.push(x.source)
      byValue.set(k, e)
    }
    const ranked = [...byValue.values()].sort((a, b) => RANK[b.best] - RANK[a.best] || b.groups.size - a.groups.size)
    const top = ranked[0]!
    let level = RANK[top.best]
    if (top.best === 'medium' && top.groups.size >= 2) level = 3                         // two sources agree
    const rival = ranked[1]
    if (rival && RANK[rival.best] === RANK[top.best] && rival.groups.size >= top.groups.size && level > 1) level -= 1
    return { value: top.value, confidence: LEVEL[level]!, sources: top.sources }
  }

  // ── the AI (step 9a, lib/aiIdentify.ts): only for a field the rules leave open, always Low, labelled ──
  const ai = obj(os['ai_identification'])
  const aiFill = (field: IdField, value: unknown): IdValue | null => {
    if (typeof value !== 'string' || !value.trim()) return null
    // the AI may echo "Private" from a randomised MAC: that names no maker or model (3 Dec, lab network)
    if ((field === 'vendor' || field === 'model') && NOT_A_MAKER.test(value.trim())) return null
    const source = `AI suggestion (${str(ai?.['by']) || 'model'})`
    add(field, value, 'low', source, str(ai?.['reason']) || 'no reason given', 'ai')
    return { value: clip(value.trim()), confidence: 'low', sources: [source], ai: true }
  }
  const type = pick('type') ?? aiFill('type', ai?.['type'])
  const vendor = pick('vendor') ?? aiFill('vendor', ai?.['vendor'])
  const model = pick('model') ?? aiFill('model', ai?.['model'])
  const osValue = pick('os') ?? aiFill('os', ai?.['os'])
  const order: IdField[] = ['type', 'vendor', 'model', 'os']
  const evidence = c.sort((a, b) => order.indexOf(a.field) - order.indexOf(b.field) || RANK[b.confidence] - RANK[a.confidence])
    .map(({ group: _g, ...e }) => e)
  const open = order.filter((f) => !({ type, vendor, model: model, os: osValue })[f])
  return {
    model: IDENTIFY_MODEL, type, vendor, model_name: model, os: osValue,
    confidence: type?.confidence ?? vendor?.confidence ?? null, evidence, open,
  }
}

/** Values that mean the same: "HP" and "Hewlett-Packard", case, punctuation. */
function norm(field: IdField, value: string): string {
  let v = value.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()
  if (field === 'vendor') {
    v = v.replace(/\b(inc|incorporated|corp|corporation|co|ltd|limited|llc|gmbh|systems|technologies|technology|electronics|international)\b/g, '').replace(/\s+/g, ' ').trim()
    if (/^(hp|hewlett packard)/.test(v)) v = 'hp'
  }
  return v
}
