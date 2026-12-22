/**
 * Package knowledge applied by rules at ingest, for every tenant (docs/plans/2026-12-21-ai-alert-triage.md, step 6). PURE.
 *
 * src/data/packageTriage.json says, per source package, what a CVE in it needs to be reachable: a listening service,
 * real hardware, the running kernel, or a binary that holds the vulnerable code. It is built from the offline triage
 * runs (the lab dry run, then each session's knowledge_additions via `npm run ai-triage -- knowledge`) and reviewed in
 * the pull request like code.
 *
 * At ingest the planner checks the entry against what the device's own inventory says. Only when the condition is
 * CLEARLY not met does the alert get a provisional verdict: unlikely_on_this_host, medium confidence, run "rule". That
 * ranks it P4 (lib/alertRank.ts, the same as a medium AI verdict) with the reason shown; it never closes an alert. A
 * model verdict always wins over it, and it is worked out again on every scan, so it goes away when the host changes
 * (smbd starts listening, a new kernel boots). Never for an exploited package, one named by threat intel, or malware.
 *
 * Conservative on purpose: no inventory, no listening list, or a network listener whose program is unknown means the
 * condition cannot be ruled out, and nothing is said.
 */
import KNOWLEDGE from '../data/packageTriage.json'
import { cveSetHash, type Justification, type StoredTriage } from './aiTriage'

export const REACHABILITY = ['listener', 'parses_untrusted_input', 'local_only', 'kernel_driver', 'build_time', 'vm_hardware', 'initramfs_only'] as const
export type Reachability = typeof REACHABILITY[number]

export interface KnowledgeEntry {
  reachability: Reachability
  /** a listening service any of which makes it reachable: "port:445", "port:161/udp", "process:smbd" */
  needs?: string[] | null
  /** binaries of the source package that do not hold the vulnerable code ("linux-tools-*" matches a prefix) */
  binaries_without_vulnerable_code?: string[] | null
  note: string
  source: string
}
export type Knowledge = Record<string, KnowledgeEntry>

/** The facts of one device the rules read (from assets.endpoint_inventory); null where the inventory does not say. */
export interface HostFacts {
  platform: string | null
  virtual: boolean | null
  /** Linux: the running kernel release, e.g. 7.0.0-48-generic */
  runningKernel: string | null
  /** null: the inventory sent no listening list */
  listening: { port: number; protocol: string | null; process: string | null; localOnly: boolean }[] | null
}

export const RULE_RUN = 'rule'
export const RULE_MODEL = 'rules (packageTriage.json)'
export const isRuleTriage = (t: Pick<StoredTriage, 'run'> | null | undefined) => t?.run === RULE_RUN

const NEED = /^(port:\d{1,5}(\/(tcp|udp))?|process:[\w.+-]{1,64})$/
const MAX_NOTE = 160

/** One entry checked field by field (the shipped file in tests, a session's proposals in the script). */
export function parseEntry(raw: unknown): { entry: KnowledgeEntry } | { error: string } {
  if (!raw || typeof raw !== 'object') return { error: 'not an object' }
  const r = raw as Record<string, unknown>
  if (!(REACHABILITY as readonly unknown[]).includes(r.reachability)) return { error: `reachability "${String(r.reachability)}" is not allowed` }
  const list = (v: unknown, ok: (s: string) => boolean, what: string) => {
    // an empty list says the same as none (a session writes "needs": [] for a package with no listener)
    if (v == null || (Array.isArray(v) && v.length === 0)) return { value: null }
    if (!Array.isArray(v) || v.length > 20 || !v.every((s) => typeof s === 'string' && ok(s))) return { error: `${what} must be a list of up to 20 valid strings` }
    return { value: v as string[] }
  }
  const needs = list(r.needs, (s) => NEED.test(s), 'needs')
  if ('error' in needs) return { error: needs.error! }
  const bins = list(r.binaries_without_vulnerable_code, (s) => /^[a-z0-9][a-z0-9.+-]{0,80}\*?$/.test(s), 'binaries_without_vulnerable_code')
  if ('error' in bins) return { error: bins.error! }
  const note = typeof r.note === 'string' ? r.note.replace(/[\u0000-\u001f\u007f]/g, ' ').trim() : ''
  if (note.length < 10 || note.length > MAX_NOTE) return { error: `note must be 10-${MAX_NOTE} characters` }
  const source = typeof r.source === 'string' ? r.source.trim().slice(0, 120) : ''
  if (!source) return { error: 'source missing' }
  return { entry: { reachability: r.reachability as Reachability, needs: needs.value, binaries_without_vulnerable_code: bins.value, note, source } }
}

export const isKnowledgeKey = (k: string) => /^[a-z]+::[\w.+@/-]{1,120}$/.test(k)

/** The shipped knowledge file (src/data/packageTriage.json). */
export const PACKAGE_KNOWLEDGE: Knowledge = (KNOWLEDGE as { packages: Knowledge }).packages

const VIRTUAL = /vmware|virtualbox|innotek|qemu|kvm|xen|parallels|bochs|hyper-v|virtual machine|virtual platform/i

/** HostFacts from the inventory fields the planner loads (services/packageAlerts.ts planSettings). */
export function hostFacts(inv: { platform?: unknown; formFactor?: unknown; manufacturer?: unknown; model?: unknown; osBuild?: unknown; listening?: unknown } | null): HostFacts | null {
  if (!inv) return null
  const str = (v: unknown) => (typeof v === 'string' && v.trim() ? v.trim() : null)
  const platform = str(inv.platform)?.toLowerCase() ?? null
  const hw = [str(inv.manufacturer), str(inv.model)].filter(Boolean).join(' ')
  const formFactor = str(inv.formFactor)?.toLowerCase() ?? null
  const virtual = formFactor === 'virtual' || VIRTUAL.test(hw) ? true : formFactor || hw ? false : null
  const listening = Array.isArray(inv.listening)
    ? inv.listening.flatMap((l) => {
        const e = (l ?? {}) as Record<string, unknown>
        const port = Number(e.port)
        if (!Number.isInteger(port) || port <= 0 || port > 65535) return []
        const proto = str(e.protocol ?? e.proto)?.toLowerCase() ?? null
        return [{ port, protocol: proto, process: str(e.process)?.replace(/\.exe$/i, '').toLowerCase() ?? null, localOnly: e.local_only === true }]
      })
    : null
  return { platform, virtual, runningKernel: platform === 'linux' ? str(inv.osBuild) : null, listening }
}

const matchesBinary = (name: string, patterns: string[]) =>
  patterns.some((p) => (p.endsWith('*') ? name.startsWith(p.slice(0, -1)) : name === p))
/** "7.0.0-48" from linux-image-7.0.0-48-generic, linux-modules-7.0.0-48-generic, 7.0.0-48-generic */
const kernelRelease = (s: string) => /(\d+\.\d+\.\d+-\d+)/.exec(s)?.[1] ?? null

/** What the condition of `needs` says on this host: met, clearly not met, or unknown. */
function needsState(needs: string[], host: HostFacts): 'met' | 'not_met' | 'unknown' {
  if (!host.listening) return 'unknown'
  const reachable = host.listening.filter((l) => !l.localOnly)
  const ports = needs.filter((n) => n.startsWith('port:')).map((n) => {
    const [port, proto] = n.slice(5).split('/')
    return { port: Number(port), proto: proto ?? null }
  })
  const procs = needs.filter((n) => n.startsWith('process:')).map((n) => n.slice(8).toLowerCase())
  if (reachable.some((l) => ports.some((p) => p.port === l.port && (!p.proto || !l.protocol || l.protocol.startsWith(p.proto))))) return 'met'
  if (reachable.some((l) => l.process && procs.includes(l.process))) return 'met'
  // a network listener whose program the agent could not name might be the service on another port
  if (procs.length > 0 && reachable.some((l) => !l.process)) return 'unknown'
  return 'not_met'
}

/** The reason and justification when the entry's condition is clearly not met on this host; null otherwise. */
export function checkEntry(entry: KnowledgeEntry, host: HostFacts, binaries: string[]): { reason: string; justification: Justification } | null {
  const noCode = entry.binaries_without_vulnerable_code ?? []
  const relevant = binaries.filter((b) => !matchesBinary(b, noCode))
  const shown = (xs: string[]) => (xs.length > 3 ? `${xs.slice(0, 3).join(', ')} +${xs.length - 3}` : xs.join(', '))
  // every installed binary of the source is one without the vulnerable code (bpftool from the kernel source)
  if (noCode.length > 0 && binaries.length > 0 && relevant.length === 0) {
    return { justification: 'vulnerable_code_not_present', reason: `Installed: ${shown(binaries)}, without the vulnerable code: ${entry.note}` }
  }
  if (entry.reachability === 'vm_hardware' && host.virtual === true) {
    return { justification: 'component_not_present', reason: `Virtual machine, so the hardware this needs is absent: ${entry.note}` }
  }
  if (entry.reachability === 'kernel_driver' && host.runningKernel && relevant.length > 0) {
    const running = kernelRelease(host.runningKernel)
    const releases = relevant.map(kernelRelease)
    if (running && releases.every((r) => r !== null && r !== running)) {
      return { justification: 'vulnerable_code_not_in_execute_path',
        reason: `Kernel ${shown([...new Set(releases as string[])])} is installed but not running (running ${host.runningKernel}); apt autoremove removes it` }
    }
  }
  if (entry.needs?.length && needsState(entry.needs, host) === 'not_met') {
    const what = entry.needs.map((n) => n.replace(/^port:/, 'port ').replace(/^process:/, ''))
    return { justification: 'vulnerable_code_not_in_execute_path', reason: `Nothing reachable from the network on ${shown(what)}: ${entry.note}` }
  }
  return null
}

/**
 * The provisional verdict of one package alert, or null. `key` is the alert's packageKey (type::source), `binaries`
 * the installed binary packages behind it, `cveIds` its live CVEs. `previous` keeps the time of an unchanged verdict.
 */
export function ruleTriage(input: {
  key: string
  binaries: string[]
  cveIds: string[]
  urgent: boolean
  host: HostFacts | null
  knowledge?: Knowledge
  at: string
  previous?: StoredTriage | null
}): StoredTriage | null {
  if (input.urgent || !input.host) return null
  const entry = (input.knowledge ?? PACKAGE_KNOWLEDGE)[input.key]
  if (!entry) return null
  const hit = checkEntry(entry, input.host, input.binaries)
  if (!hit) return null
  const reason = hit.reason.slice(0, 200)
  const input_hash = cveSetHash(input.cveIds)
  const prev = input.previous && isRuleTriage(input.previous) && input.previous.reason === reason && input.previous.input_hash === input_hash ? input.previous : null
  return {
    exploitability: 'unlikely_on_this_host', justification: hit.justification, confidence: 'medium', reason,
    model: RULE_MODEL, run: RULE_RUN, at: prev?.at ?? input.at, input_hash, cve_count: new Set(input.cveIds).size, closed: false,
  }
}
