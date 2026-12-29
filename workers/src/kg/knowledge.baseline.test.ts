// Every security-baseline check (lib/baseline.ts) has knowledge-base guidance the chat can cite when an advisory
// lists it as failed. The advisory names a check by its label and what was found, so the search below uses the
// label and the expected value, the way knowledgeMessage searches the question plus the advisory text.
import test from 'node:test'
import assert from 'node:assert/strict'
import { RULES } from '../lib/baseline'
import { KNOWLEDGE, entryProblems, searchKnowledge } from './knowledge'

const OS_WORD = { windows: 'Windows', linux: 'Linux', macos: 'macOS' } as const

// The entries that fix each check. One of them must be in the top 5 for that check.
const COVER: Record<string, string[]> = {
  'win.updates_recent': ['kb-018'], 'win.auto_updates': ['kb-018'], 'win.os_supported': ['kb-018', 'kb-212'],
  'win.pw_length': ['kb-287'], 'win.pw_complexity': ['kb-287'], 'win.pw_max_age': ['kb-287'],
  'win.lockout_threshold': ['kb-083'], 'win.lockout_duration': ['kb-083'],
  'win.guest': ['kb-288'], 'win.admin_account': ['kb-288'], 'win.local_admins': ['kb-288'],
  'win.firewall_on': ['kb-021'], 'win.firewall_inbound': ['kb-021'],
  'win.bitlocker': ['kb-090'], 'win.secure_boot': ['kb-092'], 'win.tpm': ['kb-092'],
  'win.rdp': ['kb-081'], 'win.smb1': ['kb-024'], 'win.smb_signing': ['kb-283'], 'win.llmnr': ['kb-096'], 'win.winrm_basic': ['kb-097'],
  'win.uac': ['kb-093'], 'win.uac_secure_desktop': ['kb-093'], 'win.autorun': ['kb-094'], 'win.ps_logging': ['kb-095'],
  'win.antivirus': ['kb-023', 'kb-099', 'kb-219'], 'win.av_signatures': ['kb-099'], 'win.smartscreen': ['kb-098'],
  'win.audit_logon': ['kb-084'], 'win.security_log': ['kb-084', 'kb-221', 'kb-046'], 'win.time_sync': ['kb-284'],

  'linux.os_supported': ['kb-282'], 'linux.security_updates': ['kb-009', 'kb-010', 'kb-013'], 'linux.auto_updates': ['kb-010'],
  'linux.pw_length': ['kb-101'], 'linux.lockout': ['kb-102'], 'linux.pw_max_age': ['kb-279'], 'linux.empty_passwords': ['kb-278'],
  'linux.uid0': ['kb-103'], 'linux.root_locked': ['kb-103'], 'linux.sudo_users': ['kb-103'],
  'linux.firewall_on': ['kb-041', 'kb-042'], 'linux.default_incoming': ['kb-039', 'kb-041', 'kb-042'],
  'linux.disk_encryption': ['kb-091'], 'linux.secure_boot': ['kb-281'],
  'linux.ssh_root': ['kb-027', 'kb-085'], 'linux.ssh_empty': ['kb-027', 'kb-085'], 'linux.ssh_tries': ['kb-027', 'kb-085'],
  'linux.insecure_servers': ['kb-032'], 'linux.smb1': ['kb-024'], 'linux.remote_desktop': ['kb-030'],
  'linux.aslr': ['kb-272'], 'linux.ip_forward': ['kb-273'], 'linux.icmp_redirects': ['kb-273'], 'linux.mac': ['kb-044', 'kb-274'],
  'linux.aide': ['kb-275'], 'linux.shadow_perms': ['kb-280'],
  // Generic antivirus guidance (Defender-centred); no Linux-specific endpoint entry yet.
  'linux.endpoint_protection': ['kb-023', 'kb-099', 'kb-219'],
  'linux.auditd': ['kb-276'], 'linux.persistent_logs': ['kb-277'], 'linux.time_sync': ['kb-100'],

  'mac.updates_recent': ['kb-112'], 'mac.auto_updates': ['kb-112'], 'mac.os_supported': ['kb-112'],
  'mac.pw_length': ['kb-290'], 'mac.lockout': ['kb-290'], 'mac.pw_max_age': ['kb-290'],
  'mac.guest': ['kb-264'], 'mac.auto_login': ['kb-265'], 'mac.root_disabled': ['kb-267'], 'mac.local_admins': ['kb-289'],
  'mac.firewall_on': ['kb-263'], 'mac.stealth': ['kb-263'],
  'mac.filevault': ['kb-258'], 'mac.sip': ['kb-259'], 'mac.ssv': ['kb-260'],
  'mac.remote_login': ['kb-268'], 'mac.file_sharing': ['kb-268'], 'mac.remote_apple_events': ['kb-268'],
  'mac.screen_sharing': ['kb-268'], 'mac.internet_sharing': ['kb-268'], 'mac.smb_guest': ['kb-264'],
  'mac.system_prefs_admin': ['kb-291'], 'mac.sudo_timeout': ['kb-269'], 'mac.wake_for_network': ['kb-271'], 'mac.login_window': ['kb-266'],
  'mac.xprotect': ['kb-262'], 'mac.gatekeeper': ['kb-261'],
  'mac.auditd': ['kb-276', 'kb-046'], 'mac.network_time': ['kb-270'],
}

// Checks with no verified source page yet. Listed so a new check cannot go uncovered silently.
const KNOWN_GAPS = new Set(['linux.bootloader', 'mac.install_log'])

const checks = (['windows', 'linux', 'macos'] as const).flatMap(os =>
  (RULES[os] as unknown as { id: string; label: string; expected?: string }[]).map(r => ({ os, ...r })))

test('every baseline check is mapped to guidance or listed as a known gap', () => {
  assert.ok(checks.length >= 90, `got ${checks.length}`)
  for (const c of checks) assert.ok(COVER[c.id] || KNOWN_GAPS.has(c.id), `${c.id} has no knowledge-base mapping`)
  const ids = new Set(checks.map(c => c.id))
  for (const id of [...Object.keys(COVER), ...KNOWN_GAPS]) assert.ok(ids.has(id), `${id} is not a baseline check`)
})

test('every mapped entry exists', () => {
  const have = new Set(KNOWLEDGE.map(e => e.id))
  for (const [check, kbs] of Object.entries(COVER)) for (const id of kbs) assert.ok(have.has(id), `${check}: ${id} missing`)
})

test('the label and expected value of each failed check find its guidance in the top 5', () => {
  for (const c of checks) {
    const want = COVER[c.id]
    if (!want) continue
    const got = searchKnowledge(`${OS_WORD[c.os]} ${c.label} ${c.expected ?? ''}`, [], 5).map(e => e.id)
    assert.ok(want.some(id => got.includes(id)), `${c.id}: wanted one of ${want.join(', ')}, got ${got.join(', ')}`)
  }
})

test('the entries added for the baseline (kb-258 on) follow the knowledge-base rules', () => {
  const added = KNOWLEDGE.filter(e => Number(e.id.slice(3)) >= 258)
  assert.ok(added.length >= 30, `got ${added.length}`)
  for (const e of added) {
    assert.equal(entryProblems(e), null, e.id)
    assert.equal(e.reviewed, '2026-12-29', e.id)
  }
})

test('exposure findings without a baseline check find their guidance', () => {
  for (const [q, id] of [['HSTS and Content-Security-Policy headers missing on port 443', 'kb-285'],
    ['open DNS resolver answering recursive queries on port 53', 'kb-286'],
    ['SMB signing not required on file server port 445', 'kb-283']] as const)
    assert.ok(searchKnowledge(q, [], 5).some(e => e.id === id), q)
})
