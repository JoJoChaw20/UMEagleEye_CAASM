/**
 * The security baseline's checks mapped to BNM RMiT (lib/baseline.ts): PURE data.
 *
 * Three layers (docs/plans/2026-11-28-rmit-baseline.md §0): RMiT says what must be controlled, the CIS
 * Benchmarks give the setting each check tests, and UMEagleEye gives the score (passed ÷ judged against the
 * tenant's target). The score is never "% RMiT compliant": RMiT binds BNM-regulated financial institutions
 * and has no scoring; here it is the reference framework.
 *
 * Each check has one group (an RMiT requirement, or the general hardening paragraph 10.17(a)) and one or more
 * references. A reference is `direct` when the paragraph names this control, `supports` when the check is one
 * reasonable way to meet a broader paragraph. `ncii`: the paragraph is in Appendix 12, the NACSA Code of
 * Practice that binds only institutions designated National Critical Information Infrastructure.
 * Paragraphs are cited, never quoted. Tested by rmitMap.test.ts.
 */

export const RMIT_ISSUE = 'BNM RMiT (BNM/RH/PD 028-98), issued 25 September 2026'

export type RmitGroup = 'patches' | 'endpoint' | 'disk' | 'privilege' | 'passwords' | 'remote' | 'network' | 'logging' | 'hardening'

/** In the order the asset card and the dashboard show them; hardening (the general paragraph) last. */
export const RMIT_GROUPS: Record<RmitGroup, { title: string; paras: string; about: string }> = {
  patches: { title: 'Patches and supported systems', paras: '10.17(b)(c), 10.18', about: 'Patches applied in time; nothing on an operating system past its end of support' },
  endpoint: { title: 'Endpoint protection', paras: 'App 5 A.4(d)(f)', about: 'Protection against malware on every endpoint, kept current' },
  disk: { title: 'Disk encryption', paras: 'App 5 A.4(e)', about: 'Full disk encryption on every endpoint' },
  privilege: { title: 'Least privilege and accounts', paras: '10.54(b), 10.54(f)(iii)', about: 'Only the access each role needs; one credential per person, no shared or guest accounts' },
  passwords: { title: 'Passwords and sign-in', paras: '10.53; App 12 §15.3 (NCII)', about: 'Authentication of every user; password length, complexity and expiry' },
  remote: { title: 'Remote access', paras: 'App 5 A.3', about: 'Remote access only through secured, authenticated channels, and closed when not needed' },
  network: { title: 'Network protection', paras: 'App 5 A.1, 10.40', about: 'Traffic filtered at each zone; network services kept confidential and intact' },
  logging: { title: 'Logging and time', paras: '10.57(c), App 5 A.5', about: 'User activity logged for audit and investigation; clocks synchronised' },
  hardening: { title: 'Hardening baseline', paras: '10.17(a)', about: 'A current security baseline for hardening each system (RMiT leaves the settings to the institution)' },
}

export interface RmitRef { para: string; link: 'direct' | 'supports'; ncii?: true }
export interface RmitEntry { group: RmitGroup; refs: RmitRef[] }

const d = (para: string): RmitRef => ({ para, link: 'direct' })
const s = (para: string): RmitRef => ({ para, link: 'supports' })
const n = (ref: RmitRef): RmitRef => ({ ...ref, ncii: true })
const e = (group: RmitGroup, ...refs: RmitRef[]): RmitEntry => ({ group, refs })

// Shared entries, so the same control reads the same on every OS
const UPDATES = e('patches', d('10.17(b)'), s('10.18'))
const AUTO_UPDATES = e('patches', d('10.17(b)'))
const SUPPORTED = e('patches', d('10.17(c)'), s('10.17(d)'))
const PW_LENGTH = e('passwords', n(d('App 12 §15.3.2')), s('10.53'))
const PW_MAX_AGE = e('passwords', n(d('App 12 §15.3.1(a)')))
const LOCKOUT = e('passwords', s('10.53'))
const FIREWALL_ON = e('network', s('App 5 A.1'), n(s('App 12 §14.3.3(b)')))
const DENY_INBOUND = e('network', s('10.54(a)'), n(d('App 12 §14.3.3(b)')))
const SMB1 = e('network', s('10.17'))
const DISK = e('disk', d('App 5 A.4(e)'), s('App 5 B.1'))
const AUDIT = e('logging', d('10.57(c)'))
const TIME = e('logging', d('App 5 A.5'))
const HARDEN = e('hardening', d('10.17(a)'))
const FEW_ADMINS = e('privilege', d('10.54(b)'))
const NO_GUEST = e('privilege', d('10.54(f)(iii)'))
const REMOTE_OFF = e('remote', s('App 5 A.3(d)'))

export const RMIT_MAP: Record<string, RmitEntry> = {
  // ── Windows ──
  'win.updates_recent': UPDATES,
  'win.auto_updates': AUTO_UPDATES,
  'win.os_supported': SUPPORTED,
  'win.local_admins': FEW_ADMINS,
  'win.guest': NO_GUEST,
  'win.admin_account': e('privilege', s('10.54(f)(iii)')),
  'win.uac': e('privilege', s('10.54(b)')),
  'win.uac_secure_desktop': e('privilege', s('10.54(b)')),
  'win.pw_length': PW_LENGTH,
  'win.pw_complexity': e('passwords', n(d('App 12 §15.3.2'))),
  'win.pw_max_age': PW_MAX_AGE,
  'win.lockout_threshold': LOCKOUT,
  'win.lockout_duration': LOCKOUT,
  'win.rdp': e('remote', d('App 5 A.3'), s('10.54(f)(i)')),
  'win.winrm_basic': e('remote', s('App 5 A.3(b)')),
  'win.firewall_on': FIREWALL_ON,
  'win.firewall_inbound': DENY_INBOUND,
  'win.smb1': SMB1,
  'win.smb_signing': e('network', s('10.40')),
  'win.llmnr': e('network', s('10.40')),
  'win.antivirus': e('endpoint', d('App 5 A.4(d)')),
  'win.av_signatures': e('endpoint', s('App 5 A.4(d)'), n(d('App 12 §14.4.3'))),
  'win.smartscreen': e('endpoint', s('App 5 A.4(c)'), s('App 5 A.4(f)')),
  'win.bitlocker': DISK,
  'win.audit_logon': AUDIT,
  'win.security_log': e('logging', s('10.57(c)')),
  'win.ps_logging': e('logging', s('10.57(c)'), s('App 5 C.2(f)')),
  'win.time_sync': TIME,
  'win.secure_boot': HARDEN,
  'win.tpm': e('hardening', d('10.17(a)'), s('10.22')),
  'win.autorun': e('hardening', d('10.17(a)'), s('Appendix 1')),

  // ── Linux ──
  'linux.os_supported': SUPPORTED,
  'linux.security_updates': e('patches', d('10.17(b)'), s('10.18(b)')),
  'linux.auto_updates': AUTO_UPDATES,
  'linux.pw_length': PW_LENGTH,
  'linux.lockout': LOCKOUT,
  'linux.pw_max_age': PW_MAX_AGE,
  'linux.empty_passwords': e('privilege', d('10.53')),
  'linux.uid0': e('privilege', s('10.54(b)'), s('10.54(f)(iii)')),
  'linux.root_locked': e('privilege', s('10.54(f)(iii)')),
  'linux.sudo_users': FEW_ADMINS,
  'linux.firewall_on': FIREWALL_ON,
  'linux.default_incoming': DENY_INBOUND,
  'linux.insecure_servers': e('network', s('10.40'), n(s('App 12 §14.3.3(b)'))),
  'linux.smb1': SMB1,
  'linux.remote_desktop': REMOTE_OFF,
  'linux.ssh_root': e('remote', s('App 5 A.3'), s('10.54(f)(iii)')),
  'linux.ssh_empty': e('remote', s('App 5 A.3'), s('10.53')),
  'linux.ssh_tries': e('remote', s('App 5 A.3')),
  'linux.disk_encryption': DISK,
  'linux.secure_boot': HARDEN,
  'linux.bootloader': HARDEN,
  'linux.aslr': HARDEN,
  'linux.ip_forward': e('hardening', d('10.17(a)'), s('10.43')),
  'linux.icmp_redirects': HARDEN,
  'linux.mac': HARDEN,
  'linux.aide': e('hardening', d('10.17(a)'), s('11.9')),
  'linux.shadow_perms': HARDEN,
  'linux.endpoint_protection': e('endpoint', d('App 5 A.4(d)')),
  'linux.auditd': AUDIT,
  'linux.persistent_logs': e('logging', s('10.57(c)')),
  'linux.time_sync': TIME,

  // ── macOS ──
  'mac.updates_recent': UPDATES,
  'mac.auto_updates': AUTO_UPDATES,
  'mac.os_supported': SUPPORTED,
  'mac.guest': NO_GUEST,
  'mac.auto_login': e('privilege', d('10.53')),
  'mac.root_disabled': e('privilege', s('10.54(f)(iii)')),
  'mac.local_admins': FEW_ADMINS,
  'mac.system_prefs_admin': e('privilege', s('10.54(b)')),
  'mac.sudo_timeout': e('privilege', s('10.54(f)(i)')),
  'mac.pw_length': PW_LENGTH,
  'mac.lockout': LOCKOUT,
  'mac.pw_max_age': PW_MAX_AGE,
  'mac.firewall_on': FIREWALL_ON,
  'mac.stealth': e('network', n(s('App 12 §14.3.3(b)'))),
  'mac.internet_sharing': e('network', s('App 5 A.1')),
  'mac.smb_guest': e('network', s('10.54(a)')),
  'mac.file_sharing': e('network', s('10.54(a)')),
  'mac.screen_sharing': REMOTE_OFF,
  'mac.remote_login': e('remote', s('App 5 A.3')),
  'mac.remote_apple_events': REMOTE_OFF,
  'mac.xprotect': e('endpoint', d('App 5 A.4(d)'), n(d('App 12 §14.4.3'))),
  'mac.gatekeeper': e('endpoint', s('App 5 A.4(d)'), s('App 5 A.4(f)')),
  'mac.filevault': DISK,
  'mac.auditd': AUDIT,
  'mac.install_log': e('logging', s('10.57(c)')),
  'mac.network_time': TIME,
  'mac.sip': HARDEN,
  'mac.ssv': HARDEN,
  'mac.wake_for_network': HARDEN,
  'mac.login_window': HARDEN,
}

/** The RMiT entry of a check (hardening, 10.17(a), for a check not in the map: never left without one). */
export const rmitOf = (checkId: string): RmitEntry => RMIT_MAP[checkId] ?? HARDEN

/** "RMiT 10.54(b)", "NCII App 12 §15.3.2": how a reference is written in text (alerts, advisories, report). */
export const refText = (r: RmitRef): string => `${r.ncii ? 'NCII ' : 'RMiT '}${r.para}`
