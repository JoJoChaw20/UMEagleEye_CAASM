/**
 * remediationCatalog.ts - PURE. The fixed set of automatic remediation actions, their risk,
 * and the lists of things automation must never touch. The model never picks from here;
 * only the step mapper (advisoryContent.ts) does.
 */

export type RemediationActionKey =
  | 'pkg.upgrade' | 'os.updates.apply' | 'service.stop_disable' | 'firewall.block_port'
  | 'app.uninstall' | 'check.version' | 'check.port' | 'check.service'

export const REMEDIATION_ACTIONS: Record<RemediationActionKey, {
  label: string; risk: 'low' | 'medium' | 'high'; rollback: 'auto' | 'none'; needsReboot: boolean
}> = {
  'pkg.upgrade':          { label: 'Upgrade a package',          risk: 'low',    rollback: 'auto', needsReboot: false },
  'os.updates.apply':     { label: 'Install Windows updates',    risk: 'medium', rollback: 'none', needsReboot: true },
  'service.stop_disable': { label: 'Stop and disable a service', risk: 'high',   rollback: 'auto', needsReboot: false },
  'firewall.block_port':  { label: 'Block an inbound port',      risk: 'medium', rollback: 'auto', needsReboot: false },
  'app.uninstall':        { label: 'Uninstall an application',   risk: 'high',   rollback: 'none', needsReboot: false },
  'check.version':        { label: 'Check a package version',    risk: 'low',    rollback: 'none', needsReboot: false },
  'check.port':           { label: 'Check a port',               risk: 'low',    rollback: 'none', needsReboot: false },
  'check.service':        { label: 'Check a service',            risk: 'low',    rollback: 'none', needsReboot: false },
}

export const PROTECTED_SERVICES: readonly string[] = [
  'eagleeye', 'EagleEyeAgent', 'MsMpEng', 'WinDefend', 'mpssvc', 'EventLog', 'wuauserv', 'sshd',
  'TermService', 'ufw', 'firewalld', 'auditd', 'rsyslog', 'systemd-journald', 'DNS', 'named', 'dhcpd', 'NTDS',
  // Debian name of sshd, and services that keep a machine reachable
  'ssh', 'NetworkManager', 'systemd-networkd', 'systemd-logind', 'dbus',
  // Windows: firewall engine, Defender for Endpoint and its network inspection, security center, Sysmon, EDR agents,
  // remote management, DHCP/DNS client, time, and the RPC/WMI/domain services the machine needs to stay managed
  'BFE', 'Sense', 'WdNisSvc', 'SecurityHealthService', 'wscsvc', 'Sysmon', 'Sysmon64', 'CSFalconService', 'SentinelAgent',
  'WinRM', 'Dhcp', 'Dnscache', 'W32Time', 'RpcSs', 'Winmgmt', 'Netlogon',
  // Linux: packet filters, MAC, intrusion and malware protection, logging, patching, EDR/inventory agents, time
  'nftables', 'iptables', 'ip6tables', 'netfilter-persistent', 'apparmor', 'fail2ban', 'syslog-ng', 'unattended-upgrades',
  'osqueryd', 'falcon-sensor', 'clamav-daemon', 'clamd', 'chronyd', 'chrony', 'ntpd', 'ntp', 'systemd-timesyncd',
  // G1: other names systemd answers to for the units above. `systemctl stop X` follows an Alias=, so each one stops a
  // protected service. Aliases holding a dot (dbus-org.freedesktop.*) are already refused by the unit-name rule.
  'syslog',                      // Alias=syslog.service of rsyslog.service and syslog-ng.service (Debian/Ubuntu)
  'messagebus',                  // the system bus (dbus) under its name on Gentoo/Alpine and older Fedora
  'dbus-broker', 'dbus-daemon',  // Fedora/Arch: the units behind the dbus.service alias
  'bind9',                       // Alias=bind9.service of named.service (Debian/Ubuntu)
  'ntpsec',                      // Debian 12+: ntpsec.service, with Alias=ntp.service ntpd.service
  'isc-dhcp-server',             // Debian/Ubuntu name of dhcpd, as ssh is of sshd
  // Not added: systemd-journald has no alias; crond/cron are not a logging or security control.
]
export const PROTECTED_PORTS: readonly number[] = [22, 3389, 53, 67, 68, 88, 389, 636, 443, 5985, 5986]
export const PROTECTED_APP_PATTERNS: readonly string[] = [
  'defender', 'antivirus', 'eagleeye', 'crowdstrike', 'sentinel', 'sophos', 'malwarebytes',
  // Wazuh security agent (WazuhSvc, wazuh-agent, wazuh-manager) and OSSEC, its older name (OssecSvc, ossec)
  'wazuh', 'ossec',
]

const PROTECTED_SERVICES_LC = new Set(PROTECTED_SERVICES.map(s => s.toLowerCase()))

/** A systemd unit "sshd.service" is the service "sshd". */
const unitBase = (name: unknown) => String(name ?? '').trim().toLowerCase().replace(/\.service$/, '')
/** An exact protected name, or any name holding a protected app pattern (SentinelOne, CrowdStrike..., case-insensitive). */
export function isProtectedService(name: unknown): boolean {
  const base = unitBase(name)
  return PROTECTED_SERVICES_LC.has(base) || isProtectedApp(base)
}
export function isProtectedPort(port: unknown): boolean {
  return PROTECTED_PORTS.includes(Number(port))
}
export function isProtectedApp(name: unknown): boolean {
  const s = String(name ?? '').toLowerCase()
  return PROTECTED_APP_PATTERNS.some(p => s.includes(p))
}

/** SBOM packageType -> package manager. Windows apps have no reliable mapping in this round. */
export const PACKAGE_MANAGER_FOR: Record<string, 'apt' | 'dnf' | 'apk' | 'pip' | 'npm' | 'winget'> = {
  deb: 'apt', rpm: 'dnf', apk: 'apk', python: 'pip', npm: 'npm',
}
