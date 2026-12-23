import test from 'node:test'
import assert from 'node:assert/strict'
import { commandForAction, ROUND1_ACTIONS } from './remediationCommands'

/** G3: resolve once, then refuse a display name (Get-Service -Name also matches display names) before acting on $s. */
const WIN_GUARD = (n: string) => `$s = Get-Service -Name '${n}' -ErrorAction Stop; if ($s.Name -ne '${n}') { throw 'Service name did not match exactly.' }`

test('six round-1 actions', () => {
  assert.deepEqual([...ROUND1_ACTIONS].sort(), ['check.port', 'check.service', 'check.version', 'firewall.block_port', 'pkg.upgrade', 'service.stop_disable'])
})

test('firewall.block_port linux and windows', () => {
  assert.deepEqual(commandForAction('firewall.block_port', { port: 8080 }, 'linux'),
    { run: ['sudo ufw deny in 8080/tcp'], rollback: 'sudo ufw delete deny in 8080/tcp' })
  assert.deepEqual(commandForAction('firewall.block_port', { port: 8080 }, 'windows'), {
    run: ['New-NetFirewallRule -DisplayName "EagleEye block 8080" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Block'],
    rollback: 'Remove-NetFirewallRule -DisplayName "EagleEye block 8080"',
  })
})

test('firewall.block_port honours the protocol', () => {
  const run = (protocol: unknown, os: 'linux' | 'windows') => commandForAction('firewall.block_port', { port: 5353, ...(protocol === undefined ? {} : { protocol }) } as never, os)
  for (const proto of ['tcp', 'TCP', undefined]) {
    assert.deepEqual(run(proto, 'linux'), { run: ['sudo ufw deny in 5353/tcp'], rollback: 'sudo ufw delete deny in 5353/tcp' })
    assert.deepEqual(run(proto, 'windows'), {
      run: ['New-NetFirewallRule -DisplayName "EagleEye block 5353" -Direction Inbound -Protocol TCP -LocalPort 5353 -Action Block'],
      rollback: 'Remove-NetFirewallRule -DisplayName "EagleEye block 5353"',
    })
  }
  for (const proto of ['udp', 'UDP', 'Udp']) {
    assert.deepEqual(run(proto, 'linux'), { run: ['sudo ufw deny in 5353/udp'], rollback: 'sudo ufw delete deny in 5353/udp' })
    assert.deepEqual(run(proto, 'windows'), {
      run: ['New-NetFirewallRule -DisplayName "EagleEye block 5353 udp" -Direction Inbound -Protocol UDP -LocalPort 5353 -Action Block'],
      rollback: 'Remove-NetFirewallRule -DisplayName "EagleEye block 5353 udp"',
    })
  }
  for (const proto of ['icmp', 'tcp;x', ' udp', 'tcp ', '', 17, null]) {
    for (const os of ['linux', 'windows'] as const) {
      const r = run(proto, os)
      assert.ok('refused' in r && /protocol/i.test(r.refused), `${String(proto)} ${os}`)
    }
  }
})

test('check.port and check.service', () => {
  assert.deepEqual(commandForAction('check.port', { port: 8080 }, 'linux'), { run: ['ss -ltn "sport = :8080"'], rollback: null })
  assert.deepEqual(commandForAction('check.port', { port: 8080 }, 'windows'), { run: ['Get-NetTCPConnection -LocalPort 8080 -State Listen'], rollback: null })
  assert.deepEqual(commandForAction('check.service', { service: 'nginx' }, 'linux'), { run: ['systemctl is-active nginx'], rollback: null })
  assert.deepEqual(commandForAction('check.service', { service: 'Spooler' }, 'windows'), {
    run: [`$s = Get-Service -Name 'Spooler' -ErrorAction Stop; if ($s.Name -ne 'Spooler') { throw 'Service name did not match exactly.' }; $s`], rollback: null })
})

test('service.stop_disable', () => {
  assert.deepEqual(commandForAction('service.stop_disable', { service: 'nginx' }, 'linux'), {
    run: ['sudo systemctl stop nginx && sudo systemctl disable nginx'], rollback: 'sudo systemctl enable nginx && sudo systemctl start nginx' })
  assert.deepEqual(commandForAction('service.stop_disable', { service: 'Spooler' }, 'windows'), {
    run: [`${WIN_GUARD('Spooler')}; Stop-Service -InputObject $s -ErrorAction Stop; Set-Service -InputObject $s -StartupType Disabled -ErrorAction Stop`],
    rollback: `${WIN_GUARD('Spooler')}; Set-Service -InputObject $s -StartupType Automatic -ErrorAction Stop; Start-Service -InputObject $s -ErrorAction Stop` })
})

test('G3: every Windows service line resolves the name once and refuses a display name before acting', () => {
  for (const service of ['Spooler', 'Workstation', 'Server', 'telnet.svc', 'a@b-cd']) {
    for (const key of ['service.stop_disable', 'check.service'] as const) {
      const r = commandForAction(key, { service }, 'windows')
      assert.ok('run' in r, `${key} ${service}`)
      assert.equal(r.run.length, 1)
      const line = r.run[0]!
      assert.ok(line.startsWith(`${WIN_GUARD(service)}; `), `${key} ${service}: the guard comes first`)
      // after the guard nothing looks the service up by name again: only the resolved object is used
      const rest = line.slice(WIN_GUARD(service).length)
      assert.ok(!/-Name\b/.test(rest), `${key} ${service}: no second lookup by name`)
      if (key === 'service.stop_disable') {
        assert.ok(rest.includes('Stop-Service -InputObject $s -ErrorAction Stop; Set-Service -InputObject $s -StartupType Disabled -ErrorAction Stop'))
        assert.ok(r.rollback?.startsWith(`${WIN_GUARD(service)}; `), 'the rollback is guarded too')
        assert.ok(!/-Name\b/.test(r.rollback!.slice(WIN_GUARD(service).length)))
      }
    }
  }
  // Linux is unchanged: systemd has no display names
  assert.deepEqual(commandForAction('check.service', { service: 'nginx' }, 'linux'), { run: ['systemctl is-active nginx'], rollback: null })
})

test('pkg.upgrade and check.version come from commandsFor', () => {
  assert.deepEqual(commandForAction('pkg.upgrade', { manager: 'apt', package: 'openssl', version: '3.0.2' }, 'linux'), {
    run: ['sudo apt update && sudo apt install --only-upgrade openssl'], rollback: null })
  assert.deepEqual(commandForAction('check.version', { package: 'openssl', package_type: 'deb' }, 'linux'), { run: ['dpkg -l openssl'], rollback: null })
  assert.deepEqual(commandForAction('check.version', { package: 'requests', package_type: 'python' }, 'windows'), { run: ['pip show requests'], rollback: null })
})

const refused = (r: unknown) => assert.ok(r && typeof r === 'object' && 'refused' in r && typeof (r as { refused: string }).refused === 'string', JSON.stringify(r))

test('refused: out of round-1 scope', () => {
  refused(commandForAction('os.updates.apply', { scope: 'kb', kb: 'KB1234567' }, 'windows'))
  refused(commandForAction('app.uninstall', { name: 'x' }, 'windows'))
})

test('refused: protected service and port', () => {
  for (const os of ['linux', 'windows'] as const) {
    refused(commandForAction('service.stop_disable', { service: 'sshd' }, os))
    refused(commandForAction('service.stop_disable', { service: 'WinDefend' }, os))
    refused(commandForAction('firewall.block_port', { port: 22 }, os))
    refused(commandForAction('firewall.block_port', { port: 3389 }, os))
  }
})

test('refused: shell characters and bad ports never reach a command', () => {
  for (const os of ['linux', 'windows'] as const) {
    refused(commandForAction('service.stop_disable', { service: 'x; rm -rf /' }, os))
    refused(commandForAction('check.service', { service: '$(whoami)' }, os))
    refused(commandForAction('check.service', { service: 'a b' }, os))
    for (const port of [0, 70000, '80 or 1', 1.5, -1, '']) refused(commandForAction('firewall.block_port', { port } as never, os))
    refused(commandForAction('check.port', { port: '80;ls' } as never, os))
    refused(commandForAction('check.version', { package: 'a;b', package_type: 'deb' }, os))
    refused(commandForAction('pkg.upgrade', { manager: 'apt', package: 'a b', version: '1' }, os))
  }
})

test('refused: unknown OS for OS-specific actions', () => {
  for (const [k, p] of [['check.port', { port: 80 }], ['check.service', { service: 'nginx' }], ['firewall.block_port', { port: 80 }],
    ['service.stop_disable', { service: 'nginx' }], ['pkg.upgrade', { manager: 'apt', package: 'openssl', version: '3.0.2' }]] as const) {
    const r = commandForAction(k, p as never, 'unknown'); refused(r)
    assert.match((r as { refused: string }).refused, /OS/)
  }
})

test('refused: systemd .service and ssh aliases of protected services (stop_disable)', () => {
  const names = ['sshd.service', 'SSHD.SERVICE', 'ssh', 'ssh.service', 'ufw.service', 'firewalld.service', 'auditd.service', 'rsyslog.service',
    'systemd-journald.service', 'eagleeye.service', 'NetworkManager', 'NetworkManager.service', 'systemd-networkd', 'systemd-networkd.service', 'dbus', 'dbus.service', 'systemd-logind']
  for (const os of ['linux', 'windows'] as const) for (const service of names) refused(commandForAction('service.stop_disable', { service }, os))
})

test('G1: systemd aliases and distro names of protected services are refused by stop_disable', () => {
  // rsyslog/syslog-ng declare Alias=syslog.service; dbus-broker/dbus-daemon carry the dbus.service alias, messagebus is
  // its name on other distros; named.service declares Alias=bind9.service; ntpsec declares Alias=ntp.service ntpd.service;
  // isc-dhcp-server is Debian's name for dhcpd
  const names = ['syslog', 'Syslog', 'syslog.service', 'SYSLOG.SERVICE', 'messagebus', 'messagebus.service', 'dbus-broker', 'dbus-broker.service',
    'dbus-daemon', 'bind9', 'bind9.service', 'ntpsec', 'ntpsec.service', 'isc-dhcp-server', 'isc-dhcp-server.service']
  for (const os of ['linux', 'windows'] as const) for (const service of names) {
    const r = commandForAction('service.stop_disable', { service }, os)
    refused(r)
    assert.match((r as { refused: string }).refused, /protected/, `${os} ${service}`)
  }
  // check.service stays read-only and allowed
  assert.ok('run' in commandForAction('check.service', { service: 'syslog' }, 'linux'))
})

test('Wazuh (and its older OSSEC name) is a security agent: stop_disable refuses it', () => {
  const names = ['WazuhSvc', 'wazuh-agent', 'wazuh-agent.service', 'ossec', 'OssecSvc', 'wazuh-manager']
  for (const os of ['linux', 'windows'] as const) for (const service of names) {
    const r = commandForAction('service.stop_disable', { service }, os)
    refused(r)
    assert.match((r as { refused: string }).refused, /protected/, `${os} ${service}`)
  }
  assert.ok('run' in commandForAction('check.service', { service: 'wazuh-agent' }, 'linux'), 'check.service stays allowed')
})

test('I2: security, logging, remote-access, network and time services are protected from stop_disable', () => {
  const windows = ['BFE', 'Sense', 'WdNisSvc', 'SecurityHealthService', 'wscsvc', 'Sysmon', 'Sysmon64', 'CSFalconService', 'SentinelAgent',
    'WinRM', 'Dhcp', 'Dnscache', 'W32Time', 'mpssvc', 'EventLog', 'bfe', 'WINRM']
  const linux = ['nftables', 'iptables', 'ip6tables', 'netfilter-persistent', 'apparmor', 'fail2ban', 'syslog-ng', 'unattended-upgrades', 'osqueryd',
    'falcon-sensor', 'clamav-daemon', 'chronyd', 'auditd', 'rsyslog', 'systemd-journald', 'systemd-timesyncd', 'nftables.service', 'Fail2Ban.service']
  for (const service of windows) refused(commandForAction('service.stop_disable', { service }, 'windows'))
  for (const service of linux) refused(commandForAction('service.stop_disable', { service }, 'linux'))
})

test('I2: a service whose name contains a protected app pattern is refused (case-insensitive substring)', () => {
  const names = ['SentinelOne', 'SentinelHelperService', 'CrowdStrikeUpdater', 'MyDefenderSvc', 'sophos-av', 'SAVService-Sophos', 'MBAMService-malwarebytes',
    'eagleeye-updater', 'AcmeAntivirus']
  for (const os of ['linux', 'windows'] as const) for (const service of names) {
    const r = commandForAction('service.stop_disable', { service }, os)
    refused(r)
    assert.match((r as { refused: string }).refused, /protected/, `${os} ${service}`)
  }
  // a plain service is still allowed
  assert.ok('run' in commandForAction('service.stop_disable', { service: 'telnetd' }, 'linux'))
  assert.ok('run' in commandForAction('service.stop_disable', { service: 'Spooler' }, 'windows'))
})

test('I2: on Windows a failed Stop-Service stops the line before the disable (-ErrorAction Stop on both)', () => {
  const r = commandForAction('service.stop_disable', { service: 'Spooler' }, 'windows')
  assert.ok('run' in r)
  assert.deepEqual(r.run, [`${WIN_GUARD('Spooler')}; Stop-Service -InputObject $s -ErrorAction Stop; Set-Service -InputObject $s -StartupType Disabled -ErrorAction Stop`])
})

test('check.service stays read-only and allowed for a protected service', () => {
  assert.deepEqual(commandForAction('check.service', { service: 'sshd.service' }, 'linux'), { run: ['systemctl is-active sshd.service'], rollback: null })
})

test('linux: only a bare or .service unit name is accepted', () => {
  for (const action of ['service.stop_disable', 'check.service'] as const) {
    for (const service of ['ssh.socket', 'sshd.socket', 'sshd@1.service', 'sshd@.service', 'sshd.service.service', 'sshd.', 'foo.target', 'foo.timer', 'x.y.service', 'a.mount', 'b.path', 'c.slice', 'd.scope']) {
      const r = commandForAction(action, { service }, 'linux'); refused(r)
      assert.match((r as { refused: string }).refused, /service name/i, service)
    }
  }
  for (const service of ['nginx', 'nginx.service', 'NGINX.SERVICE', 'apache2', 'systemd-resolved', 'docker'])
    assert.ok('run' in commandForAction('service.stop_disable', { service }, 'linux'), service)
  assert.ok('run' in commandForAction('check.service', { service: 'nginx.service' }, 'linux'))
})

test('package names that are URLs, paths or git specs are refused (argument injection)', () => {
  const bad: Array<[string, Record<string, string>]> = [
    ['pkg.upgrade', { manager: 'pip', package: 'https://evil.example/p.tar.gz', version: 'x' }],
    ['pkg.upgrade', { manager: 'pip', package: 'tmp/evil', version: 'latest' }],
    ['pkg.upgrade', { manager: 'npm', package: 'git+https://evil.example/x.git', version: '1.0' }],
    ['pkg.upgrade', { manager: 'apt', package: 'a:b', version: '1.0' }],
    ['pkg.upgrade', { manager: 'npm', package: '@scope/../x', version: '1.0' }],
    ['check.version', { package_type: 'python', package: 'https://evil.example/p.tar.gz' }],
    ['check.version', { package_type: 'npm', package: 'git+https://evil.example/x.git' }],
    ['check.version', { package_type: 'deb', package: 'tmp/evil' }],
  ]
  for (const os of ['linux', 'windows'] as const) {
    for (const [key, params] of bad) {
      assert.ok('refused' in commandForAction(key as never, params, os), `${os} ${key} ${JSON.stringify(params)}`)
    }
  }
})

test('a version that cleans to nothing, or is not a version, is refused', () => {
  for (const version of ['x', 'latest', 'git+https://evil.example/x', '1.0/../x', '1.0:2']) {
    assert.ok('refused' in commandForAction('pkg.upgrade', { manager: 'pip', package: 'requests', version }, 'linux'), version)
  }
})

test('legitimate package names still produce their lines', () => {
  assert.deepEqual(commandForAction('pkg.upgrade', { manager: 'npm', package: 'left-pad', version: '1.3.0' }, 'linux'),
    { run: ['npm install left-pad@1.3.0'], rollback: null })
  assert.deepEqual(commandForAction('pkg.upgrade', { manager: 'pip', package: 'Django', version: '4.2.1' }, 'linux'),
    { run: ['pip install --upgrade "Django>=4.2.1"'], rollback: null })
  assert.ok('run' in commandForAction('pkg.upgrade', { manager: 'apt', package: 'libssl3', version: '3.0.2-0ubuntu1' }, 'linux'))
  assert.ok('refused' in commandForAction('check.version', { package_type: 'npm', package: '@scope/name' }, 'linux'))
})

test('I4: npm and pip (and other project package) steps run in a project folder, never by the local tool', async () => {
  const { runsInProjectFolder } = await import('./remediationCommands')
  for (const manager of ['npm', 'pip']) assert.equal(runsInProjectFolder('pkg.upgrade', { manager, package: 'x', version: '1.0' }), true, manager)
  for (const manager of ['apt', 'dnf', 'apk']) assert.equal(runsInProjectFolder('pkg.upgrade', { manager, package: 'x', version: '1.0' }), false, manager)
  for (const package_type of ['npm', 'python', 'go-module', 'gem', 'nuget', 'rust-crate', 'php-composer'])
    assert.equal(runsInProjectFolder('check.version', { package_type, package: 'x' }), true, package_type)
  for (const package_type of ['deb', 'rpm', 'apk', 'DEB']) assert.equal(runsInProjectFolder('check.version', { package_type, package: 'x' }), false, package_type)
  for (const key of ['check.port', 'check.service', 'firewall.block_port', 'service.stop_disable'] as const)
    assert.equal(runsInProjectFolder(key, { manager: 'npm', package_type: 'npm' }), false, key)
})
