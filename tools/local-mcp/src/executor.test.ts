import { test } from 'node:test'
import assert from 'node:assert/strict'
import { executeGrant, runLines, type ExecCtx } from './executor'
import { scrub } from './scrub'
import type { Grant } from '../../../workers/src/lib/solveGrant'

const grant = (action_key: string, params: Record<string, string | number>, hostname = 'box'): Grant => ({
  run_id: 'r1', step_id: 's1', action_key, params, target: { hostname, agent_id: 'a1' }, catalog_version: 1,
  issued_at: '2026-12-23T10:00:00.000Z', expires_at: '2026-12-23T10:05:00.000Z', nonce: 'n1',
})
function ctx(over: Partial<ExecCtx> = {}) {
  const calls: Array<{ file: string; args: string[] }> = []
  const c: ExecCtx = {
    hostname: 'BOX.example.local', os: 'linux', isElevated: true,
    run: async (file, args) => { calls.push({ file, args }); return { code: 0, text: 'ok' } },
    ...over,
  }
  return { c, calls }
}

test('wrong hostname is refused and nothing runs', async () => {
  const { c, calls } = ctx()
  const r = await executeGrant(grant('check.port', { port: 8080 }, 'other'), c)
  assert.equal(r.status, 'refused')
  assert.match(r.detail, /this is not your device/)
  assert.equal(calls.length, 0)
})
test('hostname compares case-insensitively on the short name', async () => {
  const { c, calls } = ctx({ hostname: 'Box' })
  const r = await executeGrant(grant('check.port', { port: 8080 }, 'box.corp.example'), c)
  assert.equal(r.status, 'done')
  assert.equal(calls.length, 1)
})
test('actions outside round 1 are refused', async () => {
  for (const key of ['os.updates.apply', 'app.uninstall', 'rm.everything']) {
    const { c, calls } = ctx()
    assert.equal((await executeGrant(grant(key, {}), c)).status, 'refused')
    assert.equal(calls.length, 0)
  }
})
test('protected services and ports are refused', async () => {
  for (const [key, params] of [
    ['service.stop_disable', { service: 'sshd' }], ['service.stop_disable', { service: 'ssh.socket' }],
    ['firewall.block_port', { port: 22 }], ['firewall.block_port', { port: 443 }],
  ] as const) {
    const { c, calls } = ctx()
    assert.equal((await executeGrant(grant(key, { ...params }), c)).status, 'refused', `${key} ${JSON.stringify(params)}`)
    assert.equal(calls.length, 0)
  }
})
test('bad params and shell metacharacters are refused before run is called', async () => {
  const bad: Array<[string, Record<string, string | number>]> = [
    ['check.port', { port: 'abc' }], ['check.port', { port: 70000 }], ['check.port', { port: '80; rm -rf /' }],
    ['check.service', { service: 'nginx; reboot' }], ['check.service', { service: 'a b' }],
    ['service.stop_disable', { service: '$(reboot)' }], ['service.stop_disable', { service: 'x`id`' }],
    ['pkg.upgrade', { manager: 'apt', package: 'curl && reboot', version: '1.0' }],
    ['pkg.upgrade', { manager: 'apt', package: 'curl', version: '1.0|sh' }],
    ['check.version', { package_type: 'deb', package: 'curl;id' }],
  ]
  for (const [key, params] of bad) {
    for (const os of ['linux', 'windows'] as const) {
      const { c, calls } = ctx({ os })
      assert.equal((await executeGrant(grant(key, params), c)).status, 'refused', `${os} ${key} ${JSON.stringify(params)}`)
      assert.equal(calls.length, 0)
    }
  }
})
test('unknown OS is refused', async () => {
  const { c, calls } = ctx({ os: 'unknown' })
  assert.equal((await executeGrant(grant('check.port', { port: 8080 }), c)).status, 'refused')
  assert.equal(calls.length, 0)
})
test('valid check.port runs once as argv, no shell string built from the grant (linux)', async () => {
  const { c, calls } = ctx()
  const r = await executeGrant(grant('check.port', { port: 8080 }), c)
  assert.equal(r.status, 'done')
  assert.equal(calls.length, 1)
  assert.equal(calls[0]!.file, '/bin/sh')
  assert.deepEqual(calls[0]!.args, ['-c', 'ss -ltn "sport = :8080"'])
})
test('valid check.port on windows uses PowerShell argv', async () => {
  const { c, calls } = ctx({ os: 'windows' })
  await executeGrant(grant('check.port', { port: 8080 }), c)
  assert.match(calls[0]!.file, /System32.WindowsPowerShell.v1.0.powershell\.exe$/)
  assert.deepEqual(calls[0]!.args.slice(0, -1), ['-NoProfile', '-NonInteractive', '-Command'])
  assert.equal(calls[0]!.args.at(-1), 'Get-NetTCPConnection -LocalPort 8080 -State Listen')
})
test('multi-line: the second line never runs after the first fails (seam)', async () => {
  const seen: string[] = []
  const { c } = ctx({ run: async (_f, a) => { seen.push(a.at(-1)!); return { code: 1, text: 'boom' } } })
  const r = await runLines(grant('pkg.upgrade', { manager: 'apt', package: 'curl', version: '8.0.0' }), c, ['echo one', 'echo two'])
  assert.equal(r.status, 'failed')
  assert.deepEqual(seen, ['echo one'])
})
test('multi-line: all lines run in order when each succeeds', async () => {
  const seen: string[] = []
  const { c } = ctx({ run: async (_f, a) => { seen.push(a.at(-1)!); return { code: 0, text: 'ok' } } })
  const r = await runLines(grant('pkg.upgrade', { manager: 'apt', package: 'curl', version: '8.0.0' }), c, ['echo one', 'echo two'])
  assert.equal(r.status, 'done')
  assert.deepEqual(seen, ['echo one', 'echo two'])
})
test('pkg.upgrade argument injection (URL, path, git spec) is refused, run never called', async () => {
  const bad: Array<Record<string, string>> = [
    { manager: 'pip', package: 'https://evil.example/p.tar.gz', version: 'x' },
    { manager: 'pip', package: 'tmp/evil', version: 'latest' },
    { manager: 'npm', package: 'git+https://evil.example/x.git', version: '1.0' },
  ]
  for (const params of bad) for (const os of ['linux', 'windows'] as const) {
    const { c, calls } = ctx({ os })
    assert.equal((await executeGrant(grant('pkg.upgrade', params), c)).status, 'refused', `${os} ${JSON.stringify(params)}`)
    assert.equal(calls.length, 0)
  }
})
test('windows uses the absolute System32 powershell.exe path', async () => {
  const old = process.env.SystemRoot
  process.env.SystemRoot = 'C:\\Win'
  try {
    const { c, calls } = ctx({ os: 'windows' })
    await executeGrant(grant('check.port', { port: 8080 }), c)
    assert.equal(calls[0]!.file, 'C:\\Win\\System32\\WindowsPowerShell\\v1.0\\powershell.exe')
    delete process.env.SystemRoot
    const again = ctx({ os: 'windows' })
    await executeGrant(grant('check.port', { port: 8080 }), again.c)
    assert.equal(again.calls[0]!.file, 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe')
  } finally { if (old === undefined) delete process.env.SystemRoot; else process.env.SystemRoot = old }
})
test('linux sudo steps: stripped when elevated, refused (nothing runs) when not', async () => {
  const el = ctx({ isElevated: true })
  assert.equal((await executeGrant(grant('firewall.block_port', { port: 8080 }), el.c)).status, 'done')
  assert.deepEqual(el.calls[0]!.args, ['-c', 'ufw deny in 8080/tcp'])
  const st = ctx({ isElevated: true })
  await executeGrant(grant('service.stop_disable', { service: 'nginx' }), st.c)
  assert.deepEqual(st.calls[0]!.args, ['-c', 'systemctl stop nginx && systemctl disable nginx'])
  const no = ctx({ isElevated: false })
  const r = await executeGrant(grant('firewall.block_port', { port: 8080 }), no.c)
  assert.equal(r.status, 'refused')
  assert.match(r.detail, /start the local tool with sudo/)
  assert.equal(no.calls.length, 0)
  const pk = ctx({ isElevated: false })
  assert.equal((await executeGrant(grant('pkg.upgrade', { manager: 'apt', package: 'curl', version: '8.0.0' }), pk.c)).status, 'refused')
  assert.equal(pk.calls.length, 0)
  const chk = ctx({ isElevated: false })
  assert.equal((await executeGrant(grant('check.port', { port: 8080 }), chk.c)).status, 'done')
})
test('linux sudo stripping also applies after && (apt update && apt install)', async () => {
  const el = ctx({ isElevated: true })
  await executeGrant(grant('pkg.upgrade', { manager: 'apt', package: 'curl', version: '8.0.0' }), el.c)
  assert.doesNotMatch(el.calls[0]!.args[1]!, /sudo/)
})
test('windows service/firewall steps refused when not elevated, run when elevated', async () => {
  for (const [key, params] of [['firewall.block_port', { port: 8080 }], ['service.stop_disable', { service: 'Spooler' }]] as const) {
    const no = ctx({ os: 'windows', isElevated: false })
    const r = await executeGrant(grant(key, { ...params }), no.c)
    assert.equal(r.status, 'refused')
    assert.match(r.detail, /start the local tool as Administrator/)
    assert.equal(no.calls.length, 0)
    const yes = ctx({ os: 'windows', isElevated: true })
    assert.equal((await executeGrant(grant(key, { ...params }), yes.c)).status, 'done')
  }
  const chk = ctx({ os: 'windows', isElevated: false })
  assert.equal((await executeGrant(grant('check.service', { service: 'Spooler' }), chk.c)).status, 'done')
})
test('non-zero exit is failed; run throwing is failed, not thrown', async () => {
  // a change step (not a check): a non-zero exit is a failure. A check reports what it saw (I3, below).
  const a = ctx({ run: async () => ({ code: 2, text: 'nope' }) })
  assert.equal((await executeGrant(grant('firewall.block_port', { port: 8080 }), a.c)).status, 'failed')
  const b = ctx({ run: async () => { throw new Error('spawn failed') } })
  assert.equal((await executeGrant(grant('firewall.block_port', { port: 8080 }), b.c)).status, 'failed')
  const c = ctx({ run: async () => { throw new Error('spawn failed') } })
  assert.equal((await executeGrant(grant('check.port', { port: 8080 }), c.c)).status, 'failed')
})
test('detail is at most 200 chars and scrubbed', async () => {
  const text = `Bearer abc.def-123 ${'a1b2c3d4'.repeat(6)} ${'x'.repeat(400)}`
  const { c } = ctx({ run: async () => ({ code: 0, text }) })
  const r = await executeGrant(grant('check.port', { port: 8080 }), c)
  assert.ok(r.detail.length <= 200)
  assert.match(r.detail, /\[hidden\]/)
  assert.doesNotMatch(r.detail, /Bearer|a1b2c3d4a1b2c3d4/)
})
test('scrub hides bearer tokens, hex and base64 runs; keeps short words', () => {
  assert.equal(scrub('Bearer eyJhbGciOi.x'), '[hidden]')
  assert.equal(scrub('key=' + 'f'.repeat(32)), 'key=[hidden]')
  assert.equal(scrub('tok QWxhZGRpbjpvcGVuIHNlc2FtZQ== end'), 'tok [hidden] end')
  assert.equal(scrub('LISTEN 0 128 0.0.0.0:8080'), 'LISTEN 0 128 0.0.0.0:8080')
  assert.equal(scrub('ab '.repeat(200)).length, 200)
})
test('I4: npm and pip upgrades and version checks are refused (they act on a project folder), run never called', async () => {
  const cases: Array<[string, Record<string, string | number>]> = [
    ['pkg.upgrade', { manager: 'npm', package: 'lodash', version: '4.17.21' }],
    ['pkg.upgrade', { manager: 'pip', package: 'requests', version: '2.32.0' }],
    ['check.version', { package_type: 'npm', package: 'lodash' }],
    ['check.version', { package_type: 'python', package: 'requests' }],
  ]
  for (const [key, params] of cases) for (const os of ['linux', 'windows'] as const) {
    const { c, calls } = ctx({ os })
    const r = await executeGrant(grant(key, params), c)
    assert.equal(r.status, 'refused', `${os} ${key} ${JSON.stringify(params)}`)
    assert.equal(r.detail, 'Run this in the project folder by hand.')
    assert.equal(calls.length, 0)
  }
  const apt = ctx()
  assert.equal((await executeGrant(grant('pkg.upgrade', { manager: 'apt', package: 'curl', version: '8.0.0' }), apt.c)).status, 'done')
  const deb = ctx()
  assert.equal((await executeGrant(grant('check.version', { package_type: 'deb', package: 'curl' }), deb.c)).status, 'done')
})
test('I3: a check that ran reports done whatever its exit code, with what it saw in the detail', async () => {
  const cases: Array<[string, Record<string, string | number>, 'linux' | 'windows', number, string, RegExp]> = [
    ['check.port', { port: 8080 }, 'windows', 1, '', /not listening/i],             // Get-NetTCPConnection on a closed port
    ['check.port', { port: 8080 }, 'linux', 1, '', /not listening/i],
    ['check.service', { service: 'telnetd' }, 'linux', 3, 'inactive', /not running/i], // systemctl is-active: inactive
    ['check.service', { service: 'Telnet' }, 'windows', 1, 'Cannot find any service', /not running or not found/i],
    ['check.version', { package_type: 'deb', package: 'curl' }, 'linux', 1, 'no packages found', /not installed/i],
  ]
  for (const [key, params, os, code, text, seen] of cases) {
    const { c } = ctx({ os, run: async () => ({ code, text }) })
    const r = await executeGrant(grant(key, params), c)
    assert.equal(r.status, 'done', `${os} ${key} exit ${code}`)
    assert.match(r.detail, seen, `${os} ${key}`)
    assert.match(r.detail, new RegExp(`exit ${code}`))
  }
  const ok = ctx({ run: async () => ({ code: 0, text: 'active' }) })
  const r = await executeGrant(grant('check.service', { service: 'nginx' }), ok.c)
  assert.deepEqual(r, { status: 'done', detail: 'active' })
})
test('I3: a check that timed out is failed', async () => {
  const { c } = ctx({ run: async () => ({ code: 124, text: 'timed out', timedOut: true }) })
  const r = await executeGrant(grant('check.port', { port: 8080 }), c)
  assert.equal(r.status, 'failed')
  assert.match(r.detail, /timed out/i)
})
test('M5: pkg.upgrade gets 600 s, every other action 120 s', async () => {
  const seen: Array<number | undefined> = []
  const run = (async (_f: string, _a: string[], o?: { timeoutMs?: number }) => { seen.push(o?.timeoutMs); return { code: 0, text: 'ok' } }) as ExecCtx['run']
  await executeGrant(grant('pkg.upgrade', { manager: 'apt', package: 'curl', version: '8.0.0' }), ctx({ run }).c)
  await executeGrant(grant('check.port', { port: 8080 }), ctx({ run }).c)
  await executeGrant(grant('firewall.block_port', { port: 8080 }), ctx({ run }).c)
  await executeGrant(grant('service.stop_disable', { service: 'nginx' }), ctx({ run }).c)
  assert.deepEqual(seen, [600_000, 120_000, 120_000, 120_000])
})
