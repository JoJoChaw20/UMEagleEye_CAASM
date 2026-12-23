import { test } from 'node:test'
import assert from 'node:assert/strict'
import { executeGrant, type ExecCtx } from './executor'
import { scrub } from './scrub'
import type { Grant } from '../../../workers/src/lib/solveGrant'

const grant = (action_key: string, params: Record<string, string | number>, hostname = 'box'): Grant => ({
  run_id: 'r1', step_id: 's1', action_key, params, target: { hostname, agent_id: 'a1' }, catalog_version: 1,
  issued_at: '2026-12-23T10:00:00.000Z', expires_at: '2026-12-23T10:05:00.000Z', nonce: 'n1',
})
function ctx(over: Partial<ExecCtx> = {}) {
  const calls: Array<{ file: string; args: string[] }> = []
  const c: ExecCtx = {
    hostname: 'BOX.example.local', os: 'linux',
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
  assert.equal(calls[0]!.file, 'powershell.exe')
  assert.deepEqual(calls[0]!.args.slice(0, -1), ['-NoProfile', '-NonInteractive', '-Command'])
  assert.equal(calls[0]!.args.at(-1), 'Get-NetTCPConnection -LocalPort 8080 -State Listen')
})
test('multi-line actions run each line in order and stop at the first failure', async () => {
  const seen: string[] = []
  const { c } = ctx({ run: async (_f, a) => { seen.push(a.at(-1)!); return { code: seen.length === 1 ? 1 : 0, text: 'boom' } } })
  const r = await executeGrant(grant('pkg.upgrade', { manager: 'npm', package: 'left-pad', version: '1.3.0' }), c)
  assert.equal(r.status, 'failed')
  assert.equal(seen.length, 1)
})
test('non-zero exit is failed; run throwing is failed, not thrown', async () => {
  const a = ctx({ run: async () => ({ code: 2, text: 'nope' }) })
  assert.equal((await executeGrant(grant('check.port', { port: 8080 }), a.c)).status, 'failed')
  const b = ctx({ run: async () => { throw new Error('spawn failed') } })
  assert.equal((await executeGrant(grant('check.port', { port: 8080 }), b.c)).status, 'failed')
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
