import test from 'node:test'
import assert from 'node:assert/strict'
import { runWranglerWith, type SpawnLike } from './runner'

test('runWranglerWith spawns node on wrangler.js with an argv array, no shell, safe env, and redacts output', () => {
  const calls: Array<{ cmd: string; args: string[]; opts: Record<string, unknown> }> = []
  const spawn: SpawnLike = (cmd, args, opts) => { calls.push({ cmd, args, opts }); return { status: 0, stdout: '[{"a":1}]', stderr: "boom 'secret value" } }
  const r = runWranglerWith(spawn, '/w', '/w/scripts/d1/wrangler.d1.toml', ['d1', 'execute', 'x y', '--local'], { PATH: 'p' })
  assert.equal(r.ok, true)
  assert.equal(r.raw, '[{"a":1}]')
  assert.ok(!r.out.includes('secret value'))
  assert.equal(calls.length, 1)
  assert.equal(calls[0]!.cmd, process.execPath)
  assert.deepEqual(calls[0]!.args.slice(1), ['d1', 'execute', 'x y', '--local', '--config', '/w/scripts/d1/wrangler.d1.toml'])
  assert.match(calls[0]!.args[0]!, /wrangler\.js$/)
  assert.notEqual(calls[0]!.opts.shell, true)
  assert.equal((calls[0]!.opts.env as Record<string, string>).WRANGLER_WRITE_LOGS, 'false')
})

test('runWranglerWith reports failure on a non-zero status or a spawn error', () => {
  assert.equal(runWranglerWith(() => ({ status: 1, stdout: '', stderr: 'x' }), '/w', '/c', []).ok, false)
  assert.equal(runWranglerWith(() => ({ status: null, stdout: '', stderr: '', error: new Error('ENOENT') }), '/w', '/c', []).ok, false)
})
