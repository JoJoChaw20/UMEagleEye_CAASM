import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { realRun } from './server'

// M5: on timeout the whole process tree goes, not just the shell (apt/dnf/winget run as grandchildren).
test('M5: a timed-out command is reported timed out and its child processes are killed too', { timeout: 20_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'realrun-'))
  const marker = join(dir, 'grandchild-survived')
  try {
    // the child starts a grandchild that writes the marker after 2 s, then the child waits forever
    const grandchild = `setTimeout(() => require('fs').writeFileSync(${JSON.stringify(marker)}, 'x'), 2000)`
    const child = `require('child_process').spawn(process.execPath, ['-e', ${JSON.stringify(grandchild)}], { stdio: 'ignore' }); setInterval(() => {}, 1000)`
    const started = Date.now()
    const r = await realRun(process.execPath, ['-e', child], { timeoutMs: 700 })
    assert.equal(r.timedOut, true)
    assert.ok(Date.now() - started < 8000, 'returned soon after the timeout')
    await new Promise((res) => setTimeout(res, 3000))
    assert.equal(existsSync(marker), false, 'the grandchild was killed with its parent')
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('M5: a command that cannot be started throws (so a check never reads it as "ran")', async () => {
  await assert.rejects(realRun(join(tmpdir(), 'no-such-program-eagleeye.exe'), []))
})

test('realRun returns the exit code and output of a normal command', async () => {
  const r = await realRun(process.execPath, ['-e', "process.stdout.write('hi'); process.exit(3)"])
  assert.equal(r.code, 3)
  assert.equal(r.text, 'hi')
  assert.ok(!r.timedOut)
})
