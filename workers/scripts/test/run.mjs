// Runs the pure-logic unit tests (src/**/*.test.ts): each is bundled with esbuild and
// run with Node's test runner. Worker routes are checked on staging, not here.
//   npm test
import { build } from 'esbuild'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { cloudflareWorkersStub } from './cfStub.mjs'

const root = new URL('../../', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')
const find = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
  e.isDirectory() ? find(join(dir, e.name)) : e.name.endsWith('.test.ts') ? [join(dir, e.name)] : [])
const tests = find(join(root, 'src'))
const out = mkdtempSync(join(tmpdir(), 'eagleeye-tests-'))
try {
  const files = []
  for (const file of tests) {
    const target = join(out, relative(join(root, 'src'), file).replace(/[\/]/g, '_').replace(/\.ts$/, '.mjs'))
    await build({ entryPoints: [file], bundle: true, platform: 'node', format: 'esm', outfile: target, logLevel: 'error', plugins: [cloudflareWorkersStub],
      banner: { js: "import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" } })
    files.push(target)
  }
  // Node 22 prints "ExperimentalWarning: SQLite is an experimental feature" through console.error on the
  // first node:sqlite use; tests that assert no console.error (db/testing/pending.ts catchErrors) would
  // catch it and fail depending on the Node version, so the warning is turned off for the test run.
  const result = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', '--test', ...files], { stdio: 'inherit' })
  process.exitCode = result.status ?? 1
} finally {
  rmSync(out, { recursive: true, force: true })
}
