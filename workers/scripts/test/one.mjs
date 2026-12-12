// Runs one unit test file: bundled with esbuild (same options as run.mjs) and run with Node's test runner.
//   node scripts/test/one.mjs src/kg/sections.test.ts
import { build } from 'esbuild'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { cloudflareWorkersStub } from './cfStub.mjs'

const file = process.argv[2]
if (!file) { console.error('usage: node scripts/test/one.mjs <path/to/file.test.ts>'); process.exit(2) }
const out = mkdtempSync(join(tmpdir(), 'eagleeye-test-'))
try {
  const target = join(out, 'one.mjs')
  await build({ entryPoints: [resolve(file)], bundle: true, platform: 'node', format: 'esm', outfile: target, logLevel: 'error', plugins: [cloudflareWorkersStub],
    banner: { js: "import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" } })
  const result = spawnSync(process.execPath, ['--test', target], { stdio: 'inherit' })
  process.exitCode = result.status ?? 1
} finally {
  rmSync(out, { recursive: true, force: true })
}
