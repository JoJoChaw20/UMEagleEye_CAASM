// Bundles the local tool into one file: dist/eagleeye-local-mcp.mjs   (node build.mjs)
// Third-party packages come from this folder's own node_modules only (npm install here is enough; the workers
// folder needs no install): the shared catalog code under ../../workers/src imports zod, which is aliased here.
import { build } from 'esbuild'
import { fileURLToPath } from 'node:url'
import { OWN_DEPS, foreignPackages } from './scripts/ownDeps.mjs'

const here = fileURLToPath(new URL('.', import.meta.url))
const result = await build({
  entryPoints: [fileURLToPath(new URL('./src/index.ts', import.meta.url))],
  outfile: fileURLToPath(new URL('./dist/eagleeye-local-mcp.mjs', import.meta.url)),
  bundle: true, platform: 'node', format: 'esm', target: 'node22', logLevel: 'info',
  absWorkingDir: here, alias: OWN_DEPS, metafile: true,
  banner: { js: '#!/usr/bin/env node\nimport { createRequire as __cr } from "node:module"; const require = __cr(import.meta.url);' },
})
const foreign = foreignPackages(result.metafile)
if (foreign.length) {
  console.error(`The bundle took packages from outside tools/local-mcp/node_modules: ${foreign.join(', ')}. Add them to package.json and OWN_DEPS.`)
  process.exit(1)
}
