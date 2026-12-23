// Bundles the local tool into one file: dist/eagleeye-local-mcp.mjs   (node build.mjs)
import { build } from 'esbuild'
import { fileURLToPath } from 'node:url'

await build({
  entryPoints: [fileURLToPath(new URL('./src/index.ts', import.meta.url))],
  outfile: fileURLToPath(new URL('./dist/eagleeye-local-mcp.mjs', import.meta.url)),
  bundle: true, platform: 'node', format: 'esm', target: 'node22', logLevel: 'info',
  banner: { js: '#!/usr/bin/env node\nimport { createRequire as __cr } from "node:module"; const require = __cr(import.meta.url);' },
})
