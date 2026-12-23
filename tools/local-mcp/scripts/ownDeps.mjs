// The packages the bundle takes from this folder's node_modules (esbuild alias), and a check that no other copy got in.
import { fileURLToPath } from 'node:url'

const own = (name) => fileURLToPath(new URL(`../node_modules/${name}`, import.meta.url))

/** Shared code under ../../workers/src imports these; resolve them here, never from workers/node_modules. */
export const OWN_DEPS = { zod: own('zod') }

/** Package folders in the bundle that are not under this folder's node_modules (metafile paths are relative to it). */
export function foreignPackages(metafile) {
  const out = new Set()
  for (const p of Object.keys(metafile.inputs)) {
    const i = p.lastIndexOf('node_modules/')
    if (i < 0) continue
    if (p.startsWith('node_modules/')) continue
    const rest = p.slice(i + 'node_modules/'.length).split('/')
    out.add(`${p.slice(0, i)}node_modules/${rest[0]?.startsWith('@') ? `${rest[0]}/${rest[1]}` : rest[0]}`)
  }
  return [...out]
}
