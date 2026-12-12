// Deletes the newest export folder of a target, but only after d1:verify marked it verified.
//   npm run d1:cleanup -- staging
import { rmSync } from 'node:fs'
import { latestExportDir, readManifest, refuse, resolveTarget } from './common'

const { target } = resolveTarget(process.argv.slice(2))
const dir = latestExportDir(target)
if (readManifest(dir).verified !== true) refuse(`${dir} is not verified; run d1:verify first. Nothing deleted.`)
rmSync(dir, { recursive: true, force: true })
console.log(`deleted ${dir}`)
