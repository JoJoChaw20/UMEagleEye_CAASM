// Refuses a deploy from the D1 migration branch unless the switch is approved (rule: deploy-guard-lib.mjs).
//   node scripts/deploy-guard.mjs [production]   (run first in every npm deploy script)
import { execFileSync } from 'node:child_process'
import { deployRefusal } from './deploy-guard-lib.mjs'

let branch = ''
try { branch = execFileSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], { encoding: 'utf8' }).trim() } catch { /* not a git checkout: nothing to guard */ }
const msg = deployRefusal(branch, process.env, process.argv[2] === 'production' ? 'production' : 'staging')
if (msg) { console.error(msg); process.exit(1) }
