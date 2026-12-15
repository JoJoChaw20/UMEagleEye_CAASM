// Refuses a deploy from the D1 migration branch unless the switch is approved.
//   node scripts/deploy-guard.mjs   (run first in every npm deploy script)
// This branch's build reads D1 and Vectorize, not Neon: deploying it to a Neon-era environment would be the switch.
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

export const GUARDED_BRANCH = 'd1-migration'

/** Null when the deploy may go ahead, else the refusal message. Pure: the branch and env are passed in. */
export function deployRefusal(branch, env) {
  if (branch !== GUARDED_BRANCH) return null
  if (env.D1_SWITCH_APPROVED === '1') return null
  return `Refusing to deploy from branch ${GUARDED_BRANCH}: this build uses D1 and Vectorize, so deploying it is the Neon to D1 switch. Set D1_SWITCH_APPROVED=1 only when the switch is approved.`
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  let branch = ''
  try { branch = execFileSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], { encoding: 'utf8' }).trim() } catch { /* not a git checkout: nothing to guard */ }
  const msg = deployRefusal(branch, process.env)
  if (msg) { console.error(msg); process.exit(1) }
}
