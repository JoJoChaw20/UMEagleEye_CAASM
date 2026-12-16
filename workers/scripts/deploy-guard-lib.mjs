// The deploy guard's rule, pure so a test can pass the branch and environment in.
export const GUARDED_BRANCH = 'd1-migration'

/**
 * Null when the deploy may go ahead, else the refusal message.
 * A production deploy (target 'production') is refused on EVERY branch until D1_SWITCH_APPROVED=1: the code on main
 * uses D1 and Vectorize, so deploying it to production is the Neon to D1 switch, whichever branch it is run from.
 * Any other target (staging) is refused only on the d1-migration branch.
 */
export function deployRefusal(branch, env, target = 'staging') {
  if (env.D1_SWITCH_APPROVED === '1') return null
  if (target === 'production') {
    return 'Refusing to deploy to production: this build uses D1 and Vectorize, so deploying it is the Neon to D1 switch. Set D1_SWITCH_APPROVED=1 only when the production switch is approved.'
  }
  if (branch !== GUARDED_BRANCH) return null
  return `Refusing to deploy from branch ${GUARDED_BRANCH}: this build uses D1 and Vectorize, so deploying it is the Neon to D1 switch. Set D1_SWITCH_APPROVED=1 only when the switch is approved.`
}
