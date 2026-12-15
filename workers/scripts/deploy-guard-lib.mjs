// The deploy guard's rule, pure so a test can pass the branch and environment in.
export const GUARDED_BRANCH = 'd1-migration'

/** Null when the deploy may go ahead, else the refusal message. */
export function deployRefusal(branch, env) {
  if (branch !== GUARDED_BRANCH) return null
  if (env.D1_SWITCH_APPROVED === '1') return null
  return `Refusing to deploy from branch ${GUARDED_BRANCH}: this build uses D1 and Vectorize, so deploying it is the Neon to D1 switch. Set D1_SWITCH_APPROVED=1 only when the switch is approved.`
}
