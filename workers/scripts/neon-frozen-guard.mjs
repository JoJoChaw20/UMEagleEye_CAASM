// Side-effect import: put `import '<path>/neon-frozen-guard.mjs'` first in a script that can write to Neon.
import { neonFrozenRefusal } from './neon-frozen-lib.mjs'

const msg = neonFrozenRefusal(process.env)
if (msg) { console.error(msg); process.exit(1) }
