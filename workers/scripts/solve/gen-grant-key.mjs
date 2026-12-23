// Makes the Ed25519 key pair that signs Solve grants (routes/solve.ts, lib/solveGrant.ts).
// The private key (PKCS8 PEM) is written to the file you name and never printed; the file must not exist yet.
// Only the public key (SPKI PEM) is printed. Then, by the owner, for one environment at a time:
//   node scripts/solve/gen-grant-key.mjs <private-key-file>
//   npx wrangler secret put SOLVE_GRANT_PRIVATE_KEY --env <env>  < <private-key-file>
//   set SOLVE_GRANT_PUBLIC_KEY to the printed public key, then delete the private key file
import { writeFileSync } from 'node:fs'

const file = process.argv[2]
if (!file || process.argv.length > 3) {
  console.error('Usage: node scripts/solve/gen-grant-key.mjs <private-key-file>')
  process.exit(2)
}

const pem = (label, buf) =>
  `-----BEGIN ${label}-----\n${Buffer.from(buf).toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`

const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
const privatePem = pem('PRIVATE KEY', await crypto.subtle.exportKey('pkcs8', kp.privateKey))
const publicPem = pem('PUBLIC KEY', await crypto.subtle.exportKey('spki', kp.publicKey))

try {
  // 'wx': refuse to overwrite an existing file; 0600 where the file system supports modes (not on Windows)
  writeFileSync(file, privatePem, { flag: 'wx', mode: 0o600 })
} catch (err) {
  console.error(err && err.code === 'EEXIST' ? `${file} already exists; not overwritten.` : `Could not write ${file}: ${err && err.code ? err.code : 'error'}`)
  process.exit(1)
}
console.error(`Private key written to ${file} (not shown). Public key:`)
process.stdout.write(publicPem)
