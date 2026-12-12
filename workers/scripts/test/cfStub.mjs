// esbuild plugin shared by run.mjs and one.mjs: the Workers runtime provides 'cloudflare:workers'; under node,
// tests that load the whole app (db/testing/appEnv.ts) get a stub.
export const cloudflareWorkersStub = {
  name: 'cloudflare-workers-stub',
  setup(b) {
    b.onResolve({ filter: /^cloudflare:workers$/ }, () => ({ path: 'cloudflare:workers', namespace: 'cf-stub' }))
    b.onLoad({ filter: /.*/, namespace: 'cf-stub' }, () => ({
      contents: 'export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env } }', loader: 'js' }))
  },
}
