import { drizzle, type DrizzleD1Database } from 'drizzle-orm/d1'
import * as schema from './schema.d1'
import { addDbWait } from '../kg/perf'

export type DB = DrizzleD1Database<typeof schema>

// Time spent waiting on the database, added to the request that asked (kg/perf.ts keeps it per request).
async function timed<T>(p: Promise<T>): Promise<T> {
  const start = performance.now()
  try {
    return await p
  } finally {
    addDbWait(performance.now() - start)
  }
}

// Wraps a statement so its queries are timed; batch() unwraps back to the real statements.
class TimedStatement {
  constructor(readonly inner: D1PreparedStatement) {}
  bind(...values: unknown[]) { return new TimedStatement(this.inner.bind(...values)) }
  first(column?: string) { return timed(column === undefined ? this.inner.first() : this.inner.first(column)) }
  all() { return timed(this.inner.all()) }
  run() { return timed(this.inner.run()) }
  raw(opts?: { columnNames?: boolean }) { return timed(opts ? this.inner.raw(opts as { columnNames: true }) : this.inner.raw()) }
}

export function timedBinding(binding: D1Database): D1Database {
  return {
    prepare: (sql: string) => new TimedStatement(binding.prepare(sql)),
    batch: (stmts: TimedStatement[]) => timed(binding.batch(stmts.map((s) => s.inner))),
    exec: (sql: string) => timed(binding.exec(sql)),
  } as unknown as D1Database
}

// D1 is the application database: every route, queue and cron job reads and writes through the DB binding.
export function getDb(env: { DB: D1Database }): DB {
  return drizzle(timedBinding(env.DB), { schema })
}
