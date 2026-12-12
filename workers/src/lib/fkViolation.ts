// Constraint errors, as Postgres (code 23xxx) and as SQLite/D1 ("UNIQUE constraint failed: users.email") word them.
// The driver and Drizzle wrap the error differently, so check the error, its cause, then the message of both.
type Wrapped = { code?: unknown; message?: unknown; cause?: Wrapped }

function chain(err: unknown): Wrapped[] {
  const out: Wrapped[] = []
  let e = err as Wrapped | null | undefined
  for (let i = 0; i < 4 && e !== null && typeof e === 'object'; i++) {
    out.push(e)
    e = e.cause
  }
  return out
}

const hasCode = (err: unknown, code: string) => chain(err).some((e) => e.code === code)
const hasText = (err: unknown, re: RegExp) => chain(err).some((e) => typeof e.message === 'string' && re.test(e.message))

// True when the error is a foreign key violation (Postgres 23503, SQLite "FOREIGN KEY constraint failed").
export function isFkViolation(err: unknown): boolean {
  if (err === null || typeof err !== 'object') return false
  return hasCode(err, '23503') || hasText(err, /violates foreign key constraint|23503|FOREIGN KEY constraint failed/i)
}

// True when the error is a unique violation (Postgres 23505, SQLite "UNIQUE constraint failed").
export function isUniqueViolation(err: unknown): boolean {
  if (err === null || typeof err !== 'object') return false
  return hasCode(err, '23505') || hasText(err, /duplicate key value violates unique constraint|UNIQUE constraint failed/i)
}

// True when the error is a NOT NULL violation (Postgres 23502, SQLite "NOT NULL constraint failed").
export function isNotNullViolation(err: unknown): boolean {
  if (err === null || typeof err !== 'object') return false
  return hasCode(err, '23502') || hasText(err, /violates not-null constraint|NOT NULL constraint failed/i)
}

// True when a unique violation is the one-Tenant-Superadmin-per-tenant index, not a username or email clash.
// SQLite names the columns of a unique index, not the index: that index is on users.tenant_id alone.
export function isOwnerIndexViolation(err: unknown): boolean {
  if (!isUniqueViolation(err)) return false
  return hasText(err, /uq_users_one_tenant_superadmin|UNIQUE constraint failed: users\.tenant_id(?![\w,])/)
}
