// SQLite/D1 counterparts of the Postgres jsonb idioms the graph SQL used (plan 2c "Shared rules for the graph port").

/** `expr IN (...)` with the list bound as ONE JSON text parameter ?n (kgBind turns an array into JSON). */
export function inList(expr: string, n: number): string {
  return `${expr} IN (SELECT value FROM json_each(?${n}))`
}

const SAFE_KEY = /^[A-Za-z_]{1,40}$/

/**
 * Postgres `props @> '{"k":v}'` for a flat object, type-exact as jsonb is: a boolean matches only a JSON boolean, a string
 * only a JSON string, a number only a JSON number. Pushes the values onto `params` (they become ?N, N = their position).
 * `{}` gives `1` (jsonb: every value contains `{}`).
 */
export function propsHas(alias: string, filter: Record<string, string | number | boolean>, params: unknown[]): string {
  if (!/^[A-Za-z_]\w*$/.test(alias)) throw new Error('propsHas: unsafe alias')
  const parts: string[] = []
  for (const [k, v] of Object.entries(filter)) {
    if (!SAFE_KEY.test(k)) throw new Error(`propsHas: unsafe key ${JSON.stringify(k)}`)
    if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') throw new Error(`propsHas: unsupported value for ${k}`)
    const type = `json_type(${alias}.props,'$.${k}')`
    if (typeof v === 'boolean') {
      parts.push(`${type} = '${v ? 'true' : 'false'}'`)
    } else {
      params.push(v)
      const n = params.length
      parts.push(typeof v === 'string'
        ? `(${type} = 'text' AND ${alias}.props ->> '${k}' = ?${n})`
        : `(${type} IN ('integer','real') AND ${alias}.props ->> '${k}' = ?${n})`)
    }
  }
  return parts.length ? parts.join(' AND ') : '1'
}

/** Postgres `props ->> 'f'` as text: true/false as 'true'/'false' (SQLite gives 1/0), JSON null as NULL. */
export function pgText(alias: string, field: string): string {
  if (!/^[A-Za-z_]\w*$/.test(alias)) throw new Error('pgText: unsafe alias')
  if (!SAFE_KEY.test(field)) throw new Error(`pgText: unsafe field ${JSON.stringify(field)}`)
  const path = `${alias}.props,'$.${field}'`
  return `CASE json_type(${path}) WHEN 'true' THEN 'true' WHEN 'false' THEN 'false' WHEN 'null' THEN NULL ELSE CAST(${alias}.props ->> '${field}' AS TEXT) END`
}
