// SQL (SQLite) for reading the host of a URL indicator, where the Postgres queries used regular expressions. Every literal is
// written into the SQL text, never bound, so a query that repeats one of these stays far from D1's 100 parameters.
import { sql, type SQL, type SQLWrapper } from 'drizzle-orm'

const lit = (s: string): SQL => sql.raw(`'${s}'`)

/**
 * Ends each derived table below. A subquery with an OFFSET is never flattened into its parent, so each column is worked
 * out once instead of being copied into every place the level above names it: flattened, the copies multiply level by
 * level (the CTI list compiled to ~99,000 VDBE opcodes), and D1's engine refuses a program that big ("out of memory:
 * SQLITE_NOMEM"; measured 15 Dec 2026: 10,948 opcodes accepted, 32,818 refused). Rows are the same.
 */
const KEEP = sql.raw('LIMIT -1 OFFSET 0')

/** 1-based position of the first of `chars` (two or more) in text `s`; length + 1 when none is there. */
function firstOf(s: SQL, chars: string): SQL {
  const one = (ch: string) => sql`CASE WHEN instr(${s}, ${lit(ch)}) = 0 THEN length(${s}) + 1 ELSE instr(${s}, ${lit(ch)}) END`
  return sql`min(${sql.join([...chars].map(one), sql`, `)})`
}

/** What follows `scheme://` when the text starts with a scheme (a letter, then letters, digits, + . -) and `://`; else NULL. */
function afterScheme(v: SQL): SQL {
  const scheme = sql`substr(${v}, 1, instr(${v}, '://') - 1)`
  return sql`CASE WHEN instr(${v}, '://') > 1 AND ${scheme} GLOB '[A-Za-z]*' AND ${scheme} NOT GLOB '*[^A-Za-z0-9+.-]*'
    THEN substr(${v}, instr(${v}, '://') + 3) END`
}

/**
 * The host of a URL as the CTI matching reads it: the run of characters after `scheme://` up to the first of / : ? # @,
 * lower case; NULL when there is none. Was `lower(substring(value from '^[A-Za-z][A-Za-z0-9+.-]*://([^/:?#@]+)'))`.
 */
export function urlHostSql(col: SQLWrapper): SQL {
  return sql`(SELECT NULLIF(lower(substr(r.rest, 1, ${firstOf(sql`r.rest`, '/:?#@')} - 1)), '') FROM (SELECT ${afterScheme(sql`u.v`)} AS rest FROM (SELECT ${col} AS v ${KEEP}) u ${KEEP}) r)`
}

/**
 * The host of a URL as the agents' sightings re-check reads it (lib/sightings.ts listItem): after `scheme://` and an optional
 * `user@`, the run up to the first of ] / ? # : [ ; lower case; NULL when there is none. Was
 * `lower(substring(value from '^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#@]*@)?([^]/?#:[]+)'))`.
 */
export function urlHostAfterUserSql(col: SQLWrapper): SQL {
  const stops = ']/?#:['
  return sql`(SELECT NULLIF(lower(COALESCE(
      NULLIF(substr(q.aft, 1, ${firstOf(sql`q.aft`, stops)} - 1), ''),
      substr(q.rest, 1, ${firstOf(sql`q.rest`, stops)} - 1))), '')
    FROM (SELECT r.rest AS rest,
            CASE WHEN instr(r.rest, '@') > 0 AND instr(r.rest, '@') < ${firstOf(sql`r.rest`, '/?#')} THEN substr(r.rest, instr(r.rest, '@') + 1) ELSE r.rest END AS aft
          FROM (SELECT ${afterScheme(sql`u.v`)} AS rest FROM (SELECT ${col} AS v ${KEEP}) u ${KEEP}) r ${KEEP}) q)`
}

/**
 * 1 when the URL's host is an IPv4 address (after an optional `user@`, followed by : / ? # or the end), else 0 or NULL.
 * Was `value ~ '^[A-Za-z][A-Za-z0-9+.-]*://([^/?#@]*@)?[0-9]{1,3}(\.[0-9]{1,3}){3}([:/?#]|$)'`.
 */
export function urlOnIpv4Sql(col: SQLWrapper): SQL {
  return sql`(SELECT h.host <> '' AND h.host NOT GLOB '*[^0-9.]*' AND h.host NOT GLOB '*[0-9][0-9][0-9][0-9]*'
        AND h.host NOT GLOB '.*' AND h.host NOT GLOB '*.' AND h.host NOT GLOB '*..*'
        AND length(h.host) - length(replace(h.host, '.', '')) = 3
    FROM (SELECT substr(p.hp, 1, CASE WHEN instr(p.hp, ':') = 0 THEN length(p.hp) ELSE instr(p.hp, ':') - 1 END) AS host
          FROM (SELECT CASE WHEN instr(a.auth, '@') > 0 THEN substr(a.auth, instr(a.auth, '@') + 1) ELSE a.auth END AS hp
                FROM (SELECT substr(r.rest, 1, ${firstOf(sql`r.rest`, '/?#')} - 1) AS auth
                      FROM (SELECT ${afterScheme(sql`u.v`)} AS rest FROM (SELECT ${col} AS v ${KEEP}) u ${KEEP}) r ${KEEP}) a ${KEEP}) p ${KEEP}) h)`
}
