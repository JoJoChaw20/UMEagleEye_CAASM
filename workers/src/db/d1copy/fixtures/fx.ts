// Test helpers: the hand-written catalog fixture and lookups by table name.
import type { Catalog, CatalogTable } from '../catalog'
import raw from './catalog.fixture.json'

/** The fixture without the `integrations` table, which only the sensitive-table tests use. */
export const fixture: Catalog = {
  capturedAt: raw.capturedAt,
  tables: (raw.tables as CatalogTable[]).filter((t) => t.name !== 'integrations'),
}

export function fxNamed(name: string): CatalogTable {
  const t = (raw.tables as CatalogTable[]).find((x) => x.name === name)
  if (!t) throw new Error(`no fixture table ${name}`)
  return t
}

export const fx = (name: string): CatalogTable => fxNamed(name)

/** The fixture with an extra FK from parent back to child, which makes a cycle. */
export const withCycle: Catalog = {
  ...fixture,
  tables: fixture.tables.map((t) => t.name !== 'parent' ? t : {
    ...t,
    foreignKeys: [{ columns: ['n'], refTable: 'child', refColumns: ['n'], onDelete: 'no action' as const }],
  }),
}
