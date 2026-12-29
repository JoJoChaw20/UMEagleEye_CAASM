// Regression: kg/intelRunner -> mcp/tools -> mcp/knowledge -> kg/sections -> kg/intelRunner is an import cycle, so the
// z.enum() over the section/framework names must come from a dependency-free leaf, not from kg/sections.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { z } from 'zod'
import '../kg/sections'
import { FRAMEWORK_IDS, SECTION_NAMES } from '../kg/sectionNames'
import * as sections from '../kg/sections'
import { TOOLS } from './tools'

const src = (rel: string): string => readFileSync(join(process.cwd(), 'src', rel), 'utf8')

test('the name lists are defined and re-exported by kg/sections', () => {
  assert.deepEqual([...SECTION_NAMES], ['alert_rules', 'report_history', 'integrations', 'threat_feed', 'public_addresses', 'sla_performance', 'mycert', 'licences', 'alert_facts', 'roles'])
  assert.deepEqual([...FRAMEWORK_IDS], ['rmit', 'pdpa', 'iso27001'])
  assert.equal(sections.SECTION_NAMES, SECTION_NAMES)
  assert.equal(sections.FRAMEWORK_IDS, FRAMEWORK_IDS)
})

test('get_section and get_frameworks enums are populated', () => {
  const byName = (n: string) => TOOLS.find(t => t.name === n)!
  const section = z.object(byName('get_section').input).shape.section as z.ZodEnum<[string, ...string[]]>
  assert.deepEqual([...section.options], [...SECTION_NAMES])
  const fw = (z.object(byName('get_frameworks').input).shape.framework as z.ZodOptional<z.ZodEnum<[string, ...string[]]>>).unwrap()
  assert.deepEqual([...fw.options], [...FRAMEWORK_IDS])
})

test('sectionNames.ts stays a leaf: it imports nothing', () => {
  assert.doesNotMatch(src('kg/sectionNames.ts'), /^\s*(import\b|export\s+.*\bfrom\b)/m)
  assert.doesNotMatch(src('kg/sectionNames.ts'), /\brequire\(|\bimport\(/)
})

test('knowledge.ts and agent.ts take the name lists from the leaf, not kg/sections', () => {
  for (const f of ['mcp/knowledge.ts', 'kg/agent.ts']) {
    const imports = [...src(f).matchAll(/import\s+(?:type\s+)?\{([^}]*)\}\s+from\s+'([^']+)'/g)]
    for (const [, names, from] of imports) {
      if (/(^|\/)sections$/.test(from)) assert.doesNotMatch(names, /SECTION_NAMES|FRAMEWORK_IDS/, `${f} imports the name lists from ${from}`)
    }
    assert.match(src(f), /import\s+\{[^}]*\b(SECTION_NAMES|FRAMEWORK_IDS)\b[^}]*\}\s+from\s+'(\.\.\/kg|\.)\/sectionNames'/, `${f} must import from sectionNames`)
  }
})
