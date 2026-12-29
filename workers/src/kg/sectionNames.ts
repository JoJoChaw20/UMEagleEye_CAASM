/**
 * sectionNames.ts - the get_section section names and the get_frameworks framework ids. A leaf on purpose: it imports nothing,
 * so the tool schemas that build z.enum() over these at module scope (mcp/knowledge.ts, kg/agent.ts) never depend on the
 * import cycle kg/intelRunner -> mcp/tools -> mcp/knowledge -> kg/sections -> kg/intelRunner.
 */
export const SECTION_NAMES = ['alert_rules', 'report_history', 'integrations', 'threat_feed', 'public_addresses', 'sla_performance', 'mycert', 'licences', 'alert_facts', 'roles'] as const
export type SectionName = typeof SECTION_NAMES[number]

/** The frameworks get_frameworks can be narrowed to. */
export const FRAMEWORK_IDS = ['rmit', 'pdpa', 'iso27001'] as const
export type FrameworkId = typeof FRAMEWORK_IDS[number]
