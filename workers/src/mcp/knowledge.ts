/**
 * mcp/knowledge.ts - get_section, get_frameworks and lookup_integration for MCP clients, the same lookups
 * the chat has (kg/sections.ts, kg/integrationLookup.ts). The runners enforce the finer permissions; the
 * tenant is ctx.tenantId (the user's own, or the Platform Superadmin's pick), never an argument.
 * lookup_integration answers only the Tenant Superadmin: anyone else gets a permission error and no cloud API is reached.
 */
import { z } from 'zod'
import { FRAMEWORK_IDS, frameworksRunner, SECTION_NAMES, sectionsRunner } from '../kg/sections'
import { integrationRunner } from '../kg/integrationLookup'
import type { ToolContext, ToolDef } from './tools'

const getSection: ToolDef<{ section: z.ZodEnum<[typeof SECTION_NAMES[number], ...typeof SECTION_NAMES[number][]]>; value: z.ZodOptional<z.ZodString> }> = {
  name: 'get_section',
  title: 'Dashboard section',
  description: 'One section of the dashboard, live. section "alert_rules": fix-time targets (SLA) per severity. "report_history": the weekly trend and past reports. "integrations": each integration status and last sync (Tenant Superadmin only). "threat_feed": pass value (an IP, domain or file hash) to check it against the threat feed. "public_addresses": our public IPs and the blocklists they appear on.',
  input: {
    section: z.enum(SECTION_NAMES),
    value: z.string().trim().min(1).max(300).optional(),
  },
  access: 'analyst',
  run: (ctx, a) => sectionsRunner(ctx.env, ctx.user, ctx.tenantId)(a.section, { value: a.value }),
}

const getFrameworks: ToolDef<{ framework: z.ZodOptional<z.ZodEnum<[typeof FRAMEWORK_IDS[number], ...typeof FRAMEWORK_IDS[number][]]>> }> = {
  name: 'get_frameworks',
  title: 'Compliance frameworks',
  description: 'RMiT and PDPA requirements with the UMEagleEye figure and status for each, and the breach register counts. Pass framework "rmit" or "pdpa" for one of them; leave it out for both.',
  input: {
    framework: z.enum(FRAMEWORK_IDS).optional(),
  },
  access: 'analyst',
  run: (ctx, a) => frameworksRunner(ctx.env, ctx.user, ctx.tenantId)(a.framework),
}

const lookupIntegration: ToolDef<{ query: z.ZodString; integration: z.ZodOptional<z.ZodEnum<['azure', 'aws', 'snipeit']>> }> = {
  name: 'lookup_integration',
  title: 'Live integration lookup',
  description: "The live state of ONE VM, EC2 instance or Snipe-IT asset right now, read from the organisation's own Azure, AWS or Snipe-IT: power state, size, region, IPs, status. Pass one name, IP address or instance id. Tenant Superadmin only.",
  input: {
    query: z.string().trim().min(1).max(64),
    integration: z.enum(['azure', 'aws', 'snipeit']).optional(),
  },
  access: 'analyst',
  // The runner refuses every role but the Tenant Superadmin before any database or cloud call.
  run: (ctx: ToolContext, a) => integrationRunner(ctx.env, ctx.user, ctx.tenantId)(a),
}

export const KNOWLEDGE_TOOLS: ToolDef[] = [getSection, getFrameworks, lookupIntegration] as unknown as ToolDef[]
