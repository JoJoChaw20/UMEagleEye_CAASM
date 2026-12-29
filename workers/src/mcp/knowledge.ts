/**
 * mcp/knowledge.ts - get_section, get_frameworks, lookup_integration and list_integration for MCP clients, the same lookups
 * the chat has (kg/sections.ts, kg/integrationLookup.ts, kg/integrationList.ts). The runners enforce the finer permissions; the
 * tenant is ctx.tenantId (the user's own, or the Platform Superadmin's pick), never an argument.
 * lookup_integration and list_integration answer only the Tenant Superadmin: anyone else gets a permission error and no cloud API is reached.
 */
import { z } from 'zod'
import { frameworksRunner, sectionsRunner } from '../kg/sections'
import { FRAMEWORK_IDS, SECTION_NAMES } from '../kg/sectionNames'
import { integrationRunner } from '../kg/integrationLookup'
import { integrationListRunner } from '../kg/integrationList'
import type { ToolContext, ToolDef } from './tools'

const getSection: ToolDef<{ section: z.ZodEnum<[typeof SECTION_NAMES[number], ...typeof SECTION_NAMES[number][]]>; value: z.ZodOptional<z.ZodString> }> = {
  name: 'get_section',
  title: 'Dashboard section',
  description: 'One section of the dashboard, live. section "alert_rules": fix-time targets (SLA) per severity. "report_history": the weekly trend and past reports. "integrations": each integration status and last sync (Tenant Superadmin only). "threat_feed": pass value (an IP, domain or file hash) to check it against the threat feed. "public_addresses": our public IPs and the blocklists they appear on. "sla_performance": MTTA and MTTR per priority, % met, and the first 10 alerts that breached (value "breached"), got no response in time ("no_response") or are at risk ("at_risk"); value "90d" for 90 days. "mycert": MyCERT advisories: the newest, how many affect our devices, which name an exploited CVE; value an MA id, a CVE or words. "licences": packages and devices with copyleft (GPL, AGPL, LGPL, MPL) or unknown licences in our SBOMs; value a package name or licence id. "alert_facts": one alert by id (value): status, AI triage verdict and whether it closed the alert, malware flag, threat-intel match kind; no value: AI triage counts of the last 30 days. "roles": what each role and preset (Viewer, Analyst, Operator) may do and which action a task needs; value a preset, group or action name. Never says who holds a role.',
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
  description: 'BNM RMiT, PDPA and ISO 27001 (Annex A) requirements with the UMEagleEye figure and status for each, and the breach register counts. Pass framework "rmit", "pdpa" or "iso27001" for one of them; leave it out for all three.',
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

const listIntegration: ToolDef<{ integration: z.ZodEnum<['azure', 'aws', 'snipeit']>; filter: z.ZodOptional<z.ZodEnum<['all', 'running', 'stopped', 'public']>> }> = {
  name: 'list_integration',
  title: 'Live integration list',
  description: "What the organisation's own Azure, AWS or Snipe-IT lists RIGHT NOW: up to 25 VMs, EC2 instances or Snipe-IT assets with power state, region, size and private and public IPs. filter running, stopped or public (has a public IP address; firewall rules not checked). Use for 'which EC2 instances are public' or 'list my Azure VMs'. For one resource use lookup_integration. When the result says it is not complete, say so. Azure ids are shown as resource-group/vm-name. Tenant Superadmin only.",
  input: {
    integration: z.enum(['azure', 'aws', 'snipeit']),
    filter: z.enum(['all', 'running', 'stopped', 'public']).optional(),
  },
  access: 'analyst',
  // The runner refuses every role but the Tenant Superadmin before any database or cloud call.
  run: (ctx: ToolContext, a) => integrationListRunner(ctx.env, ctx.user, ctx.tenantId)(a),
}

export const KNOWLEDGE_TOOLS: ToolDef[] = [getSection, getFrameworks, lookupIntegration, listIntegration] as unknown as ToolDef[]
