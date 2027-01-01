// The report PDF layout is shared with the dashboard: frontend/src/utils/reportPdf.js (jsPDF).
declare module '*/utils/reportPdf.js' {
  export function buildPdf(data: unknown, reportType: string, lang?: string): { output(type: 'arraybuffer'): ArrayBuffer }
}
// Its words in English and Bahasa Melayu (tested by lib/reportText.test.ts)
declare module '*/utils/reportText.js' {
  export const REPORT_TEXT: Record<'en' | 'ms', Record<string, unknown>>
  export function reportDate(d: Date | string, lang: string): string
  export function reportDateTime(d: Date | string, lang: string): string
}
// What a superadmin report is called (the Reports page and services/reportIdentify.ts)
declare module '*/utils/reportList.js' {
  export function platformTitle(t: unknown, type: string, organisation: string | null): string
}
// A tenant's contract rule (services/tenantLifecycle.ts, the Tenants page and the tenant's guide)
declare module '*/utils/tenantContract.js' {
  export const CONTRACT_RULE: { noticeDays: number; graceDays: number; deleteAfterDays: number; deletionWaitDays: number; deactivatedFlagDays: number }
  export type ContractStage =
    | { stage: 'open' }
    | { stage: 'active' | 'ending' | 'grace' | 'suspended' | 'deleting'; end: string; suspendOn: string; deleteOn: string; daysLeft: number }
  export function malaysiaDate(d?: Date): string
  export function isContractDate(s: unknown): boolean
  export function addDays(date: string, n: number): string
  export function malaysiaMidnightIso(date: string): string
  export function contractDateText(date: string): string
  export function contractStage(end: string | null | undefined, today: string): ContractStage
  export function contractNotice(s: ContractStage): string | null
  export function deletionWaitEnds(now?: Date): Date
  export function deactivatedLong(deactivatedAt: Date | string | null | undefined, now?: Date): boolean
  export const CONTRACT_GUIDE: Array<{ title: string; body: string }>
}
