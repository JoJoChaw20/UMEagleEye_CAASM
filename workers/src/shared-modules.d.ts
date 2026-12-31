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
