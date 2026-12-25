export interface FormatE02ReportInput {
  engine?: 'browser-wasm' | 'server' | null;
  isDemo?: boolean;
  result: import('./e02.mjs').E02Result | null;
}

export function isCompleteE02Report(result: unknown): boolean;
export function formatE02ReportJson(input?: FormatE02ReportInput): string;
