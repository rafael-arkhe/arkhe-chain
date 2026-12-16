import {Injectable} from '@angular/core';
import {ArkheLedger, PreflightVerificationReport} from '../models/arkhe.types';
import {AudioComparativeMetricsView} from '../models/tab-views.types';

export interface ReportExportContext {
  report: PreflightVerificationReport;
  ledger: ArkheLedger;
  audioMetrics: AudioComparativeMetricsView;
  appVersion: string;
  audioAName?: string;
  audioBName?: string;
}

@Injectable({
  providedIn: 'root',
})
export class ReportExportService {
  buildJsonReportPayload(_ctx: ReportExportContext): Record<string, unknown> {
    throw new Error('Not implemented yet');
  }

  serializeJsonReport(_ctx: ReportExportContext): string {
    throw new Error('Not implemented yet');
  }

  downloadJsonReport(_ctx: ReportExportContext): string {
    throw new Error('Not implemented yet');
  }

  escapeCsvCell(_value: unknown): string {
    throw new Error('Not implemented yet');
  }

  serializeCsvReport(_ctx: ReportExportContext): string {
    throw new Error('Not implemented yet');
  }

  downloadCsvReport(_ctx: ReportExportContext): string {
    throw new Error('Not implemented yet');
  }

  buildPrintableReportHtml(_ctx: ReportExportContext): string {
    throw new Error('Not implemented yet');
  }

  printReport(_ctx: ReportExportContext): void {
    throw new Error('Not implemented yet');
  }
}
