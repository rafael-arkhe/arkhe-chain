import {Injectable} from '@angular/core';
import {PreflightVerificationReport} from '../models/arkhe.types';

export type ReportExportFormat = 'json' | 'csv';

@Injectable({providedIn: 'root'})
export class ReportExportService {
  escapeCsvCell(value: unknown): string {
    void value;
    throw new Error('ReportExportService.escapeCsvCell ainda não implementado.');
  }

  serializeJson(report: PreflightVerificationReport): string {
    void report;
    throw new Error('ReportExportService.serializeJson ainda não implementado.');
  }

  serializeCsv(report: PreflightVerificationReport): string {
    void report;
    throw new Error('ReportExportService.serializeCsv ainda não implementado.');
  }

  createJsonBlob(report: PreflightVerificationReport): Blob {
    void report;
    throw new Error('ReportExportService.createJsonBlob ainda não implementado.');
  }

  createCsvBlob(report: PreflightVerificationReport): Blob {
    void report;
    throw new Error('ReportExportService.createCsvBlob ainda não implementado.');
  }

  buildFileName(format: ReportExportFormat, ledgerTitle: string, appVersion: string): string {
    void format;
    void ledgerTitle;
    void appVersion;
    throw new Error('ReportExportService.buildFileName ainda não implementado.');
  }

  downloadReport(
    report: PreflightVerificationReport,
    format: ReportExportFormat,
    fileName: string,
  ): void {
    void report;
    void format;
    void fileName;
    throw new Error('ReportExportService.downloadReport ainda não implementado.');
  }
}
