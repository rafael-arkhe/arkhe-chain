import {Injectable} from '@angular/core';
import {PreflightVerificationReport} from '../models/arkhe.types';

export type ReportExportFormat = 'json' | 'csv';

const CSV_HEADERS = [
  'timestamp',
  'mode',
  'trust_policy',
  'overall_status',
  'is_release_grade',
  'content_hash',
  'tx_signature',
  'check_id',
  'check_name',
  'result',
  'severity',
  'category',
  'detail',
] as const;

const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;
const RFC4180_SPECIAL_RE = /[",\r\n]/;

@Injectable({providedIn: 'root'})
export class ReportExportService {
  escapeCsvCell(value: unknown): string {
    let text = value === null || value === undefined ? '' : String(value);
    if (FORMULA_PREFIX_RE.test(text)) {
      text = `'${text}`;
    }
    if (RFC4180_SPECIAL_RE.test(text)) {
      return `"${text.replace(/"/g, '""')}"`;
    }
    return text;
  }

  serializeJson(report: PreflightVerificationReport): string {
    return JSON.stringify(report, null, 2);
  }

  serializeCsv(report: PreflightVerificationReport): string {
    const lines: string[] = [CSV_HEADERS.join(',')];
    for (const check of report.checks) {
      const row = [
        report.timestamp,
        report.mode,
        report.trustPolicy,
        report.overallStatus,
        report.isReleaseGrade,
        report.contentHash ?? '',
        report.txSignature ?? '',
        check.id,
        check.name,
        check.result,
        check.severity,
        check.category ?? '',
        check.detail,
      ].map(cell => this.escapeCsvCell(cell));
      lines.push(row.join(','));
    }
    return lines.join('\r\n');
  }

  createJsonBlob(report: PreflightVerificationReport): Blob {
    return new Blob([this.serializeJson(report)], {
      type: 'application/json;charset=utf-8',
    });
  }

  createCsvBlob(report: PreflightVerificationReport): Blob {
    return new Blob([this.serializeCsv(report)], {
      type: 'text/csv;charset=utf-8',
    });
  }

  buildFileName(format: ReportExportFormat, ledgerTitle: string, appVersion: string): string {
    const slug =
      ledgerTitle
        .slice(0, 20)
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '_')
        .replace(/^_+|_+$/g, '') || 'ledger';
    const cleanVersion = appVersion.replace(/[^a-zA-Z0-9._-]/g, '');
    return `arkhe_preflight_report_${slug}_v${cleanVersion}.${format}`;
  }

  downloadReport(
    report: PreflightVerificationReport,
    format: ReportExportFormat,
    fileName: string,
  ): void {
    const blob = format === 'json' ? this.createJsonBlob(report) : this.createCsvBlob(report);
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.setAttribute('href', url);
    anchor.setAttribute('download', fileName);
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  }
}
