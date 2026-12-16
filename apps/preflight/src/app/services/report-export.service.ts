import {Injectable} from '@angular/core';
import {ArkheLedger, PreflightVerificationReport} from '../models/arkhe.types';
import {AudioComparativeMetricsView} from '../models/tab-views.types';

export type ReportExportFormat = 'json' | 'csv';

export interface ReportExportContext {
  report: PreflightVerificationReport;
  ledger: ArkheLedger;
  audioMetrics: AudioComparativeMetricsView;
  appVersion: string;
  audioAName?: string;
  audioBName?: string;
}

const PRINT_ROOT_ID = 'arkhe-print-report-root';
const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;
const RFC4180_SPECIAL_RE = /[",\r\n]/;

const FLAT_CSV_HEADERS = [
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

function escapeHtml(value: unknown): string {
  const raw = value === null || value === undefined ? '' : String(value);
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeFileSlug(input: string): string {
  const cleaned = input
    .slice(0, 24)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return cleaned || 'preflight';
}

@Injectable({
  providedIn: 'root',
})
export class ReportExportService {
  buildJsonReportPayload(ctx: ReportExportContext): Record<string, unknown> {
    return {
      schema: 'arkhe-preflight-verification-report/v1',
      exportedAt: new Date().toISOString(),
      appVersion: ctx.appVersion,
      report: ctx.report,
      targets: {
        a: {
          title: ctx.ledger.target_a.title,
          artist: ctx.ledger.target_a.artist,
          year: ctx.ledger.target_a.year,
          sha256: ctx.ledger.target_a.sha256,
          fileName: ctx.audioAName || null,
        },
        b: {
          title: ctx.ledger.target_b.title,
          artist: ctx.ledger.target_b.artist,
          year: ctx.ledger.target_b.year,
          sha256: ctx.ledger.target_b.sha256,
          fileName: ctx.audioBName || null,
        },
      },
      comparativeAudioMetrics: ctx.audioMetrics,
    };
  }

  serializeJsonReport(ctx: ReportExportContext): string {
    return JSON.stringify(this.buildJsonReportPayload(ctx), null, 2);
  }

  downloadJsonReport(ctx: ReportExportContext): string {
    const slug = sanitizeFileSlug(ctx.ledger.target_a.title);
    const fileName = `arkhe_preflight_report_${slug}_v${ctx.appVersion}.json`;
    const json = this.serializeJsonReport(ctx);
    this.triggerBlobDownload(json, fileName, 'application/json;charset=utf-8');
    return fileName;
  }

  /**
   * Escapes a CSV cell according to RFC 4180 and neutralizes spreadsheet formula prefixes
   * (=, +, -, @, tab, CR) to prevent CSV formula injection.
   */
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

  serializeCsvReport(ctx: ReportExportContext): string {
    const rows: string[][] = [
      ['section', 'id', 'name', 'status', 'severity', 'category', 'detail'],
      ['summary', 'overall_status', 'Status Geral', ctx.report.overallStatus, 'hard', 'system', `Modo: ${ctx.report.mode}; Release grade: ${ctx.report.isReleaseGrade}`],
      ['summary', 'timestamp', 'Data/Hora da Verificação', ctx.report.timestamp, 'info', 'system', `Tempo de execução: ${ctx.report.executionTimeMs.toFixed(2)} ms`],
      ['summary', 'trust_policy', 'Política de Confiança', ctx.report.trustPolicy, 'hard', 'trust', ctx.report.requireTrustPolicy ? `Exigida: ${ctx.report.requireTrustPolicy}` : 'Sem restrição adicional'],
      ['summary', 'content_hash', 'Content Hash', ctx.report.contentHash ?? '—', 'hard', 'hash', ctx.report.txSignature ? `Solana TX: ${ctx.report.txSignature}` : 'Sem assinatura on-chain'],
      ['summary', 'audio_metrics_source', 'Origem das Métricas de Áudio', ctx.audioMetrics.source, 'info', 'audio', `${ctx.audioMetrics.badgeLabel} — ${ctx.audioMetrics.methodNote}`],
    ];

    for (const card of ctx.audioMetrics.cards) {
      rows.push([
        'audio_metrics',
        card.id,
        card.label,
        card.value,
        'heuristic',
        'audio',
        `${card.detail} (${ctx.audioMetrics.source})`,
      ]);
    }

    for (const check of ctx.report.checks) {
      rows.push([
        'check',
        check.id,
        check.name,
        check.result,
        check.severity,
        check.category ?? 'system',
        check.detail,
      ]);
    }

    return rows
      .map(row => row.map(cell => this.escapeCsvCell(cell)).join(','))
      .join('\r\n');
  }

  downloadCsvReport(ctx: ReportExportContext): string {
    const slug = sanitizeFileSlug(ctx.ledger.target_a.title);
    const fileName = `arkhe_preflight_report_${slug}_v${ctx.appVersion}.csv`;
    const csv = this.serializeCsvReport(ctx);
    this.triggerBlobDownload(csv, fileName, 'text/csv;charset=utf-8');
    return fileName;
  }

  serializeJson(report: PreflightVerificationReport): string {
    return JSON.stringify(report, null, 2);
  }

  serializeCsv(report: PreflightVerificationReport): string {
    const lines: string[] = [FLAT_CSV_HEADERS.join(',')];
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
    this.triggerRawBlobDownload(blob, fileName);
  }

  buildPrintableReportHtml(ctx: ReportExportContext): string {
    const {report, ledger, audioMetrics} = ctx;
    const metricCardsHtml = audioMetrics.cards
      .map(
        card => `
          <div class="print-metric-card">
            <div class="print-metric-label">${escapeHtml(card.label)}</div>
            <div class="print-metric-value">${escapeHtml(card.value)}</div>
            <div class="print-metric-detail">${escapeHtml(card.detail)}</div>
          </div>`
      )
      .join('');

    const checksRowsHtml = report.checks
      .map(
        check => `
          <tr>
            <td class="print-mono"><strong>${escapeHtml(check.result)}</strong></td>
            <td class="print-mono">${escapeHtml(check.id)}</td>
            <td>${escapeHtml(check.name)}</td>
            <td class="print-mono">${escapeHtml(check.severity)}</td>
            <td>${escapeHtml(check.category ?? '—')}</td>
            <td class="print-mono print-detail">${escapeHtml(check.detail)}</td>
          </tr>`
      )
      .join('');

    return `
      <article class="arkhe-print-report" lang="pt-BR">
        <header class="print-header">
          <div>
            <h1>Relatório de Verificação Arkhe Preflight</h1>
            <p class="print-subtitle">Versão v${escapeHtml(ctx.appVersion)} · Modo ${escapeHtml(report.mode.toUpperCase())} · Gerado em ${escapeHtml(report.timestamp)}</p>
          </div>
          <div class="print-verdict ${report.overallStatus === 'PASS' ? 'print-verdict-pass' : 'print-verdict-fail'}">
            ${escapeHtml(report.overallStatus)} (${report.overallStatus === 'PASS' ? 'Aprovado' : 'Reprovado'})
          </div>
        </header>

        <section class="print-section">
          <h2>Resumo Executivo</h2>
          <dl class="print-meta-grid">
            <div><dt>Alvo A</dt><dd>${escapeHtml(ledger.target_a.title)} — ${escapeHtml(ledger.target_a.artist)} (${escapeHtml(ledger.target_a.year)})</dd></div>
            <div><dt>Alvo B</dt><dd>${escapeHtml(ledger.target_b.title)} — ${escapeHtml(ledger.target_b.artist)} (${escapeHtml(ledger.target_b.year)})</dd></div>
            <div><dt>Política de Confiança</dt><dd class="print-mono">${escapeHtml(report.trustPolicy)}</dd></div>
            <div><dt>Tempo de Execução</dt><dd class="print-mono">${escapeHtml(report.executionTimeMs.toFixed(2))} ms</dd></div>
            <div><dt>Content Hash</dt><dd class="print-mono">${escapeHtml(report.contentHash ?? '—')}</dd></div>
            <div><dt>Assinatura On-Chain</dt><dd class="print-mono">${escapeHtml(report.txSignature ?? 'Sem ancoragem')}</dd></div>
          </dl>
        </section>

        <section class="print-section">
          <h2>Métricas Comparativas de Áudio (${escapeHtml(audioMetrics.badgeLabel)})</h2>
          <p class="print-note">${escapeHtml(audioMetrics.methodNote)}</p>
          ${audioMetrics.errorDetail ? `<p class="print-error">${escapeHtml(audioMetrics.errorDetail)}</p>` : ''}
          <div class="print-metrics-grid">
            ${metricCardsHtml || '<p class="print-note">Nenhuma métrica comparativa disponível.</p>'}
          </div>
        </section>

        <section class="print-section">
          <h2>Matriz de Verificações (${report.checks.length})</h2>
          <table class="print-table">
            <thead>
              <tr>
                <th>Status</th>
                <th>ID</th>
                <th>Verificação</th>
                <th>Severidade</th>
                <th>Categoria</th>
                <th>Detalhes</th>
              </tr>
            </thead>
            <tbody>
              ${checksRowsHtml}
            </tbody>
          </table>
        </section>
      </article>
    `;
  }

  printReport(ctx: ReportExportContext): void {
    if (typeof window === 'undefined' || typeof document === 'undefined') {
      return;
    }

    let container = document.getElementById(PRINT_ROOT_ID);
    if (!container) {
      container = document.createElement('div');
      container.id = PRINT_ROOT_ID;
      container.setAttribute('aria-hidden', 'true');
      document.body.appendChild(container);
    }

    container.innerHTML = this.buildPrintableReportHtml(ctx);

    const cleanup = () => {
      if (container) {
        container.innerHTML = '';
      }
      window.removeEventListener('afterprint', cleanup);
    };

    window.addEventListener('afterprint', cleanup);
    window.print();
  }

  private triggerBlobDownload(content: string, fileName: string, mimeType: string): void {
    if (typeof document === 'undefined' || typeof URL === 'undefined') {
      return;
    }
    const blob = new Blob([content], {type: mimeType});
    this.triggerRawBlobDownload(blob, fileName);
  }

  private triggerRawBlobDownload(blob: Blob, fileName: string): void {
    if (typeof document === 'undefined' || typeof URL === 'undefined') {
      return;
    }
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
