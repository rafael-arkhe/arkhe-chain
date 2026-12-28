import {Injectable} from '@angular/core';
import {
  DEFAULT_BLOB_REVOKE_DELAY_MS,
  triggerBlobDownload as triggerSharedBlobDownload,
} from '@arkhe/offline-web-policy/blob-download';
import {ArkheLedger, PreflightVerificationReport} from '../models/arkhe.types';
import {
  C2PA_EPISTEMIC_SCOPE_NOTICE,
  EpistemicExportMetadata,
} from '../models/epistemic-tau.contract';
import {AudioComparativeMetricsView} from '../models/tab-views.types';
import {deriveEpistemicTauSnapshot} from './preflight-verifier-core';

export type ReportExportFormat = 'json' | 'csv';

export {DEFAULT_BLOB_REVOKE_DELAY_MS};

export interface BlobDownloadOptions {
  revokeDelayMs?: number;
}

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
  private buildEpistemicMetadata(report: PreflightVerificationReport): EpistemicExportMetadata {
    const snapshot = deriveEpistemicTauSnapshot({report});
    return {
      epistemicState: snapshot.state,
      canonicalTauLabel: snapshot.descriptor.canonicalTauLabel,
      shortBadgePtBr: snapshot.descriptor.shortBadgePtBr,
      descriptionPtBr: snapshot.descriptor.descriptionPtBr,
      c2paScopeNotice: C2PA_EPISTEMIC_SCOPE_NOTICE,
    };
  }

  buildJsonReportPayload(ctx: ReportExportContext): Record<string, unknown> {
    return {
      schema: 'arkhe-preflight-verification-report/v1',
      exportedAt: new Date().toISOString(),
      appVersion: ctx.appVersion,
      epistemic: this.buildEpistemicMetadata(ctx.report),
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
    triggerSharedBlobDownload(json, 'application/json;charset=utf-8', fileName);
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
    const epistemic = this.buildEpistemicMetadata(ctx.report);
    const rows: string[][] = [
      ['section', 'id', 'name', 'status', 'severity', 'category', 'detail'],
      ['summary', 'overall_status', 'Status Geral', ctx.report.overallStatus, 'hard', 'system', `Modo: ${ctx.report.mode}; Release grade: ${ctx.report.isReleaseGrade}`],
      ['summary', 'epistemic_tau', 'Estado Epistêmico (τ)', epistemic.shortBadgePtBr, 'hard', 'epistemic', `${epistemic.canonicalTauLabel} (${epistemic.epistemicState}): ${epistemic.descriptionPtBr}`],
      ['summary', 'c2pa_epistemic_scope', 'Escopo Epistêmico C2PA', 'origem ≠ veracidade', 'info', 'c2pa', epistemic.c2paScopeNotice],
      ['summary', 'timestamp', 'Data/Hora da Verificação', ctx.report.timestamp, 'info', 'system', `Tempo de execução: ${ctx.report.executionTimeMs.toFixed(2)} ms`],
      ['summary', 'trust_policy', 'Política de Confiança', ctx.report.trustPolicy, 'hard', 'trust', ctx.report.requireTrustPolicy ? `Exigida: ${ctx.report.requireTrustPolicy}` : 'Sem restrição adicional'],
      ['summary', 'content_hash', 'Content Hash', ctx.report.contentHash ?? '–', 'hard', 'hash', ctx.report.txSignature ? `Solana TX: ${ctx.report.txSignature}` : 'Sem assinatura on-chain'],
      ['summary', 'audio_metrics_source', 'Origem das Métricas de Áudio', ctx.audioMetrics.source, 'info', 'audio', `${ctx.audioMetrics.badgeLabel} – ${ctx.audioMetrics.methodNote}`],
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
    triggerSharedBlobDownload(csv, 'text/csv;charset=utf-8', fileName);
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
    triggerSharedBlobDownload(blob, blob.type, fileName);
  }

  buildPrintableReportFragment(ctx: ReportExportContext): DocumentFragment {
    const {report, ledger, audioMetrics} = ctx;
    const fragment = document.createDocumentFragment();

    const makeEl = <K extends keyof HTMLElementTagNameMap>(
      tag: K,
      className?: string,
      text?: string,
    ): HTMLElementTagNameMap[K] => {
      const el = document.createElement(tag);
      if (className) {
        el.className = className;
      }
      if (text !== undefined) {
        el.textContent = text;
      }
      return el;
    };

    const article = makeEl('article', 'arkhe-print-report');
    article.setAttribute('lang', 'pt-BR');

    const header = makeEl('header', 'print-header');
    const titleWrap = makeEl('div');
    titleWrap.appendChild(makeEl('h1', undefined, 'Relatório de Verificação Arkhe Preflight'));
    titleWrap.appendChild(
      makeEl(
        'p',
        'print-subtitle',
        `Versão v${ctx.appVersion} · Modo ${report.mode.toUpperCase()} · Gerado em ${report.timestamp}`,
      ),
    );
    header.appendChild(titleWrap);

    const epistemic = this.buildEpistemicMetadata(report);
    const verdictClass =
      epistemic.epistemicState === 'VERIFICADO' ? 'print-verdict-pass' : 'print-verdict-fail';
    const verdictEl = makeEl(
      'div',
      `print-verdict ${verdictClass}`,
      `Status técnico: ${report.overallStatus} · ${epistemic.shortBadgePtBr}`,
    );
    verdictEl.setAttribute('data-testid', 'print-epistemic-verdict');
    header.appendChild(verdictEl);
    article.appendChild(header);

    const summarySection = makeEl('section', 'print-section');
    summarySection.appendChild(makeEl('h2', undefined, 'Resumo Executivo'));
    const metaGrid = makeEl('dl', 'print-meta-grid');
    const metaRows: {term: string; value: string; mono?: boolean}[] = [
      {
        term: 'Estado Epistêmico (τ)',
        value: `${epistemic.shortBadgePtBr} (${epistemic.epistemicState})`,
        mono: true,
      },
      {
        term: 'Alvo A',
        value: `${ledger.target_a.title} – ${ledger.target_a.artist} (${ledger.target_a.year})`,
      },
      {
        term: 'Alvo B',
        value: `${ledger.target_b.title} – ${ledger.target_b.artist} (${ledger.target_b.year})`,
      },
      {term: 'Política de Confiança', value: report.trustPolicy, mono: true},
      {term: 'Tempo de Execução', value: `${report.executionTimeMs.toFixed(2)} ms`, mono: true},
      {term: 'Content Hash', value: report.contentHash ?? '–', mono: true},
      {term: 'Assinatura On-Chain', value: report.txSignature ?? 'Sem ancoragem', mono: true},
    ];
    for (const row of metaRows) {
      const wrapper = makeEl('div');
      wrapper.appendChild(makeEl('dt', undefined, row.term));
      wrapper.appendChild(makeEl('dd', row.mono ? 'print-mono' : undefined, row.value));
      metaGrid.appendChild(wrapper);
    }
    summarySection.appendChild(metaGrid);
    const c2paNoticeEl = makeEl('p', 'print-note', epistemic.c2paScopeNotice);
    c2paNoticeEl.setAttribute('data-testid', 'print-c2pa-epistemic-scope-notice');
    summarySection.appendChild(c2paNoticeEl);
    article.appendChild(summarySection);

    const metricsSection = makeEl('section', 'print-section');
    metricsSection.appendChild(
      makeEl('h2', undefined, `Métricas Comparativas de Áudio (${audioMetrics.badgeLabel})`),
    );
    metricsSection.appendChild(makeEl('p', 'print-note', audioMetrics.methodNote));
    if (audioMetrics.errorDetail) {
      metricsSection.appendChild(makeEl('p', 'print-error', audioMetrics.errorDetail));
    }
    const metricsGrid = makeEl('div', 'print-metrics-grid');
    if (audioMetrics.cards.length > 0) {
      for (const card of audioMetrics.cards) {
        const cardEl = makeEl('div', 'print-metric-card');
        cardEl.appendChild(makeEl('div', 'print-metric-label', card.label));
        cardEl.appendChild(makeEl('div', 'print-metric-value', card.value));
        cardEl.appendChild(makeEl('div', 'print-metric-detail', card.detail));
        metricsGrid.appendChild(cardEl);
      }
    } else {
      metricsGrid.appendChild(
        makeEl('p', 'print-note', 'Nenhuma métrica comparativa disponível.'),
      );
    }
    metricsSection.appendChild(metricsGrid);
    article.appendChild(metricsSection);

    const checksSection = makeEl('section', 'print-section');
    checksSection.appendChild(
      makeEl('h2', undefined, `Matriz de Verificações (${report.checks.length})`),
    );
    const table = makeEl('table', 'print-table');
    const thead = makeEl('thead');
    const headerRow = makeEl('tr');
    for (const heading of ['Status', 'ID', 'Verificação', 'Severidade', 'Categoria', 'Detalhes']) {
      headerRow.appendChild(makeEl('th', undefined, heading));
    }
    thead.appendChild(headerRow);
    table.appendChild(thead);

    const tbody = makeEl('tbody');
    for (const check of report.checks) {
      const tr = makeEl('tr');

      const resultCell = makeEl('td', 'print-mono');
      resultCell.appendChild(makeEl('strong', undefined, check.result));
      tr.appendChild(resultCell);

      tr.appendChild(makeEl('td', 'print-mono', check.id));
      tr.appendChild(makeEl('td', undefined, check.name));
      tr.appendChild(makeEl('td', 'print-mono', check.severity));
      tr.appendChild(makeEl('td', undefined, check.category ?? '–'));
      tr.appendChild(makeEl('td', 'print-mono print-detail', check.detail));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    checksSection.appendChild(table);
    article.appendChild(checksSection);

    fragment.appendChild(article);
    return fragment;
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

    container.replaceChildren(this.buildPrintableReportFragment(ctx));

    const cleanup = () => {
      if (container) {
        container.replaceChildren();
      }
      window.removeEventListener('afterprint', cleanup);
    };

    window.addEventListener('afterprint', cleanup);
    window.print();
  }

  downloadJson(content: string, fileName: string, options: BlobDownloadOptions = {}): void {
    triggerSharedBlobDownload(
      content,
      'application/json;charset=utf-8',
      fileName,
      options.revokeDelayMs !== undefined ? {revokeDelayMs: options.revokeDelayMs} : undefined,
    );
  }

  downloadBlob(blob: Blob, fileName: string, options: BlobDownloadOptions = {}): void {
    triggerSharedBlobDownload(
      blob,
      blob.type,
      fileName,
      options.revokeDelayMs !== undefined ? {revokeDelayMs: options.revokeDelayMs} : undefined,
    );
  }
}
