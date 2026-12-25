import { DestroyRef, Injectable, Signal, WritableSignal, computed, inject, signal } from '@angular/core';
import { PipelineReport } from '../models/pipeline.model';
import { AsyncStatusState } from '../shared/async-state-primitives';
import { createClipboardFeedbackController } from '../utils/clipboard-feedback';
import { PipelineService } from './pipeline.service';
import { reportPreimage } from './report-integrity';

export interface SavedReportEntry {
  id: string;
  title: string;
  generated_at: string;
}

export interface ReportExportStoreContract {
  readonly busy: Signal<boolean>;
  readonly downloadingId: Signal<string | null>;
  readonly loadingHistory: Signal<boolean>;
  readonly history: Signal<SavedReportEntry[]>;
  readonly historyError: Signal<boolean>;
  readonly status: Signal<string>;
  readonly statusState: Signal<AsyncStatusState | null>;
  readonly copied: Signal<boolean>;
  readonly exportHash: Signal<string>;
  loadHistory(): Promise<void>;
  saveReport(): Promise<void>;
  downloadSaved(id: string): Promise<void>;
  copyJson(): Promise<void>;
  downloadJson(): Promise<void>;
}

@Injectable()
export class ReportExportStore implements ReportExportStoreContract {
  protected readonly pipeline = inject(PipelineService);
  private readonly clipboardFeedback = createClipboardFeedbackController(inject(DestroyRef));

  readonly busy: WritableSignal<boolean> = signal(false);
  readonly downloadingId: WritableSignal<string | null> = signal(null);
  readonly loadingHistory: WritableSignal<boolean> = signal(false);
  readonly history: WritableSignal<SavedReportEntry[]> = signal([]);
  readonly historyError: WritableSignal<boolean> = signal(false);
  readonly status: WritableSignal<string> = signal('');
  readonly statusState: WritableSignal<AsyncStatusState | null> = signal(null);
  readonly copied: WritableSignal<boolean> = signal(false);

  protected readonly exported = signal<{ report: PipelineReport; hash: string } | null>(null);

  readonly exportHash: Signal<string> = computed(() => {
    const current = this.exported();
    return current?.report === this.pipeline.generatedReport() ? current.hash : '';
  });

  private async exportReport(): Promise<PipelineReport> {
    await this.pipeline.ensureAllPresetsLoaded();
    const report = this.pipeline.generatedReport();
    const digest = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(reportPreimage(report)),
    );
    const hash = Array.from(new Uint8Array(digest), (byte) =>
      byte.toString(16).padStart(2, '0'),
    ).join('');
    this.exported.set({ report, hash });
    return { ...report, report_hash: hash };
  }

  private triggerDownload(payload: unknown): void {
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }),
    );
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'arkhe_report.json';
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async copyJson(): Promise<void> {
    this.clipboardFeedback.cancel();
    try {
      const payload = await this.exportReport();
      if (this.clipboardFeedback.isDestroyed()) return;
      await this.clipboardFeedback.writeText(JSON.stringify(payload, null, 2));
      if (this.clipboardFeedback.isDestroyed()) return;
      this.historyError.set(false);
      this.copied.set(true);
      const message = 'JSON do relatório copiado para a área de transferência.';
      this.status.set(message);
      this.statusState.set({ tone: 'success', message });
      this.clipboardFeedback.schedule(() => this.copied.set(false));
    } catch {
      this.clipboardFeedback.cancel();
      if (this.clipboardFeedback.isDestroyed()) return;
      this.copied.set(false);
      this.historyError.set(true);
      const message = 'Não foi possível copiar. Use o download.';
      this.status.set(message);
      this.statusState.set({ tone: 'error', message });
    }
  }

  async downloadJson(): Promise<void> {
    try {
      this.triggerDownload(await this.exportReport());
      this.historyError.set(false);
    } catch {
      this.historyError.set(true);
      const message = 'Não foi possível gerar a exportação.';
      this.status.set(message);
      this.statusState.set({ tone: 'error', message });
    }
  }

  async loadHistory(): Promise<void> {
    this.loadingHistory.set(true);
    this.statusState.set({
      tone: 'loading',
      message: 'Carregando histórico de análises salvas…',
    });
    try {
      const response = await fetch('/api/reports');
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const entries = (await response.json()) as SavedReportEntry[];
      this.history.set(entries);
      this.historyError.set(false);
      const message = entries.length ? 'Histórico atualizado.' : 'Nenhuma análise salva.';
      this.status.set(message);
      this.statusState.set({
        tone: entries.length ? 'success' : 'empty',
        message,
      });
    } catch {
      this.historyError.set(true);
      const message = 'Histórico indisponível. Verifique o servidor.';
      this.status.set(message);
      this.statusState.set({
        tone: 'error',
        message,
        retryable: true,
      });
    } finally {
      this.loadingHistory.set(false);
    }
  }

  private readCsrfToken(): string | null {
    if (typeof document === 'undefined') return null;
    const content = document
      .querySelector('meta[name="arkhe-csrf-token"]')
      ?.getAttribute('content')
      ?.trim();
    return content || null;
  }

  async saveReport(): Promise<void> {
    if (this.busy()) return;
    this.busy.set(true);
    this.statusState.set({
      tone: 'loading',
      message: 'Salvando análise no servidor…',
    });
    try {
      const csrfToken = this.readCsrfToken();
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (csrfToken) {
        headers['X-Arkhe-CSRF'] = csrfToken;
      }
      const response = await fetch('/api/reports', {
        method: 'POST',
        credentials: 'same-origin',
        headers,
        body: JSON.stringify(await this.exportReport()),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const saved = (await response.json()) as { id: string };
      await this.loadHistory();
      this.historyError.set(false);
      const message = 'Análise salva. Protocolo: ' + saved.id;
      this.status.set(message);
      this.statusState.set({ tone: 'success', message });
    } catch {
      this.historyError.set(true);
      const message = 'Não foi possível salvar a análise. Tente novamente.';
      this.status.set(message);
      this.statusState.set({
        tone: 'error',
        message,
        retryable: true,
      });
    } finally {
      this.busy.set(false);
    }
  }

  async downloadSaved(id: string): Promise<void> {
    if (this.downloadingId() === id) return;
    this.downloadingId.set(id);
    this.statusState.set({
      tone: 'loading',
      message: 'Baixando análise salva…',
    });
    try {
      const response = await fetch('/api/reports/' + encodeURIComponent(id));
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const contentType = response.headers.get('content-type') ?? '';
      if (!contentType.toLowerCase().includes('application/json')) {
        throw new Error(`Unexpected content-type: ${contentType || 'missing'}`);
      }
      this.triggerDownload(await response.json());
      this.historyError.set(false);
      const message = 'Análise salva baixada.';
      this.status.set(message);
      this.statusState.set({ tone: 'success', message });
    } catch {
      this.historyError.set(true);
      const message = 'Não foi possível recuperar a análise salva.';
      this.status.set(message);
      this.statusState.set({ tone: 'error', message });
    } finally {
      if (this.downloadingId() === id) {
        this.downloadingId.set(null);
      }
    }
  }
}
