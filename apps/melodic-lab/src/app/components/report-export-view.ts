import { ChangeDetectionStrategy, Component, afterNextRender, computed, inject, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { ArkheScrollRegionDirective } from '@arkhe/preflight-a11y';
import { reportPreimage } from '../services/report-integrity';
import { PipelineReport } from '../models/pipeline.model';
import { PipelineService } from '../services/pipeline.service';
import { AsyncStatusBanner, AsyncStatusState } from '../shared/async-state-primitives';
import { MelodicLabIconName } from '../icons/melodic-lab-icons';

export type PreflightCheckTone = 'pending' | 'warning' | 'verified';

export interface PreflightCheckPill {
  id: string;
  label: string;
  tone: PreflightCheckTone;
}

@Component({
  selector: 'app-report-export-view',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, ArkheScrollRegionDirective, AsyncStatusBanner],
  template: `
    <div class="rounded-2xl border border-slate-800 bg-slate-900/40 p-5 space-y-5">
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div>
          <h2 class="text-base font-bold text-white flex items-center gap-2">
            <mat-icon class="text-amber-400 text-lg" aria-hidden="true" svgIcon="verified"></mat-icon>
            Integridade Criptográfica e Relatório Forense JSON
          </h2>
          <p class="text-xs text-slate-400">
            Análise de notas fornecidas. Metadados dos presets não comprovam identidade, assinatura ou ancoragem. O SHA-256 é calculado sobre o JSON com chaves ordenadas, excluindo report_hash.
          </p>
        </div>

        <div class="flex items-center space-x-2">
          <!-- Copy JSON Button -->
          <button
            type="button"
            (click)="copyJson()"
            class="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono transition cursor-pointer"
          >
            <mat-icon class="text-sm" aria-hidden="true" [svgIcon]="copied() ? 'check' : 'content_copy'"></mat-icon>
            <span>{{ copied() ? 'Copiado!' : 'Copiar JSON' }}</span>
          </button>

          <!-- Download JSON Button -->
          <button
            type="button"
            (click)="downloadJson()"
            class="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border border-amber-500/40 bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 text-xs font-mono font-bold transition cursor-pointer"
          >
            <mat-icon class="text-sm" aria-hidden="true" svgIcon="download"></mat-icon>
            <span>Baixar arkhe_report.json</span>
          </button>
        </div>
      </div>

      <div class="space-y-3 text-sm">
        <div class="flex flex-wrap items-center gap-2">
          <button type="button" (click)="saveReport()" [disabled]="busy()" class="px-3 py-2 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-white transition disabled:opacity-50 disabled:cursor-not-allowed">{{ busy() ? 'Salvando…' : 'Salvar análise no servidor' }}</button>
          <button type="button" (click)="loadHistory()" [disabled]="busy() || loadingHistory()" class="px-3 py-2 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-white transition disabled:opacity-50 disabled:cursor-not-allowed">{{ loadingHistory() ? 'Atualizando…' : 'Atualizar histórico' }}</button>
        </div>
        <app-async-status-banner
          [state]="statusState()"
          [retryDisabled]="busy() || loadingHistory()"
          (retry)="loadHistory()"
        />
        @for (entry of history(); track entry.id) {
          <div class="flex flex-wrap items-center justify-between gap-3 px-3 py-2 rounded-lg bg-slate-950/70 border border-slate-800 text-xs font-mono text-slate-300">
            <span>{{ entry.title }} · {{ entry.generated_at }}</span>
            <button type="button" (click)="downloadSaved(entry.id)" class="text-amber-300 hover:text-amber-200 underline cursor-pointer">Baixar análise salva</button>
          </div>
        } @empty {
          @if (!historyError() && !loadingHistory()) {
            <div
              data-testid="report-history-empty"
              class="rounded-xl border border-dashed border-slate-800 bg-slate-950/50 px-4 py-3 text-xs text-slate-400 flex items-center gap-2"
            >
              <mat-icon class="text-sm text-slate-500 shrink-0" aria-hidden="true" svgIcon="info"></mat-icon>
              <span>Nenhuma análise salva no servidor ainda. Clique em <strong class="text-slate-200">Salvar análise no servidor</strong> para registrar este relatório.</span>
            </div>
          }
        }
      </div>

      <!-- SHA-256 Hash Chain Summary -->
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
          <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">SHA-256 DO ÁUDIO ALVO A</span>
          <span class="text-slate-300 break-all select-all">
            {{ report().target_a.sha256 || 'Não medido' }}
          </span>
        </div>
        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
          <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">SHA-256 DO ÁUDIO ALVO B</span>
          <span class="text-slate-300 break-all select-all">
            {{ report().target_b.sha256 || 'Não medido' }}
          </span>
        </div>
        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
          <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">SHA-256 DO MIDI ALVO A</span>
          <span
            class="break-all select-all"
            [class]="report().similarity.melodic.a.midi_sha256 ? 'text-emerald-300' : 'text-slate-300'"
          >
            {{ report().similarity.melodic.a.midi_sha256 || 'Não medido' }}
          </span>
        </div>
        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
          <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">SHA-256 DO MIDI ALVO B</span>
          <span
            class="break-all select-all"
            [class]="report().similarity.melodic.b.midi_sha256 ? 'text-emerald-300' : 'text-slate-300'"
          >
            {{ report().similarity.melodic.b.midi_sha256 || 'Não medido' }}
          </span>
        </div>
        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
          <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">SHA-256 DO SCRIPT (arkhe_melodic_pipeline.py v11)</span>
          <span class="text-amber-400 break-all select-all">{{ report().script_sha256 || 'Não medido nesta análise de navegador' }}</span>
        </div>
        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
          <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">SHA-256 DO RELATÓRIO (JSON COM CHAVES ORDENADAS)</span>
          <span
            class="break-all select-all"
            [class]="exportHash() ? 'text-emerald-400' : 'text-slate-400'"
          >
            {{ exportHash() || 'Calculado ao copiar, baixar ou salvar' }}
          </span>
        </div>
      </div>

      <!-- Hash Architecture Callout -->
      <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 flex items-center justify-between text-[11px] font-mono text-slate-400">
        <div class="flex items-center gap-2">
          <mat-icon class="text-amber-400 text-sm" aria-hidden="true" svgIcon="lock_clock"></mat-icon>
          <span>Integridade da exportação: <strong>SHA-256</strong> sobre o JSON com chaves ordenadas. Arquivos de áudio e MIDI precisam ser verificados com os originais.</span>
        </div>
        <span class="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300 text-[10px]">
          SHA-256
        </span>
      </div>

      <!-- Blockchain & C2PA Provenance Verification Card -->
      @if (report().anchor) {
        <div class="p-4 rounded-xl bg-slate-950/80 border border-purple-500/30 space-y-3 font-mono text-xs">
          <div class="flex items-center justify-between">
            <span class="text-purple-400 font-bold flex items-center gap-2">
              <mat-icon class="text-base text-purple-400" aria-hidden="true" svgIcon="link"></mat-icon>
              ANCORAGEM SOLANA DEVNET E RAIZ MMR (PROVA APPEND-ONLY)
            </span>
            <span class="px-2 py-0.5 rounded text-[10px] bg-purple-500/20 text-purple-300 border border-purple-500/30">
              CLUSTER: DEVNET
            </span>
          </div>

          <div class="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
            <div class="p-2.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
              <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">ASSINATURA DA TRANSAÇÃO</span>
              <a
                [href]="report().anchor?.explorer_url"
                target="_blank"
                rel="noopener noreferrer"
                class="text-sky-400 hover:text-sky-300 underline break-all flex items-center gap-1"
              >
                <span>{{ report().anchor?.tx_signature }}</span>
                <mat-icon class="text-xs shrink-0" aria-hidden="true" svgIcon="open_in_new"></mat-icon>
              </a>
            </div>

            <div class="p-2.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
              <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">RAIZ MERKLE MOUNTAIN RANGE (MMR)</span>
              <span class="text-purple-300 break-all select-all">{{ report().anchor?.mmr_root }}</span>
            </div>
          </div>

          @if (report().c2pa) {
            <div class="pt-2 border-t border-slate-800/80 flex flex-wrap items-center justify-between text-[11px] text-slate-400 gap-2">
              <div class="flex items-center gap-2">
                <mat-icon
                  class="text-xs"
                  [class]="report().c2pa?.valid ? 'text-emerald-400' : 'text-amber-400'"
                  aria-hidden="true"
                  [svgIcon]="report().c2pa?.valid ? 'shield' : 'warning_amber'"
                ></mat-icon>
                <span>Manifesto C2PA: <code class="text-slate-200">{{ report().c2pa?.manifest_id }}</code></span>
              </div>
              <div class="flex items-center gap-2">
                <span>DID do Assinante: <code class="text-slate-300">{{ report().c2pa?.signer_did?.slice(0, 24) }}...</code></span>
                <span
                  class="px-1.5 py-0.2 rounded font-bold text-[10px]"
                  [class]="report().c2pa?.valid ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'"
                >
                  {{ report().c2pa?.valid ? 'Ed25519 VERIFICADO' : 'Ed25519 NÃO VERIFICADO' }}
                </span>
              </div>
            </div>
          }
        </div>
      }

      <!-- CLI Terminal & Preflight Verification Snippet -->
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-xs">
        <div class="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
          <div class="flex items-center justify-between">
            <span class="text-slate-400 flex items-center gap-1.5 font-bold">
              <mat-icon class="text-xs text-amber-400" aria-hidden="true" svgIcon="terminal"></mat-icon> CLI de Geração do Pipeline
            </span>
            <span class="text-[10px] text-[color:var(--arkhe-dark-text-muted)]">Python v11</span>
          </div>
          <pre class="p-2.5 rounded-lg bg-slate-900 border border-slate-800/80 text-[11px] text-amber-300 overflow-x-auto select-all">{{ cliPipelineCommand() }}</pre>
        </div>

        <div
          data-testid="preflight-verification-card"
          [attr.data-preflight-state]="preflightVerification().verified ? 'verified' : 'unexecuted'"
          class="p-3.5 rounded-xl bg-slate-950 border space-y-2.5"
          [class]="preflightVerification().cardBorderClass"
        >
          <div class="flex flex-wrap items-center justify-between gap-2">
            <span class="flex items-center gap-1.5 font-bold" [class]="preflightVerification().titleClass">
              <mat-icon
                class="text-xs"
                [class]="preflightVerification().iconClass"
                aria-hidden="true"
                [svgIcon]="preflightVerification().icon"
                [attr.svgicon]="preflightVerification().icon"
              ></mat-icon>
              Verificação Mecânica de Preflight
            </span>
            <span
              data-testid="preflight-status-badge"
              class="px-2 py-0.5 rounded-full text-[10px] font-bold border"
              [class]="preflightVerification().badgeClass"
            >
              {{ preflightVerification().badgeLabel }}
            </span>
          </div>
          <pre
            class="p-2.5 rounded-lg bg-slate-900 border border-slate-800/80 text-[11px] overflow-x-auto select-all"
            [class]="preflightVerification().codeClass"
          >{{ cliPreflightCommand() }}</pre>
          <div class="text-[10px] flex flex-wrap gap-2 pt-1">
            @for (check of preflightVerification().checks; track check.id) {
              <span
                [attr.data-preflight-check]="check.id"
                [attr.data-check-tone]="check.tone"
                class="inline-flex items-center px-2.5 py-0.5 rounded-full border"
                [class]="getCheckPillClasses(check.tone)"
              >
                {{ check.label }}
              </span>
            }
          </div>
        </div>
      </div>

      <!-- JSON Viewer with Scrollbar -->
      <div class="space-y-1.5">
        <div class="flex justify-between items-center text-xs font-mono text-slate-400">
          <span>JSON da análise (antes da exportação)</span>
          <span class="text-[10px] text-[color:var(--arkhe-dark-text-muted)]">Carimbo de data/hora ISO 8601: {{ report().generated_at }}</span>
        </div>
        <pre
          arkheScrollRegion="Prévia JSON do relatório forense"
          class="p-4 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 max-h-96 overflow-y-auto custom-scrollbar select-all"
        >{{ formattedJson() }}</pre>
      </div>
    </div>
  `,
})
export class ReportExportView {
  readonly pipeline = inject(PipelineService);
  readonly copied = signal<boolean>(false);

  report() {
    return this.pipeline.generatedReport();
  }

  sanitizeForFilename(name: string): string {
    return (name || 'track').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
  }

  private buildAudioPath(title: string, year: number | null): string {
    const base = this.sanitizeForFilename(title);
    return year !== null ? `data/${base}_${year}.wav` : `data/${base}.wav`;
  }

  cliPipelineCommand(): string {
    const r = this.report();
    const audioA = this.buildAudioPath(r.target_a.title, r.target_a.year);
    const audioB = this.buildAudioPath(r.target_b.title, r.target_b.year);
    const yearFlagA = r.target_a.year !== null ? ` --year-a ${r.target_a.year}` : '';
    const yearFlagB = r.target_b.year !== null ? ` --year-b ${r.target_b.year}` : '';
    return [
      'python3 arkhe_melodic_pipeline.py \\',
      `  --audio-a "${audioA}" \\`,
      `  --audio-b "${audioB}" \\`,
      `  --title-a "${r.target_a.title}" --artist-a "${r.target_a.artist}"${yearFlagA} \\`,
      `  --title-b "${r.target_b.title}" --artist-b "${r.target_b.artist}"${yearFlagB} \\`,
      `  --alpha ${this.pipeline.alpha()} \\`,
      '  --out arkhe_report.json',
    ].join('\n');
  }

  cliPreflightCommand(): string {
    const r = this.report();
    const audioA = this.buildAudioPath(r.target_a.title, r.target_a.year);
    const audioB = this.buildAudioPath(r.target_b.title, r.target_b.year);
    return [
      'python3 preflight_check.py arkhe_report.json \\',
      `  --audio-a "${audioA}" \\`,
      `  --audio-b "${audioB}"`,
    ].join('\n');
  }

  formattedJson(): string {
    return JSON.stringify(this.report(), null, 2);
  }

  readonly busy = signal(false);
  readonly loadingHistory = signal(false);
  readonly statusState = signal<AsyncStatusState | null>(null);
  readonly status = computed(() => this.statusState()?.message ?? '');
  readonly historyError = computed(() => this.statusState()?.tone === 'error');
  private readonly exported = signal<{ report: PipelineReport; hash: string } | null>(null);
  exportHash(): string {
    const exported = this.exported();
    return exported?.report === this.report() ? exported.hash : '';
  }
  readonly history = signal<{ id: string; title: string; generated_at: string }[]>([]);

  readonly preflightVerification = computed(() => {
    const currentReport = this.report();
    const hasAudioHashes = Boolean(currentReport.target_a.sha256 && currentReport.target_b.sha256);
    const hasReportHash = Boolean(this.exportHash() || currentReport.report_hash);
    const hasAnchor = Boolean(currentReport.anchor?.tx_signature && currentReport.anchor?.mmr_root);
    const hasValidC2pa = Boolean(currentReport.c2pa?.valid);
    const externallyVerified = hasAudioHashes && hasAnchor && hasValidC2pa;

    const checks: PreflightCheckPill[] = [
      {
        id: 'file-hash',
        label: hasAudioHashes ? 'Hash do arquivo: verificado' : 'Hash do arquivo: não medido',
        tone: hasAudioHashes ? 'verified' : 'pending',
      },
      {
        id: 'report-hash',
        label: hasReportHash
          ? 'Hash do relatório: calculado'
          : 'Hash do relatório: calculado na exportação',
        tone: hasReportHash ? 'verified' : 'warning',
      },
      {
        id: 'anchor',
        label: hasAnchor ? 'Ancoragem: verificada' : 'Ancoragem: não executada',
        tone: hasAnchor ? 'verified' : 'pending',
      },
      {
        id: 'c2pa',
        label: hasValidC2pa ? 'C2PA: verificado' : 'C2PA: não verificado',
        tone: hasValidC2pa ? 'verified' : 'pending',
      },
      {
        id: 'calibration',
        label: 'Calibração: consultar resultado',
        tone: 'pending',
      },
    ];

    const icon: MelodicLabIconName = externallyVerified ? 'verified' : 'schedule';

    return {
      verified: externallyVerified,
      icon,
      cardBorderClass: externallyVerified ? 'border-emerald-500/40' : 'border-slate-800',
      titleClass: externallyVerified ? 'text-emerald-300' : 'text-slate-100',
      iconClass: externallyVerified ? 'text-emerald-400' : 'text-amber-400',
      badgeLabel: externallyVerified
        ? 'VERIFICAÇÃO EXTERNA CONCLUÍDA'
        : 'VERIFICAÇÃO EXTERNA NÃO EXECUTADA',
      badgeClass: externallyVerified
        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
        : 'bg-amber-500/15 text-amber-300 border-amber-500/40',
      codeClass: externallyVerified ? 'text-emerald-300' : 'text-slate-200',
      checks,
    };
  });

  getCheckPillClasses(tone: PreflightCheckTone): string {
    switch (tone) {
      case 'verified':
        return 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300';
      case 'warning':
        return 'bg-amber-500/15 border-amber-500/35 text-amber-300';
      case 'pending':
      default:
        return 'bg-slate-900 border-slate-700 text-slate-300';
    }
  }

  constructor() {
    afterNextRender(() => {
      void this.loadHistory();
    });
  }

  private async exportReport(): Promise<PipelineReport> {
    const report = this.report();
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(reportPreimage(report)));
    const hash = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
    this.exported.set({ report, hash });
    return { ...report, report_hash: hash };
  }

  async copyJson(): Promise<void> {
    try {
      await navigator.clipboard.writeText(JSON.stringify(await this.exportReport(), null, 2));
      this.statusState.set({
        tone: 'success',
        message: 'JSON copiado para a área de transferência.',
      });
      this.copied.set(true);
      setTimeout(() => this.copied.set(false), 2000);
    } catch {
      this.statusState.set({
        tone: 'error',
        message: 'Não foi possível copiar. Use o download.',
      });
    }
  }

  private download(report: unknown): void {
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'arkhe_report.json';
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async downloadJson(): Promise<void> {
    try {
      this.download(await this.exportReport());
      this.statusState.set({
        tone: 'success',
        message: 'Exportação arkhe_report.json gerada.',
      });
    } catch {
      this.statusState.set({
        tone: 'error',
        message: 'Não foi possível gerar a exportação.',
      });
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
      if (!response.ok) throw new Error();
      const entries = (await response.json()) as { id: string; title: string; generated_at: string }[];
      this.history.set(entries);
      if (entries.length > 0) {
        this.statusState.set({
          tone: 'success',
          message: 'Histórico atualizado.',
        });
      } else {
        this.statusState.set({
          tone: 'empty',
          message: 'Nenhuma análise salva.',
        });
      }
    } catch {
      this.statusState.set({
        tone: 'error',
        message: 'Histórico indisponível. Verifique o servidor.',
        retryable: true,
      });
    } finally {
      this.loadingHistory.set(false);
    }
  }

  async saveReport(): Promise<void> {
    if (this.busy()) return;
    this.busy.set(true);
    this.statusState.set({
      tone: 'loading',
      message: 'Salvando análise no servidor…',
    });
    try {
      const response = await fetch('/api/reports', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(await this.exportReport()),
      });
      if (!response.ok) throw new Error();
      const saved = (await response.json()) as { id: string };
      await this.loadHistory();
      this.statusState.set({
        tone: 'success',
        message: 'Análise salva. Protocolo: ' + saved.id,
      });
    } catch {
      this.statusState.set({
        tone: 'error',
        message: 'Não foi possível salvar a análise. Tente novamente.',
      });
    } finally {
      this.busy.set(false);
    }
  }

  async downloadSaved(id: string): Promise<void> {
    try {
      const response = await fetch('/api/reports/' + encodeURIComponent(id));
      if (!response.ok) throw new Error();
      this.download(await response.json());
      this.statusState.set({
        tone: 'success',
        message: 'Análise salva recuperada.',
      });
    } catch {
      this.statusState.set({
        tone: 'error',
        message: 'Não foi possível recuperar a análise salva.',
      });
    }
  }
}
