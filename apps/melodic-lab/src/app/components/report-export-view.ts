import { ChangeDetectionStrategy, Component, afterNextRender, computed, inject } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { ArkheScrollRegionDirective } from '@arkhe/preflight-a11y';
import { PipelineService } from '../services/pipeline.service';
import { ReportExportStore } from '../services/report-export.store';
import { AsyncStatusBanner } from '../shared/async-state-primitives';
import { PreflightVerificationCard, buildAudioPath, sanitizeForFilename } from './preflight-verification-card';

@Component({
  selector: 'app-report-export-view',
  changeDetection: ChangeDetectionStrategy.OnPush,
  providers: [ReportExportStore],
  imports: [MatIconModule, ArkheScrollRegionDirective, AsyncStatusBanner, PreflightVerificationCard],
  template: `
    @let current = report();
    <div class="rounded-2xl border border-slate-800 bg-slate-900/40 p-5 space-y-5">
      <div class="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div class="space-y-1">
          <div class="flex items-center gap-2 text-[11px] font-mono">
            <span class="px-2 py-0.5 rounded-md bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">RELATÓRIO FORENSE</span>
            <span class="text-slate-400">SCHEMA {{ current.schema_version || 'v2.4.1' }}</span>
          </div>
          <h2 class="text-base font-bold text-white flex items-center gap-2">
            <mat-icon class="text-amber-400 text-lg" aria-hidden="true" svgIcon="verified"></mat-icon>
            <span>Integridade Criptográfica e Relatório Forense JSON</span>
          </h2>
          <p class="text-xs text-slate-400">
            SHA-256 calculado sobre o JSON canônico (chaves ordenadas, excluindo report_hash). Metadados de presets não comprovam identidade nem ancoragem.
          </p>
        </div>

        <div class="flex items-center gap-2 shrink-0">
          <button type="button" (click)="store.copyJson()" class="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border melodic-control-border bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono transition cursor-pointer">
            <mat-icon class="text-sm" aria-hidden="true" [svgIcon]="store.copied() ? 'check' : 'content_copy'"></mat-icon>
            <span>{{ store.copied() ? 'Copiado!' : 'Copiar JSON' }}</span>
          </button>
          <button type="button" (click)="store.downloadJson()" class="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-500 bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 text-xs font-mono font-bold transition cursor-pointer">
            <mat-icon class="text-sm" aria-hidden="true" svgIcon="download"></mat-icon>
            <span>Baixar arkhe_report.json</span>
          </button>
        </div>
      </div>

      <div class="space-y-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4 text-sm">
        <div class="flex flex-wrap items-center gap-2">
          <button type="button" (click)="store.saveReport()" [disabled]="store.busy()" class="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border melodic-control-border bg-slate-800 hover:bg-slate-700 text-white text-xs font-mono transition disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer">
            <mat-icon class="text-sm text-amber-400" aria-hidden="true" svgIcon="cloud_upload"></mat-icon>
            <span>{{ store.busy() ? 'Salvando…' : 'Salvar análise no servidor' }}</span>
          </button>
          <button type="button" (click)="store.loadHistory()" [disabled]="store.busy() || store.loadingHistory()" class="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border melodic-control-border bg-slate-800 hover:bg-slate-700 text-white text-xs font-mono transition disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer">
            <mat-icon class="text-sm text-slate-300" aria-hidden="true" svgIcon="refresh"></mat-icon>
            <span>{{ store.loadingHistory() ? 'Atualizando…' : 'Atualizar histórico' }}</span>
          </button>
        </div>

        <app-async-status-banner [state]="store.statusState()" [retryDisabled]="store.busy() || store.loadingHistory()" (retry)="store.loadHistory()" />

        @for (entry of store.history(); track entry.id) {
          <div class="flex flex-wrap items-center justify-between gap-3 px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-300">
            <span>{{ entry.title }} · {{ entry.generated_at }}</span>
            <button type="button" (click)="store.downloadSaved(entry.id)" [disabled]="store.downloadingId() === entry.id" class="text-amber-300 hover:text-amber-200 underline cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed">{{ store.downloadingId() === entry.id ? 'Baixando…' : 'Baixar análise salva' }}</button>
          </div>
        } @empty {
          @if (!store.historyError() && !store.loadingHistory()) {
            <div data-testid="report-history-empty" class="rounded-xl border border-dashed border-slate-800 bg-slate-950/50 px-4 py-3 text-xs text-slate-400 flex items-center gap-2">
              <mat-icon class="text-sm text-slate-500 shrink-0" aria-hidden="true" svgIcon="info"></mat-icon>
              <span>Nenhuma análise salva no servidor ainda. Clique em <strong class="text-slate-200">Salvar análise no servidor</strong> para registrar este relatório.</span>
            </div>
          }
        }
      </div>

      <div class="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div class="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-950/80 p-5 space-y-5">
          <div class="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 class="text-sm font-bold text-white flex items-center gap-2">
              <mat-icon class="text-amber-400 text-base" aria-hidden="true" svgIcon="lock_clock"></mat-icon>
              <span>Painel de Proveniência e Resumos Criptográficos</span>
            </h3>
            <span class="text-[10px] font-mono text-slate-400">SHA-256 · Ed25519</span>
          </div>

          <section class="space-y-2">
            <h4 class="text-[11px] font-mono uppercase tracking-wider text-slate-400">Alvo A / B (Áudio e MIDI)</h4>
            <div class="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950">
              <table data-testid="provenance-hash-table" class="w-full text-left border-collapse font-mono text-xs">
                <thead>
                  <tr class="border-b border-slate-800 bg-slate-900/70 text-[10px] text-slate-400">
                    <th scope="col" class="py-2 px-3">Alvo</th>
                    <th scope="col" class="py-2 px-3">Áudio SHA-256</th>
                    <th scope="col" class="py-2 px-3">MIDI SHA-256</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-800/80">
                  <tr>
                    <td class="py-2.5 px-3 font-semibold text-slate-100 whitespace-nowrap">Alvo A</td>
                    <td class="py-2.5 px-3 break-all select-all" [class]="current.target_a.sha256 ? 'text-amber-300' : 'text-slate-400'">{{ current.target_a.sha256 || 'Não medido' }}</td>
                    <td class="py-2.5 px-3 break-all select-all" [class]="current.similarity.melodic.a.midi_sha256 ? 'text-emerald-300' : 'text-slate-400'">{{ current.similarity.melodic.a.midi_sha256 || 'Não medido' }}</td>
                  </tr>
                  <tr>
                    <td class="py-2.5 px-3 font-semibold text-slate-100 whitespace-nowrap">Alvo B</td>
                    <td class="py-2.5 px-3 break-all select-all" [class]="current.target_b.sha256 ? 'text-amber-300' : 'text-slate-400'">{{ current.target_b.sha256 || 'Não medido' }}</td>
                    <td class="py-2.5 px-3 break-all select-all" [class]="current.similarity.melodic.b.midi_sha256 ? 'text-emerald-300' : 'text-slate-400'">{{ current.similarity.melodic.b.midi_sha256 || 'Não medido' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <section class="space-y-2">
            <h4 class="text-[11px] font-mono uppercase tracking-wider text-slate-400">Artefatos do Relatório</h4>
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 font-mono text-xs">
              <div class="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <span class="text-[10px] text-slate-400 block">Script SHA-256</span>
                <span class="text-amber-400 break-all select-all">{{ current.script_sha256 || 'Não medido nesta análise de navegador' }}</span>
              </div>
              <div class="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <span class="text-[10px] text-slate-400 block">SHA-256 do Relatório</span>
                <span class="break-all select-all" [class]="store.exportHash() ? 'text-emerald-400' : 'text-slate-400'">{{ store.exportHash() || 'Calculado ao copiar, baixar ou salvar' }}</span>
              </div>
            </div>
          </section>

          @if (current.anchor; as anchor) {
            <div class="p-4 rounded-xl bg-slate-950 border border-teal-500/35 border-l-4 border-l-teal-400 space-y-2.5 font-mono text-xs">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <span class="text-teal-300 font-bold flex items-center gap-1.5">
                  <mat-icon class="text-base text-teal-400" aria-hidden="true" svgIcon="link"></mat-icon>
                  <span>ANCORAGEM SOLANA DEVNET E RAIZ MMR</span>
                </span>
                @if (current.c2pa; as c2pa) {
                  <span class="px-2 py-0.5 rounded font-bold text-[10px]" [class]="c2pa.valid ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'">{{ c2pa.valid ? 'Ed25519 VERIFICADO' : 'Ed25519 NÃO VERIFICADO' }}</span>
                }
              </div>
              <div class="grid grid-cols-1 gap-2 text-[11px]">
                <div class="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                  <span class="text-slate-400">Assinatura da Transação</span>
                  <a [href]="anchor.explorer_url" target="_blank" rel="noopener noreferrer" class="text-sky-400 hover:text-sky-300 underline break-all inline-flex items-center gap-1">
                    <span>{{ anchor.tx_signature }}</span>
                    <mat-icon class="text-xs shrink-0" aria-hidden="true" svgIcon="open_in_new"></mat-icon>
                  </a>
                </div>
                <div class="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                  <span class="text-slate-400">Raiz Merkle Mountain Range (MMR)</span>
                  <span class="text-teal-300 break-all select-all">{{ anchor.mmr_root }}</span>
                </div>
              </div>
            </div>
          }
        </div>

        <div class="lg:col-span-5">
          <app-preflight-verification-card [report]="current" [exportHash]="store.exportHash()" />
        </div>
      </div>

      <div class="space-y-3">
        <details class="rounded-xl border border-slate-800 bg-slate-950/70 overflow-hidden">
          <summary class="px-4 py-3 text-xs font-mono font-bold text-slate-200 cursor-pointer flex items-center justify-between">
            <span class="inline-flex items-center gap-2"><mat-icon class="text-sm text-amber-400" aria-hidden="true" svgIcon="terminal"></mat-icon><span>CLI de Geração do Pipeline</span></span>
            <span class="text-[10px] text-slate-400">Python v11</span>
          </summary>
          <div class="border-t border-slate-800 p-4">
            <pre class="p-3 rounded-lg bg-slate-900 border border-slate-800 text-[11px] font-mono text-amber-300 overflow-x-auto select-all">{{ cliPipelineCommand() }}</pre>
          </div>
        </details>

        <details open class="rounded-xl border border-slate-800 bg-slate-950/70 overflow-hidden">
          <summary class="px-4 py-3 text-xs font-mono font-bold text-slate-200 cursor-pointer flex items-center justify-between">
            <span class="inline-flex items-center gap-2"><mat-icon class="text-sm text-emerald-400" aria-hidden="true" svgIcon="code"></mat-icon><span>JSON da análise (antes da exportação)</span></span>
            <span class="text-[10px] text-slate-400">ISO 8601: {{ current.generated_at }}</span>
          </summary>
          <div class="border-t border-slate-800 p-4">
            <pre arkheScrollRegion="Prévia JSON do relatório forense" class="p-4 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 max-h-96 overflow-y-auto custom-scrollbar select-all">{{ formattedJson() }}</pre>
          </div>
        </details>
      </div>
    </div>
  `,
})
export class ReportExportView {
  readonly pipeline = inject(PipelineService);
  readonly store = inject(ReportExportStore);

  readonly report = this.pipeline.generatedReport;
  readonly history = this.store.history;
  readonly loadingHistory = this.store.loadingHistory;
  readonly status = this.store.status;
  readonly historyError = this.store.historyError;

  readonly cliPipelineCommand = computed(() => {
    const r = this.report();
    const audioA = buildAudioPath(r.target_a.title, r.target_a.year);
    const audioB = buildAudioPath(r.target_b.title, r.target_b.year);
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
  });

  readonly formattedJson = computed(() => JSON.stringify(this.report(), null, 2));

  constructor() {
    afterNextRender(() => {
      void this.store.loadHistory();
    });
  }

  sanitizeForFilename(name: string): string {
    return sanitizeForFilename(name);
  }
}
