import {ChangeDetectionStrategy, Component, computed, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {
  ArkheFileUploadComponent,
  ArkheIconButtonComponent,
  ArkheStatusRegionComponent,
} from '@arkhe/preflight-a11y';
import {ArkheLedger} from '../models/arkhe.types';
import {AudioComparativeMetricsView, AudioDeckView} from '../models/tab-views.types';
const DEFAULT_UNMEASURED_METRICS: AudioComparativeMetricsView = {
  source: 'unmeasured',
  badgeLabel: 'Não Medido',
  methodNote: 'Aguardando métricas comparativas do ledger ou análise DSP local no navegador.',
  cards: [],
  errorDetail: null,
};

@Component({
  selector: 'app-audio-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [
    MatIconModule,
    ArkheFileUploadComponent,
    ArkheIconButtonComponent,
    ArkheStatusRegionComponent,
  ],
  template: `
    <div class="space-y-6">
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <div class="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 class="text-base font-semibold text-white flex items-center gap-2">
              <mat-icon class="text-cyan-400" svgIcon="graphic_eq"></mat-icon>
              <span>Laboratório de Formas de Onda e Verificação Criptográfica de Áudio</span>
            </h2>
            <p class="text-xs text-slate-400 mt-1">
              Decodificação acústica PCM (WAV, MP3, FLAC, M4A) e verificação dos contratos <span class="font-mono text-cyan-300">I1a</span> e <span class="font-mono text-cyan-300">I1b</span> (SHA-256 match exato de 32 bytes).
            </p>
          </div>
          @if (currentlyPlaying()) {
            <div class="flex items-center gap-2 px-3 py-1.5 rounded-full bg-cyan-950/80 border border-cyan-700/60 text-cyan-300 text-xs font-mono animate-pulse">
              <mat-icon class="text-sm" svgIcon="volume_up"></mat-icon>
              <span>Reproduzindo Alvo {{ currentlyPlaying() }} ({{ audioPlayProgress().toFixed(0) }}%)</span>
            </div>
          }
        </div>
      </div>

      <!-- Two Waveform Decks -->
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <!-- Deck A -->
        <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 flex flex-col justify-between" data-testid="audio-deck-A">
          <div>
            <div class="flex items-center justify-between pb-3 border-b border-slate-800 gap-2">
              <div class="flex items-center gap-2 min-w-0">
                <span class="w-2.5 h-2.5 rounded-full bg-cyan-400 shrink-0"></span>
                <span class="font-semibold text-sm text-white truncate" data-testid="audio-deck-A-title">Deck A: {{ resolvedDeckA().title }}</span>
              </div>
              <span class="text-xs font-mono text-cyan-400 bg-cyan-950/60 border border-cyan-800/40 px-2 py-0.5 rounded shrink-0">
                {{ resolvedDeckA().isLocalUpload ? 'Alvo A · Local' : 'Alvo A' }}
              </span>
            </div>

            <!-- Metadata & Hashes -->
            <div class="grid grid-cols-2 gap-2 mt-4 text-xs">
              <div class="bg-slate-950/40 p-2.5 rounded-xl border border-slate-800/60">
                <span class="text-[10px] text-slate-400 block">{{ resolvedDeckA().subtitleLabel }}</span>
                <span class="font-medium text-slate-200" data-testid="audio-deck-A-subtitle">{{ resolvedDeckA().subtitle }}</span>
              </div>
              <div class="bg-slate-950/40 p-2.5 rounded-xl border border-slate-800/60">
                <span class="text-[10px] text-slate-400 block">Taxa de Amostragem</span>
                <span class="font-mono text-slate-200" data-testid="audio-deck-A-sample-rate">{{ resolvedDeckA().sampleRateLabel }}</span>
              </div>
              <div class="bg-slate-950/40 p-2.5 rounded-xl border border-slate-800/60 col-span-2">
                <span class="text-[10px] text-slate-400 block">SHA-256 Declarado no Ledger</span>
                <span class="font-mono text-[11px] text-cyan-300 break-all">{{ resolvedDeckA().declaredSha }}</span>
              </div>
              <div class="bg-slate-950/40 p-2.5 rounded-xl border border-slate-800/60 col-span-2">
                <div class="flex items-center justify-between">
                  <span class="text-[10px] text-slate-400">SHA-256 Calculado em Tempo Real</span>
                  <span
                    class="text-[10px] font-mono px-1.5 rounded"
                    [class.bg-emerald-950]="resolvedDeckA().computedSha === resolvedDeckA().declaredSha"
                    [class.text-emerald-300]="resolvedDeckA().computedSha === resolvedDeckA().declaredSha"
                    [class.bg-rose-950]="resolvedDeckA().computedSha !== resolvedDeckA().declaredSha"
                    [class.text-rose-300]="resolvedDeckA().computedSha !== resolvedDeckA().declaredSha">
                    {{ resolvedDeckA().computedSha === resolvedDeckA().declaredSha ? '✓ Match I1a' : '✗ Divergência I1a' }}
                  </span>
                </div>
                <span class="font-mono text-[11px] text-slate-300 break-all">{{ resolvedDeckA().computedSha }}</span>
              </div>
            </div>

            <!-- Waveform Visualization -->
            <div class="mt-4 bg-slate-950 rounded-xl p-4 border border-slate-800 relative overflow-hidden">
              <div class="flex items-center justify-between text-[10px] text-slate-400 mb-2 font-mono">
                <span data-testid="audio-deck-A-waveform-label">{{ resolvedDeckA().waveformLabel }}</span>
                <span>{{ resolvedDeckA().sizeKb }} KB</span>
              </div>
              <div class="h-16 flex items-end gap-1 px-1">
                @for (bar of resolvedDeckA().waveformPoints; track $index) {
                  <div
                    class="flex-1 bg-cyan-400/80 hover:bg-cyan-300 rounded-t transition-all"
                    [style.height.px]="bar">
                  </div>
                }
              </div>
              @if (currentlyPlaying() === 'A') {
                <div
                  class="absolute top-0 bottom-0 w-0.5 bg-cyan-300 shadow-[0_0_8px_cyan] pointer-events-none transition-all"
                  [style.left.%]="audioPlayProgress()">
                </div>
              }
            </div>
          </div>

          <!-- Controls Deck A -->
          <div class="flex flex-wrap items-center justify-between gap-2 mt-5 pt-4 border-t border-slate-800">
            <div class="flex items-center gap-2">
              <button
                type="button"
                (click)="playAudio.emit('A')"
                class="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-all flex items-center gap-1.5 cursor-pointer">
                <mat-icon class="text-sm" [svgIcon]="currentlyPlaying() === 'A' ? 'stop' : 'play_arrow'"></mat-icon>
                <span>{{ currentlyPlaying() === 'A' ? 'Parar Áudio' : 'Reproduzir Faixa' }}</span>
              </button>
              <button
                type="button"
                data-testid="audio-deck-A-download-btn"
                (click)="downloadAudio.emit('A')"
                class="px-3 py-2 rounded-xl border preflight-control-border bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium flex items-center gap-1 cursor-pointer">
                <mat-icon class="text-sm" svgIcon="download"></mat-icon>
                <span>Baixar {{ resolvedDeckA().formatLabel }}</span>
              </button>
            </div>

            <div class="flex items-center gap-2">
              <arkhe-file-upload
                inputId="audio-a-upload-input"
                label="Carregar"
                srLabelSuffix="arquivo de áudio para Deck A"
                tooltip="Arraste ou selecione um arquivo de áudio local"
                accept="audio/*"
                (filesSelected)="audioFilesDropped.emit({target: 'A', files: $event})">
                <mat-icon arkheUploadIcon class="text-sm" aria-hidden="true" svgIcon="upload_file"></mat-icon>
              </arkhe-file-upload>
              <button
                type="button"
                (click)="tamperAudio.emit('A')"
                class="px-3 py-2 rounded-xl bg-rose-950/40 hover:bg-rose-900/60 border border-rose-500 text-rose-300 text-xs font-medium flex items-center gap-1 cursor-pointer"
                title="Injetar ruído malicioso">
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="bug_report"></mat-icon>
                <span>Adulterar</span>
              </button>
              <arkhe-icon-button
                ariaLabel="Restaurar áudio padrão do Deck A"
                title="Restaurar padrão"
                buttonClass="px-2.5 py-2 rounded-xl border preflight-control-border bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs"
                (pressed)="restoreAudio.emit('A')">
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="restart_alt"></mat-icon>
              </arkhe-icon-button>
            </div>
          </div>
        </div>

        <!-- Deck B -->
        <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 flex flex-col justify-between" data-testid="audio-deck-B">
          <div>
            <div class="flex items-center justify-between pb-3 border-b border-slate-800 gap-2">
              <div class="flex items-center gap-2 min-w-0">
                <span class="w-2.5 h-2.5 rounded-full bg-amber-400 shrink-0"></span>
                <span class="font-semibold text-sm text-white truncate" data-testid="audio-deck-B-title">Deck B: {{ resolvedDeckB().title }}</span>
              </div>
              <span class="text-xs font-mono text-amber-400 bg-amber-950/60 border border-amber-800/40 px-2 py-0.5 rounded shrink-0">
                {{ resolvedDeckB().isLocalUpload ? 'Alvo B · Local' : 'Alvo B' }}
              </span>
            </div>

            <!-- Metadata & Hashes -->
            <div class="grid grid-cols-2 gap-2 mt-4 text-xs">
              <div class="bg-slate-950/40 p-2.5 rounded-xl border border-slate-800/60">
                <span class="text-[10px] text-slate-400 block">{{ resolvedDeckB().subtitleLabel }}</span>
                <span class="font-medium text-slate-200" data-testid="audio-deck-B-subtitle">{{ resolvedDeckB().subtitle }}</span>
              </div>
              <div class="bg-slate-950/40 p-2.5 rounded-xl border border-slate-800/60">
                <span class="text-[10px] text-slate-400 block">Taxa de Amostragem</span>
                <span class="font-mono text-slate-200" data-testid="audio-deck-B-sample-rate">{{ resolvedDeckB().sampleRateLabel }}</span>
              </div>
              <div class="bg-slate-950/40 p-2.5 rounded-xl border border-slate-800/60 col-span-2">
                <span class="text-[10px] text-slate-400 block">SHA-256 Declarado no Ledger</span>
                <span class="font-mono text-[11px] text-amber-300 break-all">{{ resolvedDeckB().declaredSha }}</span>
              </div>
              <div class="bg-slate-950/40 p-2.5 rounded-xl border border-slate-800/60 col-span-2">
                <div class="flex items-center justify-between">
                  <span class="text-[10px] text-slate-400">SHA-256 Calculado em Tempo Real</span>
                  <span
                    class="text-[10px] font-mono px-1.5 rounded"
                    [class.bg-emerald-950]="resolvedDeckB().computedSha === resolvedDeckB().declaredSha"
                    [class.text-emerald-300]="resolvedDeckB().computedSha === resolvedDeckB().declaredSha"
                    [class.bg-rose-950]="resolvedDeckB().computedSha !== resolvedDeckB().declaredSha"
                    [class.text-rose-300]="resolvedDeckB().computedSha !== resolvedDeckB().declaredSha">
                    {{ resolvedDeckB().computedSha === resolvedDeckB().declaredSha ? '✓ Match I1b' : '✗ Divergência I1b' }}
                  </span>
                </div>
                <span class="font-mono text-[11px] text-slate-300 break-all">{{ resolvedDeckB().computedSha }}</span>
              </div>
            </div>

            <!-- Waveform Visualization -->
            <div class="mt-4 bg-slate-950 rounded-xl p-4 border border-slate-800 relative overflow-hidden">
              <div class="flex items-center justify-between text-[10px] text-slate-400 mb-2 font-mono">
                <span data-testid="audio-deck-B-waveform-label">{{ resolvedDeckB().waveformLabel }}</span>
                <span>{{ resolvedDeckB().sizeKb }} KB</span>
              </div>
              <div class="h-16 flex items-end gap-1 px-1">
                @for (bar of resolvedDeckB().waveformPoints; track $index) {
                  <div
                    class="flex-1 bg-amber-400/80 hover:bg-amber-300 rounded-t transition-all"
                    [style.height.px]="bar">
                  </div>
                }
              </div>
              @if (currentlyPlaying() === 'B') {
                <div
                  class="absolute top-0 bottom-0 w-0.5 bg-amber-300 shadow-[0_0_8px_gold] pointer-events-none transition-all"
                  [style.left.%]="audioPlayProgress()">
                </div>
              }
            </div>
          </div>

          <!-- Controls Deck B -->
          <div class="flex flex-wrap items-center justify-between gap-2 mt-5 pt-4 border-t border-slate-800">
            <div class="flex items-center gap-2">
              <button
                type="button"
                (click)="playAudio.emit('B')"
                class="px-4 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold text-xs transition-all flex items-center gap-1.5 cursor-pointer">
                <mat-icon class="text-sm" [svgIcon]="currentlyPlaying() === 'B' ? 'stop' : 'play_arrow'"></mat-icon>
                <span>{{ currentlyPlaying() === 'B' ? 'Parar Áudio' : 'Reproduzir Faixa' }}</span>
              </button>
              <button
                type="button"
                data-testid="audio-deck-B-download-btn"
                (click)="downloadAudio.emit('B')"
                class="px-3 py-2 rounded-xl border preflight-control-border bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium flex items-center gap-1 cursor-pointer">
                <mat-icon class="text-sm" svgIcon="download"></mat-icon>
                <span>Baixar {{ resolvedDeckB().formatLabel }}</span>
              </button>
            </div>

            <div class="flex items-center gap-2">
              <arkhe-file-upload
                inputId="audio-b-upload-input"
                label="Carregar"
                srLabelSuffix="arquivo de áudio para Deck B"
                tooltip="Arraste ou selecione um arquivo de áudio local"
                accept="audio/*"
                (filesSelected)="audioFilesDropped.emit({target: 'B', files: $event})">
                <mat-icon arkheUploadIcon class="text-sm" aria-hidden="true" svgIcon="upload_file"></mat-icon>
              </arkhe-file-upload>
              <button
                type="button"
                (click)="tamperAudio.emit('B')"
                class="px-3 py-2 rounded-xl bg-rose-950/40 hover:bg-rose-900/60 border border-rose-500 text-rose-300 text-xs font-medium flex items-center gap-1 cursor-pointer"
                title="Injetar ruído malicioso">
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="bug_report"></mat-icon>
                <span>Adulterar</span>
              </button>
              <arkhe-icon-button
                ariaLabel="Restaurar áudio padrão do Deck B"
                title="Restaurar padrão"
                buttonClass="px-2.5 py-2 rounded-xl border preflight-control-border bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs"
                (pressed)="restoreAudio.emit('B')">
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="restart_alt"></mat-icon>
              </arkhe-icon-button>
            </div>
          </div>
        </div>
      </div>

      <!-- Comparative Metrics -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5" data-testid="audio-comparative-metrics-panel">
        <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
          <h3 class="text-sm font-semibold text-white flex items-center gap-2">
            <mat-icon class="text-indigo-400" aria-hidden="true" svgIcon="compare"></mat-icon>
            <span>Métricas Comparativas Acústicas e Vetoriais</span>
          </h3>
          <div class="flex flex-wrap items-center gap-2">
            <span
              data-testid="audio-metrics-source-badge"
              class="text-[11px] font-mono font-semibold px-2.5 py-0.5 rounded-full border"
              [class.bg-emerald-950/70]="audioMetrics().source === 'ledger'"
              [class.text-emerald-300]="audioMetrics().source === 'ledger'"
              [class.border-emerald-700/60]="audioMetrics().source === 'ledger'"
              [class.bg-cyan-950/70]="audioMetrics().source === 'browser_dsp'"
              [class.text-cyan-300]="audioMetrics().source === 'browser_dsp'"
              [class.border-cyan-700/60]="audioMetrics().source === 'browser_dsp'"
              [class.bg-indigo-950/70]="audioMetrics().source === 'analyzing'"
              [class.text-indigo-300]="audioMetrics().source === 'analyzing'"
              [class.border-indigo-700/60]="audioMetrics().source === 'analyzing'"
              [class.bg-amber-950/70]="audioMetrics().source === 'unmeasured'"
              [class.text-amber-300]="audioMetrics().source === 'unmeasured'"
              [class.border-amber-700/60]="audioMetrics().source === 'unmeasured'">
              {{ audioMetrics().badgeLabel }}
            </span>
            @if (audioMetrics().source === 'ledger' && audioMetrics().melodicStatus; as mStatus) {
              <span class="text-[10px] font-mono text-indigo-300 bg-indigo-950/60 border border-indigo-800/50 px-2 py-0.5 rounded">
                {{ mStatus }}
              </span>
            }
          </div>
        </div>

        <p data-testid="audio-metrics-method-note" class="text-[11px] text-slate-400 mb-3">
          {{ audioMetrics().methodNote }}
        </p>

        <arkhe-status-region
          data-testid="audio-metrics-status-region"
          ariaLabel="Estado das métricas comparativas de áudio"
          [announcement]="unmeasuredAnnouncement()">
          @if (audioMetrics().source === 'analyzing') {
            <div
              data-testid="audio-metrics-analyzing-banner"
              class="mb-3 rounded-xl border border-indigo-500/40 bg-indigo-950/30 px-4 py-3 flex items-start gap-3 text-xs">
              <mat-icon class="text-indigo-300 text-[18px] shrink-0 mt-0.5 animate-spin" aria-hidden="true" svgIcon="refresh"></mat-icon>
              <div class="space-y-0.5 min-w-0">
                <div class="font-semibold text-indigo-200">Analisando áudio PCM localmente…</div>
                <p class="text-slate-200 leading-relaxed">{{ audioMetrics().methodNote }}</p>
              </div>
            </div>
          } @else if (audioMetrics().source === 'unmeasured') {
            <div
              data-testid="audio-metrics-unmeasured-banner"
              class="mb-3 rounded-xl border border-amber-500/40 bg-amber-950/30 px-4 py-3 flex items-start gap-3 text-xs">
              <mat-icon class="text-amber-400 text-[18px] shrink-0 mt-0.5" aria-hidden="true" svgIcon="warning"></mat-icon>
              <div class="space-y-0.5 min-w-0">
                <div class="font-semibold text-amber-200">Métricas comparativas não medidas para o áudio atual</div>
                @if (audioMetrics().errorDetail; as errDetail) {
                  <p data-testid="audio-metrics-unmeasured-error" class="text-slate-200 leading-relaxed">{{ errDetail }}</p>
                } @else {
                  <p class="text-slate-200 leading-relaxed">
                    {{ audioMetrics().reason || 'Os bytes locais divergem do ledger assinado. Execute o pipeline forense CLI para recalcular CLAP e contorno melódico.' }}
                  </p>
                }
              </div>
            </div>
          }
        </arkhe-status-region>

        <div class="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
          @for (card of audioMetrics().cards; track card.id) {
            <div
              [attr.data-testid]="'audio-metric-card-' + card.id"
              class="bg-slate-950/50 p-3.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400 block text-[11px]">{{ card.label }}</span>
              <span
                [attr.data-testid]="card.valueTestId ?? ('metric-' + card.id)"
                class="text-lg font-bold font-mono mt-1 block"
                [class.text-white]="card.tone === 'neutral'"
                [class.text-cyan-300]="card.tone === 'cyan'"
                [class.text-amber-300]="card.tone === 'amber'"
                [class.text-purple-300]="card.tone === 'purple'"
                [class.text-emerald-300]="card.tone === 'emerald'"
                [class.text-rose-300]="card.tone === 'rose'">
                {{ card.value }}
              </span>
              <span class="text-[10px] text-slate-400 font-mono">{{ card.detail }}</span>
            </div>
          }
        </div>
      </div>
    </div>
  `,
})
export class AudioTabComponent {
  readonly currentlyPlaying = input<'A' | 'B' | null>(null);
  readonly audioPlayProgress = input.required<number>();
  readonly currentLedger = input.required<ArkheLedger>();
  readonly deckA = input<AudioDeckView | null>(null);
  readonly deckB = input<AudioDeckView | null>(null);
  readonly audioAComputedSha = input<string>('—');
  readonly audioBComputedSha = input<string>('—');
  readonly audioASizeKb = input<string>('0');
  readonly audioBSizeKb = input<string>('0');
  readonly audioAWaveformPoints = input<readonly number[]>([]);
  readonly audioBWaveformPoints = input<readonly number[]>([]);
  readonly audioMetrics = input<AudioComparativeMetricsView>(DEFAULT_UNMEASURED_METRICS);

  readonly resolvedDeckA = computed<AudioDeckView>(() => {
    const provided = this.deckA();
    if (provided) return provided;
    const target = this.currentLedger().target_a;
    return {
      target: 'A',
      source: 'demo',
      isLocalUpload: false,
      isTampered: false,
      title: target.title,
      fileName: 'alvo_a.wav',
      mimeType: 'audio/wav',
      formatLabel: 'WAV',
      subtitleLabel: 'Compositor / Artista',
      subtitle: `${target.artist} (${target.year})`,
      sizeKb: this.audioASizeKb(),
      sampleRateHz: 44100,
      sampleRateLabel: '44.100 Hz · 16-bit PCM',
      compactFormatLabel: '44.1 kHz',
      durationSec: 3.2,
      durationLabel: '0s - 3.2s',
      channelCount: 1,
      waveformLabel: 'Osciloscópio PCM (0s - 3.2s)',
      waveformPoints: this.audioAWaveformPoints(),
      computedSha: this.audioAComputedSha(),
      declaredSha: target.sha256,
    };
  });

  readonly resolvedDeckB = computed<AudioDeckView>(() => {
    const provided = this.deckB();
    if (provided) return provided;
    const target = this.currentLedger().target_b;
    return {
      target: 'B',
      source: 'demo',
      isLocalUpload: false,
      isTampered: false,
      title: target.title,
      fileName: 'alvo_b.wav',
      mimeType: 'audio/wav',
      formatLabel: 'WAV',
      subtitleLabel: 'Compositor / Artista',
      subtitle: `${target.artist} (${target.year})`,
      sizeKb: this.audioBSizeKb(),
      sampleRateHz: 44100,
      sampleRateLabel: '44.100 Hz · 16-bit PCM',
      compactFormatLabel: '44.1 kHz',
      durationSec: 3.2,
      durationLabel: '0s - 3.2s',
      channelCount: 1,
      waveformLabel: 'Osciloscópio PCM (0s - 3.2s)',
      waveformPoints: this.audioBWaveformPoints(),
      computedSha: this.audioBComputedSha(),
      declaredSha: target.sha256,
    };
  });

  readonly unmeasuredAnnouncement = computed<string>(() => {
    const metrics = this.audioMetrics();
    if (metrics.source !== 'unmeasured') return '';
    const reason =
      metrics.errorDetail ||
      metrics.reason ||
      'Os bytes locais divergem do ledger assinado. Execute o pipeline forense CLI para recalcular CLAP e contorno melódico.';
    return `Métricas comparativas não medidas para o áudio atual. ${reason}`;
  });

  readonly playAudio = output<'A' | 'B'>();
  readonly downloadAudio = output<'A' | 'B'>();
  readonly audioFileSelected = output<{target: 'A' | 'B'; event: Event}>();
  readonly audioFilesDropped = output<{target: 'A' | 'B'; files: File[]}>();
  readonly tamperAudio = output<'A' | 'B'>();
  readonly restoreAudio = output<'A' | 'B'>();
}
