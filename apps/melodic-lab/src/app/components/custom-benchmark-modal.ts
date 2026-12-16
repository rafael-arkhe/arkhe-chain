import { ChangeDetectionStrategy, Component, OnDestroy, computed, inject, signal } from '@angular/core';
import { NativeDialogRef } from '../shared/accessible-dialog';
import { MatIconModule } from '@angular/material/icon';
import { PipelineService } from '../services/pipeline.service';
import { MelodicNote } from '../models/pipeline.model';
import {
  AccessibleSelect,
  AccessibleSelectOption,
  AccessibleTextInput,
} from '../shared/accessible-form-controls';
import { MAX_MIDI_NOTES, ParsedMidiTrack } from '../services/midi-parser';
import {
  MediaIngestionService,
  SUPPORTED_UPLOAD_EXTENSIONS,
} from '../services/media-ingestion.service';

export const CUSTOM_BENCHMARK_DIALOG_TITLE_ID = 'custom-benchmark-dialog-title';

export const MEDIA_UPLOAD_ACCEPT = [
  ...SUPPORTED_UPLOAD_EXTENSIONS,
  'audio/midi',
  'audio/x-midi',
  'audio/wav',
  'audio/mpeg',
  'audio/ogg',
  'audio/flac',
].join(',');

interface LoadedMidiTarget {
  kind: 'midi';
  fileName: string;
  sha256: string;
  bpm: number;
  tracks: ParsedMidiTrack[];
  selectedTrackIndex: number;
  durationSeconds: number;
}

interface LoadedAudioTarget {
  kind: 'audio';
  fileName: string;
  sha256: string;
  bpm: number;
  notes: MelodicNote[];
  durationSeconds: number;
  voicedFrameRatio: number;
}

type LoadedMediaTarget = LoadedMidiTarget | LoadedAudioTarget;

@Component({
  selector: 'app-custom-benchmark-modal',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, AccessibleTextInput, AccessibleSelect],
  template: `
    <div class="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-[680px] max-h-[90vh] flex flex-col shadow-2xl overflow-hidden mx-auto">
      <!-- Modal Header -->
      <div class="px-5 py-4 border-b border-slate-800 flex items-start justify-between gap-4 bg-slate-950/70">
        <div class="flex items-start gap-3">
          <div class="w-10 h-10 rounded-lg bg-amber-500/15 border border-amber-500/30 text-amber-400 flex items-center justify-center shrink-0 mt-0.5">
            <mat-icon class="text-xl" aria-hidden="true" svgIcon="music_note"></mat-icon>
          </div>
          <div>
            <h3 [id]="titleId" class="text-base font-bold text-white">Comparador Melódico Personalizado</h3>
            <p class="text-xs text-slate-400 mt-0.5">
              Importe áudio (.wav, .mp3, .ogg, .flac), MIDI (.mid) ou digite notas manuais
            </p>
          </div>
        </div>

        <button
          type="button"
          (click)="dialogRef.close()"
          aria-label="Fechar comparador melódico personalizado"
          title="Fechar modal"
          class="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition cursor-pointer"
        >
          <mat-icon class="text-lg" aria-hidden="true" svgIcon="close"></mat-icon>
        </button>
      </div>

      <!-- Modal Body -->
      <div class="p-5 overflow-y-auto space-y-4 text-xs">
        <!-- Card 1: ALVO A -->
        <section class="rounded-xl bg-slate-950/80 border border-amber-500/40 p-4 space-y-3">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2 font-mono">
              <span class="w-2 h-2 rounded-full bg-amber-400"></span>
              <span class="text-xs text-amber-400 font-bold tracking-wider">ALVO A</span>
            </div>
            @if (mediaA(); as loadedA) {
              <div
                class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-mono text-[11px]"
                [title]="(loadedA.kind === 'audio' ? 'ÁUDIO SHA-256: ' : 'MIDI SHA-256: ') + loadedA.sha256"
              >
                <mat-icon class="text-xs" aria-hidden="true" svgIcon="verified"></mat-icon>
                <span>{{ loadedA.kind === 'audio' ? 'ÁUDIO SHA-256:' : 'MIDI SHA-256:' }} {{ shortHash(loadedA.sha256) }}</span>
              </div>
            }
          </div>

          <!-- Hidden File Input + Dropzone / Processing / Populated Bar -->
          @if (processingA(); as fileNameA) {
            <div
              role="status"
              aria-live="polite"
              data-testid="processing-target-a"
              class="rounded-lg bg-slate-900 border border-amber-500/40 px-3 py-2.5 flex flex-wrap items-center justify-between gap-2"
            >
              <div class="flex items-center gap-2 min-w-0 font-mono text-xs text-amber-200">
                <mat-icon class="text-amber-400 text-base shrink-0 animate-pulse" aria-hidden="true" svgIcon="graphic_eq"></mat-icon>
                <span class="truncate">Analisando {{ fileNameA }} localmente (Web Audio + YIN)…</span>
              </div>
              <button
                type="button"
                (click)="cancelIngestion('A')"
                aria-label="Cancelar análise do Alvo A"
                class="px-2.5 py-1 rounded border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 text-rose-200 text-[11px] font-mono transition cursor-pointer shrink-0"
              >
                Cancelar
              </button>
            </div>
          } @else if (mediaA(); as loadedA) {
            <div class="rounded-lg bg-slate-900 border border-slate-700/80 px-3 py-2.5 flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2 min-w-0 font-mono text-xs text-slate-200">
                <mat-icon
                  class="text-amber-400 text-base shrink-0"
                  aria-hidden="true"
                  [svgIcon]="loadedA.kind === 'audio' ? 'graphic_eq' : 'audio_file'"
                ></mat-icon>
                @if (loadedA.kind === 'audio') {
                  <span class="truncate">
                    {{ loadedA.fileName }} &middot; {{ formatDuration(loadedA.durationSeconds) }} &middot; {{ loadedA.bpm }} BPM &middot; {{ loadedA.notes.length }} notas &middot; {{ formatVoicedPercent(loadedA.voicedFrameRatio) }}% voz
                  </span>
                } @else {
                  <span class="truncate">
                    {{ loadedA.fileName }} &middot; {{ loadedA.bpm }} BPM &middot; {{ activeTrackA()?.notes?.length || 0 }} notas
                    @if (activeTrackA()?.truncated) {
                      <span class="text-amber-300">(limite {{ maxMidiNotes }})</span>
                    }
                  </span>
                }
              </div>
              <div class="flex items-center gap-2 shrink-0">
                @if (loadedA.kind === 'midi') {
                  <app-accessible-select
                    controlId="custom-track-a"
                    label="Selecionar faixa MIDI do Alvo A"
                    [labelSrOnly]="true"
                    [compact]="true"
                    accent="amber"
                    [value]="'' + loadedA.selectedTrackIndex"
                    [options]="trackOptionsA()"
                    (valueChange)="onTrackChange('A', $event)"
                  />
                }
                <label
                  for="custom-midi-a"
                  class="relative inline-flex items-center px-2 py-1 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] font-mono cursor-pointer transition focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-amber-400 focus-within:ring-2 focus-within:ring-amber-400 focus-within:ring-offset-2 focus-within:ring-offset-slate-900"
                >
                  <input
                    id="custom-midi-a"
                    type="file"
                    [attr.accept]="acceptFormats"
                    class="sr-only"
                    (change)="onFileSelected('A', $event)"
                  />
                  Trocar
                </label>
                <button
                  type="button"
                  (click)="clearMedia('A')"
                  aria-label="Remover arquivo do Alvo A"
                  title="Remover arquivo do Alvo A"
                  class="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition cursor-pointer"
                >
                  <mat-icon class="text-sm" aria-hidden="true" svgIcon="close"></mat-icon>
                </button>
              </div>
            </div>
          } @else {
            <label
              for="custom-midi-a"
              (dragover)="onDragOver('A', $event)"
              (dragleave)="onDragLeave('A')"
              (drop)="onDrop('A', $event)"
              class="relative rounded-lg bg-slate-900/80 border border-dashed px-4 py-3.5 flex items-center justify-center gap-2.5 cursor-pointer transition text-center focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-amber-400 focus-within:ring-2 focus-within:ring-amber-400 focus-within:ring-offset-2 focus-within:ring-offset-slate-950"
              [class]="dragOverA() ? 'border-amber-400 bg-amber-500/10 text-amber-200' : 'border-slate-700 hover:border-amber-500/60 text-slate-300'"
            >
              <input
                id="custom-midi-a"
                type="file"
                [attr.accept]="acceptFormats"
                class="sr-only"
                (change)="onFileSelected('A', $event)"
              />
              <mat-icon class="text-amber-400 text-lg shrink-0" aria-hidden="true" svgIcon="upload_file"></mat-icon>
              <span class="text-xs">
                Arraste um arquivo <strong class="font-mono text-slate-100">.mid, .wav, .mp3, .ogg ou .flac</strong> ou clique para selecionar &middot; máx. 25 MB
              </span>
            </label>
          }

          <!-- Compact Title & Artist -->
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <app-accessible-text-input
              controlId="custom-title-a"
              label="Título"
              labelClass="text-[11px] text-slate-400 font-medium block"
              size="sm"
              [value]="titleA()"
              (valueChange)="titleA.set($event)"
              placeholder="Ex: Tema Principal"
              accent="amber"
              [compact]="true"
            />
            <app-accessible-text-input
              controlId="custom-artist-a"
              label="Artista"
              labelClass="text-[11px] text-slate-400 font-medium block"
              size="sm"
              [value]="artistA()"
              (valueChange)="artistA.set($event)"
              placeholder="Ex: Compositor / Intérprete"
              accent="amber"
              [compact]="true"
            />
          </div>

          <!-- Collapsible Manual Notes Disclosure -->
          <div>
            <button
              type="button"
              (click)="showManualA.set(!showManualA())"
              [attr.aria-expanded]="showManualA()"
              aria-controls="manual-notes-panel-a"
              class="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-amber-300 transition cursor-pointer"
            >
              <mat-icon
                class="text-base transition-transform duration-150"
                [class.rotate-90]="showManualA()"
                aria-hidden="true"
                svgIcon="chevron_right"
              ></mat-icon>
              <span>Ou editar notas manualmente</span>
            </button>
            <div id="manual-notes-panel-a" class="mt-2 font-mono" [class.hidden]="!showManualA()">
              <app-accessible-text-input
                controlId="custom-notes-a"
                label="NOTAS MANUAIS DO ALVO A (ex.: F4 G4 A4 F4 D4 C4 D4 ou 65 67 69):"
                labelClass="text-[11px] text-amber-400 font-bold block"
                [value]="notesInputA()"
                (valueChange)="notesInputA.set($event)"
                placeholder="F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4"
                accent="amber"
              />
            </div>
          </div>
        </section>

        <!-- Card 2: ALVO B -->
        <section class="rounded-xl bg-slate-950/80 border border-rose-500/40 p-4 space-y-3">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2 font-mono">
              <span class="w-2 h-2 rounded-full bg-rose-500"></span>
              <span class="text-xs text-rose-400 font-bold tracking-wider">ALVO B</span>
            </div>
            @if (mediaB(); as loadedB) {
              <div
                class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-mono text-[11px]"
                [title]="(loadedB.kind === 'audio' ? 'ÁUDIO SHA-256: ' : 'MIDI SHA-256: ') + loadedB.sha256"
              >
                <mat-icon class="text-xs" aria-hidden="true" svgIcon="verified"></mat-icon>
                <span>{{ loadedB.kind === 'audio' ? 'ÁUDIO SHA-256:' : 'MIDI SHA-256:' }} {{ shortHash(loadedB.sha256) }}</span>
              </div>
            }
          </div>

          @if (processingB(); as fileNameB) {
            <div
              role="status"
              aria-live="polite"
              data-testid="processing-target-b"
              class="rounded-lg bg-slate-900 border border-rose-500/40 px-3 py-2.5 flex flex-wrap items-center justify-between gap-2"
            >
              <div class="flex items-center gap-2 min-w-0 font-mono text-xs text-rose-200">
                <mat-icon class="text-rose-400 text-base shrink-0 animate-pulse" aria-hidden="true" svgIcon="graphic_eq"></mat-icon>
                <span class="truncate">Analisando {{ fileNameB }} localmente (Web Audio + YIN)…</span>
              </div>
              <button
                type="button"
                (click)="cancelIngestion('B')"
                aria-label="Cancelar análise do Alvo B"
                class="px-2.5 py-1 rounded border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 text-rose-200 text-[11px] font-mono transition cursor-pointer shrink-0"
              >
                Cancelar
              </button>
            </div>
          } @else if (mediaB(); as loadedB) {
            <div class="rounded-lg bg-slate-900 border border-slate-700/80 px-3 py-2.5 flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2 min-w-0 font-mono text-xs text-slate-200">
                <mat-icon
                  class="text-rose-400 text-base shrink-0"
                  aria-hidden="true"
                  [svgIcon]="loadedB.kind === 'audio' ? 'graphic_eq' : 'audio_file'"
                ></mat-icon>
                @if (loadedB.kind === 'audio') {
                  <span class="truncate">
                    {{ loadedB.fileName }} &middot; {{ formatDuration(loadedB.durationSeconds) }} &middot; {{ loadedB.bpm }} BPM &middot; {{ loadedB.notes.length }} notas &middot; {{ formatVoicedPercent(loadedB.voicedFrameRatio) }}% voz
                  </span>
                } @else {
                  <span class="truncate">
                    {{ loadedB.fileName }} &middot; {{ loadedB.bpm }} BPM &middot; {{ activeTrackB()?.notes?.length || 0 }} notas
                    @if (activeTrackB()?.truncated) {
                      <span class="text-amber-300">(limite {{ maxMidiNotes }})</span>
                    }
                  </span>
                }
              </div>
              <div class="flex items-center gap-2 shrink-0">
                @if (loadedB.kind === 'midi') {
                  <app-accessible-select
                    controlId="custom-track-b"
                    label="Selecionar faixa MIDI do Alvo B"
                    [labelSrOnly]="true"
                    [compact]="true"
                    accent="rose"
                    [value]="'' + loadedB.selectedTrackIndex"
                    [options]="trackOptionsB()"
                    (valueChange)="onTrackChange('B', $event)"
                  />
                }
                <label
                  for="custom-midi-b"
                  class="relative inline-flex items-center px-2 py-1 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] font-mono cursor-pointer transition focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-rose-400 focus-within:ring-2 focus-within:ring-rose-400 focus-within:ring-offset-2 focus-within:ring-offset-slate-900"
                >
                  <input
                    id="custom-midi-b"
                    type="file"
                    [attr.accept]="acceptFormats"
                    class="sr-only"
                    (change)="onFileSelected('B', $event)"
                  />
                  Trocar
                </label>
                <button
                  type="button"
                  (click)="clearMedia('B')"
                  aria-label="Remover arquivo do Alvo B"
                  title="Remover arquivo do Alvo B"
                  class="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition cursor-pointer"
                >
                  <mat-icon class="text-sm" aria-hidden="true" svgIcon="close"></mat-icon>
                </button>
              </div>
            </div>
          } @else {
            <label
              for="custom-midi-b"
              (dragover)="onDragOver('B', $event)"
              (dragleave)="onDragLeave('B')"
              (drop)="onDrop('B', $event)"
              class="relative rounded-lg bg-slate-900/80 border border-dashed px-4 py-3.5 flex items-center justify-center gap-2.5 cursor-pointer transition text-center focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-rose-400 focus-within:ring-2 focus-within:ring-rose-400 focus-within:ring-offset-2 focus-within:ring-offset-slate-950"
              [class]="dragOverB() ? 'border-rose-400 bg-rose-500/10 text-rose-200' : 'border-slate-700 hover:border-rose-500/60 text-slate-300'"
            >
              <input
                id="custom-midi-b"
                type="file"
                [attr.accept]="acceptFormats"
                class="sr-only"
                (change)="onFileSelected('B', $event)"
              />
              <mat-icon class="text-rose-400 text-lg shrink-0" aria-hidden="true" svgIcon="upload_file"></mat-icon>
              <span class="text-xs">
                Arraste um arquivo <strong class="font-mono text-slate-100">.mid, .wav, .mp3, .ogg ou .flac</strong> ou clique para selecionar &middot; máx. 25 MB
              </span>
            </label>
          }

          <!-- Compact Title & Artist -->
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <app-accessible-text-input
              controlId="custom-title-b"
              label="Título"
              labelClass="text-[11px] text-slate-400 font-medium block"
              size="sm"
              [value]="titleB()"
              (valueChange)="titleB.set($event)"
              placeholder="Ex: Obra Contestada"
              accent="rose"
              [compact]="true"
            />
            <app-accessible-text-input
              controlId="custom-artist-b"
              label="Artista"
              labelClass="text-[11px] text-slate-400 font-medium block"
              size="sm"
              [value]="artistB()"
              (valueChange)="artistB.set($event)"
              placeholder="Ex: Compositor / Intérprete"
              accent="rose"
              [compact]="true"
            />
          </div>

          <!-- Collapsible Manual Notes Disclosure -->
          <div>
            <button
              type="button"
              (click)="showManualB.set(!showManualB())"
              [attr.aria-expanded]="showManualB()"
              aria-controls="manual-notes-panel-b"
              class="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-rose-300 transition cursor-pointer"
            >
              <mat-icon
                class="text-base transition-transform duration-150"
                [class.rotate-90]="showManualB()"
                aria-hidden="true"
                svgIcon="chevron_right"
              ></mat-icon>
              <span>Ou editar notas manualmente</span>
            </button>
            <div id="manual-notes-panel-b" class="mt-2 font-mono" [class.hidden]="!showManualB()">
              <app-accessible-text-input
                controlId="custom-notes-b"
                label="NOTAS MANUAIS DO ALVO B (Suposta Infração / Comparação):"
                labelClass="text-[11px] text-rose-400 font-bold block"
                [value]="notesInputB()"
                (valueChange)="notesInputB.set($event)"
                placeholder="F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4"
                accent="rose"
              />
            </div>
          </div>
        </section>

        <!-- Slim Slate Info Strip: Local Browser Processing & Optional CLI Fallback -->
        <div class="rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2.5 flex items-start gap-2.5 text-slate-400">
          <mat-icon class="text-slate-400 text-base shrink-0 mt-0.5" aria-hidden="true" svgIcon="graphic_eq"></mat-icon>
          <p class="text-xs leading-relaxed">
            Áudio (.wav, .mp3, .ogg, .flac) e MIDI (.mid, .midi) são processados localmente no navegador
            (limite de 25 MB e 120 s por faixa). Para faixas polifônicas mais longas, o CLI opcional
            <code class="font-mono text-slate-200">arkhe_melodic_pipeline.py</code> continua disponível na aba Relatório.
            Metadados de presets anteriores são limpos automaticamente.
          </p>
        </div>

        @if (error()) {
          <p
            role="alert"
            class="rounded-lg bg-rose-950/60 border border-rose-500/40 px-3.5 py-2.5 text-rose-200 text-xs font-medium"
          >
            {{ error() }}
          </p>
        }
      </div>

      <!-- Footer Bar -->
      <div class="px-5 py-4 border-t border-slate-800 bg-slate-950/70 flex items-center justify-end gap-3">
        <button
          type="button"
          (click)="dialogRef.close()"
          class="px-4 py-2 rounded-lg border border-slate-700 bg-slate-800 text-slate-200 text-xs font-medium hover:bg-slate-700 transition cursor-pointer"
        >
          Cancelar
        </button>
        <button
          type="button"
          [disabled]="isProcessing()"
          (click)="applyCustom()"
          class="px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs transition shadow-lg shadow-amber-500/20 inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
        >
          <mat-icon class="text-base" aria-hidden="true" svgIcon="play_arrow"></mat-icon>
          <span>Aplicar ao Pipeline e Executar S-W</span>
        </button>
      </div>
    </div>
  `,
})
export class CustomBenchmarkModal implements OnDestroy {
  readonly pipeline = inject(PipelineService);
  readonly mediaIngestion = inject(MediaIngestionService);
  readonly dialogRef = inject(NativeDialogRef<void>);
  readonly titleId = CUSTOM_BENCHMARK_DIALOG_TITLE_ID;
  readonly maxMidiNotes = MAX_MIDI_NOTES;
  readonly acceptFormats = MEDIA_UPLOAD_ACCEPT;

  readonly error = signal('');

  readonly notesInputA = signal<string>('F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4 G4 F4 D4');
  readonly titleA = signal<string>('Melodia Personalizada A');
  readonly artistA = signal<string>('Compositor A');

  readonly notesInputB = signal<string>('F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4 G4 F4 D4');
  readonly titleB = signal<string>('Melodia Personalizada B');
  readonly artistB = signal<string>('Compositor B');

  readonly mediaA = signal<LoadedMediaTarget | null>(null);
  readonly mediaB = signal<LoadedMediaTarget | null>(null);

  readonly midiA = computed<LoadedMidiTarget | null>(() => {
    const loaded = this.mediaA();
    return loaded?.kind === 'midi' ? loaded : null;
  });

  readonly midiB = computed<LoadedMidiTarget | null>(() => {
    const loaded = this.mediaB();
    return loaded?.kind === 'midi' ? loaded : null;
  });

  readonly processingA = signal<string | null>(null);
  readonly processingB = signal<string | null>(null);
  readonly isProcessing = computed(() => this.processingA() !== null || this.processingB() !== null);

  private abortControllerA: AbortController | null = null;
  private abortControllerB: AbortController | null = null;

  readonly dragOverA = signal<boolean>(false);
  readonly dragOverB = signal<boolean>(false);
  readonly showManualA = signal<boolean>(false);
  readonly showManualB = signal<boolean>(false);

  readonly activeTrackA = computed<ParsedMidiTrack | null>(() => {
    const loaded = this.midiA();
    if (!loaded) return null;
    return loaded.tracks[loaded.selectedTrackIndex] ?? loaded.tracks[0] ?? null;
  });

  readonly activeTrackB = computed<ParsedMidiTrack | null>(() => {
    const loaded = this.midiB();
    if (!loaded) return null;
    return loaded.tracks[loaded.selectedTrackIndex] ?? loaded.tracks[0] ?? null;
  });

  readonly trackOptionsA = computed<AccessibleSelectOption[]>(() =>
    this.buildTrackOptions(this.midiA()),
  );

  readonly trackOptionsB = computed<AccessibleSelectOption[]>(() =>
    this.buildTrackOptions(this.midiB()),
  );

  ngOnDestroy(): void {
    this.abortControllerA?.abort();
    this.abortControllerB?.abort();
    this.abortControllerA = null;
    this.abortControllerB = null;
  }

  shortHash(hash: string): string {
    if (hash.length <= 12) return hash;
    return `${hash.slice(0, 4)}...${hash.slice(-4)}`;
  }

  formatDuration(seconds: number): string {
    return `${seconds.toFixed(1)} s`;
  }

  formatVoicedPercent(ratio: number): number {
    return Math.round(Math.max(0, Math.min(1, ratio)) * 100);
  }

  private buildTrackOptions(loaded: LoadedMidiTarget | null): AccessibleSelectOption[] {
    if (!loaded) return [];
    return loaded.tracks.map((track, idx) => ({
      value: String(idx),
      label: `Faixa ${track.index}: ${track.name}`,
    }));
  }

  onDragOver(side: 'A' | 'B', event: DragEvent): void {
    event.preventDefault();
    if (side === 'A') {
      this.dragOverA.set(true);
    } else {
      this.dragOverB.set(true);
    }
  }

  onDragLeave(side: 'A' | 'B'): void {
    if (side === 'A') {
      this.dragOverA.set(false);
    } else {
      this.dragOverB.set(false);
    }
  }

  onDrop(side: 'A' | 'B', event: DragEvent): void {
    event.preventDefault();
    this.onDragLeave(side);
    const file = event.dataTransfer?.files?.[0];
    if (file) {
      void this.handleMediaFile(side, file);
    }
  }

  onFileSelected(side: 'A' | 'B', event: Event): void {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (file) {
      void this.handleMediaFile(side, file);
    }
  }

  cancelIngestion(side: 'A' | 'B'): void {
    if (side === 'A') {
      this.abortControllerA?.abort();
      this.abortControllerA = null;
      this.processingA.set(null);
    } else {
      this.abortControllerB?.abort();
      this.abortControllerB = null;
      this.processingB.set(null);
    }
  }

  async handleMidiFile(side: 'A' | 'B', file: File): Promise<void> {
    return this.handleMediaFile(side, file);
  }

  async handleMediaFile(side: 'A' | 'B', file: File): Promise<void> {
    this.error.set('');

    if (side === 'A') {
      this.abortControllerA?.abort();
    } else {
      this.abortControllerB?.abort();
    }

    const controller = new AbortController();
    if (side === 'A') {
      this.abortControllerA = controller;
      this.processingA.set(file.name);
    } else {
      this.abortControllerB = controller;
      this.processingB.set(file.name);
    }

    try {
      const result = await this.mediaIngestion.ingestFile(file, { signal: controller.signal });
      if (controller.signal.aborted) {
        return;
      }

      const loaded: LoadedMediaTarget =
        result.kind === 'midi'
          ? {
              kind: 'midi',
              fileName: result.fileName,
              sha256: result.sha256,
              bpm: result.bpm,
              tracks: result.tracks,
              selectedTrackIndex: result.selectedTrackIndex,
              durationSeconds: result.durationSeconds,
            }
          : {
              kind: 'audio',
              fileName: result.fileName,
              sha256: result.sha256,
              bpm: result.bpm,
              notes: result.notes,
              durationSeconds: result.durationSeconds,
              voicedFrameRatio: result.voicedFrameRatio,
            };

      const derivedTitle = file.name
        .replace(/\.(mid|midi|wav|mp3|ogg|flac)$/i, '')
        .replace(/[_-]+/g, ' ')
        .trim();

      if (side === 'A') {
        this.mediaA.set(loaded);
        if (derivedTitle && this.titleA() === 'Melodia Personalizada A') {
          this.titleA.set(derivedTitle);
        }
      } else {
        this.mediaB.set(loaded);
        if (derivedTitle && this.titleB() === 'Melodia Personalizada B') {
          this.titleB.set(derivedTitle);
        }
      }
    } catch (err) {
      const isAbort =
        controller.signal.aborted ||
        (err instanceof DOMException && err.name === 'AbortError') ||
        (err instanceof Error && err.name === 'AbortError');
      if (!isAbort) {
        this.error.set(
          err instanceof Error
            ? err.message
            : 'Não foi possível processar o arquivo selecionado.',
        );
      }
    } finally {
      if (side === 'A' && this.abortControllerA === controller) {
        this.abortControllerA = null;
        this.processingA.set(null);
      } else if (side === 'B' && this.abortControllerB === controller) {
        this.abortControllerB = null;
        this.processingB.set(null);
      }
    }
  }

  onTrackChange(side: 'A' | 'B', rawIndex: string): void {
    const idx = Number.parseInt(rawIndex, 10);
    if (!Number.isInteger(idx) || idx < 0) return;

    const targetSignal = side === 'A' ? this.mediaA : this.mediaB;
    const current = targetSignal();
    if (!current || current.kind !== 'midi' || idx >= current.tracks.length) return;

    targetSignal.set({
      ...current,
      selectedTrackIndex: idx,
    });
  }

  clearMidi(side: 'A' | 'B'): void {
    this.clearMedia(side);
  }

  clearMedia(side: 'A' | 'B'): void {
    this.cancelIngestion(side);
    if (side === 'A') {
      this.mediaA.set(null);
    } else {
      this.mediaB.set(null);
    }
  }

  private parseNotes(str: string): MelodicNote[] {
    const tokens = str.trim().split(/\s+/).filter(Boolean);
    if (tokens.length < 2 || tokens.length > 128) {
      throw new Error('Informe entre 2 e 128 notas em cada melodia.');
    }
    const noteMap: Record<string, number> = {
      C: 0, 'C#': 1, Db: 1, D: 2, 'D#': 3, Eb: 3, E: 4, F: 5, 'F#': 6, Gb: 6,
      G: 7, 'G#': 8, Ab: 8, A: 9, 'A#': 10, Bb: 10, B: 11,
    };

    const notes: MelodicNote[] = [];
    let currentOnset = 0;

    for (const token of tokens) {
      let midi = 60;
      let name = token;

      if (/^\d+$/.test(token)) {
        midi = parseInt(token, 10);
        name = `M${midi}`;
      } else {
        const match = token.match(/^([A-Ga-g][#b]?)(-?\d+)?$/);
        if (match) {
          const letter = match[1][0].toUpperCase() + match[1].slice(1);
          const oct = match[2] !== undefined ? parseInt(match[2], 10) : 4;
          const semitone = noteMap[letter];
          if (semitone === undefined) throw new Error('Nota inválida: ' + token);
          midi = (oct + 1) * 12 + semitone;
          name = `${letter}${oct}`;
        } else {
          throw new Error('Nota inválida: ' + token);
        }
      }

      if (!Number.isInteger(midi) || midi < 0 || midi > 127) {
        throw new Error('Nota fora do intervalo MIDI 0–127: ' + token);
      }
      notes.push({
        pitch: midi,
        pitchName: name,
        onset: currentOnset,
        duration: 0.5,
      });
      currentOnset += 0.5;
    }

    return notes;
  }

  private resolveTarget(side: 'A' | 'B') {
    const loaded = side === 'A' ? this.mediaA() : this.mediaB();
    const track = side === 'A' ? this.activeTrackA() : this.activeTrackB();
    const title = (side === 'A' ? this.titleA() : this.titleB()) || `Personalizada ${side}`;
    const artist = (side === 'A' ? this.artistA() : this.artistB()) || `Autor ${side}`;

    if (loaded?.kind === 'audio') {
      if (loaded.notes.length < 2) {
        throw new Error(`O áudio do Alvo ${side} precisa conter pelo menos 2 notas extraídas.`);
      }
      return this.pipeline.createCustomTarget({
        id: side,
        title,
        artist,
        notes: loaded.notes,
        bpm: loaded.bpm,
        inputMode: 'audio',
        sha256: loaded.sha256,
        fileName: loaded.fileName,
        durationSeconds: loaded.durationSeconds,
        source: 'browser_audio_yin',
      });
    }

    if (loaded?.kind === 'midi' && track) {
      if (track.notes.length < 2) {
        throw new Error(`A faixa selecionada do Alvo ${side} precisa conter pelo menos 2 notas.`);
      }
      return this.pipeline.createCustomTarget({
        id: side,
        title,
        artist,
        notes: track.notes,
        bpm: loaded.bpm,
        inputMode: 'midi',
        midiSha256: loaded.sha256,
        fileName: loaded.fileName,
        durationSeconds: loaded.durationSeconds,
        trackName: track.name,
        source: 'uploaded_midi',
      });
    }

    const manualNotes = this.parseNotes(side === 'A' ? this.notesInputA() : this.notesInputB());
    return this.pipeline.createCustomTarget({
      id: side,
      title,
      artist,
      notes: manualNotes,
      bpm: 120,
      inputMode: 'manual',
      midiSha256: '',
      source: 'provided_notes',
    });
  }

  applyCustom(): void {
    if (this.isProcessing()) return;
    this.error.set('');
    try {
      const targetA = this.resolveTarget('A');
      const targetB = this.resolveTarget('B');

      this.pipeline.applyCustomTargets(targetA, targetB);
      this.dialogRef.close();
    } catch (error) {
      this.error.set(error instanceof Error ? error.message : 'Não foi possível ler as notas.');
    }
  }
}
