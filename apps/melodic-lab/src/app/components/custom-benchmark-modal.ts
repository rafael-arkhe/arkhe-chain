import {
  ChangeDetectionStrategy,
  Component,
  OnDestroy,
  computed,
  inject,
  signal,
} from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { MelodicNote } from '../models/pipeline.model';
import {
  IngestedMediaResult,
  MediaIngestionService,
  SUPPORTED_UPLOAD_EXTENSIONS,
} from '../services/media-ingestion.service';
import { PipelineService } from '../services/pipeline.service';
import { NativeDialogRef } from '../shared/accessible-dialog';
import {
  AccessibleSelect,
  AccessibleSelectOption,
  AccessibleTextInput,
} from '../shared/accessible-form-controls';

export const CUSTOM_BENCHMARK_DIALOG_TITLE_ID = 'custom-benchmark-dialog-title';

type TargetSlot = 'A' | 'B';
type TargetPanelMode = 'file' | 'manual';

@Component({
  selector: 'app-custom-benchmark-modal',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, AccessibleTextInput, AccessibleSelect],
  template: `
    <div class="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-[920px] max-h-[90vh] flex flex-col shadow-2xl overflow-hidden mx-auto">
      <!-- Modal Header -->
      <div class="px-5 sm:px-6 py-4 border-b border-slate-800 flex items-start justify-between gap-4 bg-slate-950/60">
        <div class="flex items-start gap-3">
          <div class="w-9 h-9 rounded-lg bg-amber-500/15 text-amber-400 border border-amber-500/30 flex items-center justify-center shrink-0 mt-0.5">
            <mat-icon class="text-xl" aria-hidden="true" svgIcon="music_note"></mat-icon>
          </div>
          <div>
            <h3 [id]="titleId" class="text-base sm:text-lg font-bold text-white leading-snug">
              Comparador Melódico Personalizado
            </h3>
            <p class="text-xs text-slate-400 mt-0.5">
              Envie arquivos de áudio ou MIDI localmente ou informe notas manuais
            </p>
          </div>
        </div>

        <button
          type="button"
          (click)="closeModal()"
          aria-label="Fechar comparador melódico personalizado"
          title="Fechar modal"
          class="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition shrink-0"
        >
          <mat-icon class="text-lg" aria-hidden="true" svgIcon="close"></mat-icon>
        </button>
      </div>

      <!-- Modal Body: Side-by-Side Two-Column Layout -->
      <div class="p-5 sm:p-6 overflow-y-auto space-y-4">
        <div class="grid grid-cols-1 md:grid-cols-2 gap-5">
          <!-- Left Card: ALVO A · OBRA ORIGINAL -->
          <section class="bg-slate-950/75 rounded-xl border border-amber-500/40 p-4 flex flex-col gap-3.5">
            <div class="flex items-center justify-between gap-2">
              <h4 class="text-[11px] font-mono font-bold text-amber-400 tracking-wider uppercase">
                ALVO A · OBRA ORIGINAL
              </h4>
              @if (uploadedA(); as mediaA) {
                <button
                  type="button"
                  (click)="clearUpload('A')"
                  class="text-[10px] font-mono text-slate-400 hover:text-amber-300 underline transition"
                >
                  Limpar arquivo
                </button>
              }
            </div>

            <!-- Segmented Toggle -->
            <div
              class="grid grid-cols-2 p-1 rounded-lg bg-slate-900 border border-slate-800"
              role="tablist"
              aria-label="Modo de entrada do Alvo A"
            >
              <button
                type="button"
                role="tab"
                [attr.aria-selected]="modeA() === 'file'"
                (click)="setMode('A', 'file')"
                class="py-1.5 px-2.5 rounded-md text-[11px] font-mono font-medium transition"
                [class]="modeA() === 'file' ? 'bg-slate-800 text-white shadow-sm' : 'text-slate-400 hover:text-slate-200'"
              >
                Arquivo Áudio/MIDI
              </button>
              <button
                type="button"
                role="tab"
                [attr.aria-selected]="modeA() === 'manual'"
                (click)="setMode('A', 'manual')"
                class="py-1.5 px-2.5 rounded-md text-[11px] font-mono font-medium transition"
                [class]="modeA() === 'manual' ? 'bg-slate-800 text-white shadow-sm' : 'text-slate-400 hover:text-slate-200'"
              >
                Notas Manuais
              </button>
            </div>

            @if (modeA() === 'file') {
              <!-- Accessible Dropzone + File Input A -->
              <div
                class="rounded-lg border border-dashed transition px-3.5 py-3 focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)]"
                [class]="dragOverA() ? 'border-amber-400 bg-amber-500/10' : 'border-amber-500/40 bg-slate-900/70 hover:border-amber-400/70'"
                (dragover)="onDragOver($event, 'A')"
                (dragleave)="onDragLeave('A')"
                (drop)="onDrop($event, 'A')"
              >
                <input
                  id="custom-file-a"
                  type="file"
                  [attr.accept]="acceptExtensions"
                  (change)="onFileSelected($event, 'A')"
                  class="sr-only arkhe-focus-ring border-[color:var(--arkhe-input-border,#71717a)] focus-visible:outline-2 focus-visible:outline-offset-2"
                />
                <label
                  for="custom-file-a"
                  class="flex items-center gap-3 cursor-pointer"
                >
                  <mat-icon
                    class="!text-amber-400 text-xl shrink-0"
                    aria-hidden="true"
                    [svgIcon]="uploadedA()?.kind === 'midi' ? 'piano' : uploadedA()?.kind === 'audio' ? 'audio_file' : 'upload_file'"
                  ></mat-icon>
                  <div class="min-w-0 flex-1">
                    @if (analyzingA()) {
                      <p class="text-xs font-mono text-amber-300 animate-pulse">
                        Analisando áudio/MIDI localmente…
                      </p>
                      <p class="text-[10px] text-slate-400">
                        Processamento offline em Web Worker
                      </p>
                    } @else if (uploadedA(); as mediaA) {
                      <p class="text-xs font-mono text-slate-100 truncate" [title]="mediaA.fileName">
                        {{ mediaSummaryLine(mediaA) }}
                      </p>
                      <p class="text-[10px] text-slate-400">
                        Clique ou solte outro arquivo para substituir
                      </p>
                    } @else {
                      <p class="text-xs font-mono text-slate-200">
                        Arraste ou selecione Áudio/MIDI para o Alvo A
                      </p>
                      <p class="text-[10px] text-slate-400">
                        .mid, .midi, .wav, .mp3, .ogg, .flac · máx. 25 MB / 120 s
                      </p>
                    }
                  </div>
                </label>

                @if (analyzingA()) {
                  <div class="mt-2 flex justify-end">
                    <button
                      type="button"
                      (click)="cancelAnalysis('A')"
                      class="px-2.5 py-1 rounded-md border border-slate-700 bg-slate-800 hover:bg-slate-700 text-[10px] font-mono text-slate-200 transition"
                    >
                      Cancelar análise
                    </button>
                  </div>
                }
              </div>

              @if (uploadedA(); as mediaA) {
                @if (mediaA.kind === 'midi' && mediaA.tracks.length > 1) {
                  <app-accessible-select
                    controlId="custom-track-a"
                    label="Selecionar faixa MIDI do Alvo A"
                    [labelSrOnly]="true"
                    [value]="String(mediaA.selectedTrackIndex)"
                    [options]="trackOptionsA()"
                    accent="amber"
                    [compact]="true"
                    selectClass="w-full font-mono"
                    (valueChange)="onTrackChange('A', $event)"
                  />
                }

                <!-- Compact Note Contour Summary -->
                <div class="flex items-center justify-between px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs">
                  <span class="text-slate-300">
                    @if (mediaA.kind === 'midi') {
                      {{ mediaA.notes.length }} notas MIDI · durações reais
                    } @else {
                      {{ mediaA.notes.length }} notas extraídas · processamento local
                    }
                  </span>
                  <mat-icon
                    class="!text-amber-400 text-base shrink-0"
                    aria-hidden="true"
                    [svgIcon]="mediaA.kind === 'midi' ? 'tune' : 'graphic_eq'"
                  ></mat-icon>
                </div>

                <!-- Polyphonic Audio Accuracy Notice -->
                @if (mediaA.kind === 'audio') {
                  <div class="flex items-start gap-2 px-3 py-2 rounded-lg bg-amber-500/10 border border-amber-500/30 text-[11px] text-amber-200">
                    <mat-icon class="!text-amber-400 text-sm shrink-0 mt-0.5" aria-hidden="true" svgIcon="warning"></mat-icon>
                    <span>
                      Rastreamento monofônico local (YIN): áudios polifônicos podem perder precisão; isolamento vocal exige o pipeline Python CLI (Demucs).
                    </span>
                  </div>
                }

                <!-- Verified Emerald Monospace Hash Line -->
                <div
                  class="flex items-center gap-2 px-3 py-1.5 rounded-md bg-emerald-500/10 border border-emerald-500/30"
                  [title]="mediaA.sha256"
                >
                  <mat-icon class="!text-emerald-400 text-sm shrink-0" aria-hidden="true" svgIcon="verified"></mat-icon>
                  <span class="text-[11px] font-mono text-emerald-300 truncate">
                    {{ mediaA.kind === 'midi' ? 'SHA-256 MIDI:' : 'SHA-256:' }} {{ shortHash(mediaA.sha256) }}
                  </span>
                </div>
              }
            } @else {
              <app-accessible-text-input
                controlId="custom-notes-a"
                label="NOTAS DO ALVO A (ex.: F4 G4 A4 F4 D4 C4 D4 ou 65 67 69 65 62 60 62):"
                labelClass="text-[11px] font-mono text-amber-400 font-bold block"
                [value]="notesInputA()"
                (valueChange)="notesInputA.set($event)"
                placeholder="F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4"
                accent="amber"
              />
            }

            <!-- Compact Title & Artist Inputs -->
            <div class="grid grid-cols-1 gap-2.5 pt-1">
              <app-accessible-text-input
                controlId="custom-title-a"
                label="Título do Alvo A"
                labelClass="text-[11px] font-mono text-slate-400 font-medium block"
                size="sm"
                [value]="titleA()"
                (valueChange)="titleA.set($event)"
                placeholder="Demo Vocal A"
                accent="amber"
                [compact]="true"
              />
              <app-accessible-text-input
                controlId="custom-artist-a"
                label="Artista do Alvo A"
                labelClass="text-[11px] font-mono text-slate-400 font-medium block"
                size="sm"
                [value]="artistA()"
                (valueChange)="artistA.set($event)"
                placeholder="Compositor A"
                accent="amber"
                [compact]="true"
              />
            </div>
          </section>

          <!-- Right Card: ALVO B · COMPARAÇÃO -->
          <section class="bg-slate-950/75 rounded-xl border border-rose-500/40 p-4 flex flex-col gap-3.5">
            <div class="flex items-center justify-between gap-2">
              <h4 class="text-[11px] font-mono font-bold text-rose-400 tracking-wider uppercase">
                ALVO B · COMPARAÇÃO
              </h4>
              @if (uploadedB(); as mediaB) {
                <button
                  type="button"
                  (click)="clearUpload('B')"
                  class="text-[10px] font-mono text-slate-400 hover:text-rose-300 underline transition"
                >
                  Limpar arquivo
                </button>
              }
            </div>

            <!-- Segmented Toggle -->
            <div
              class="grid grid-cols-2 p-1 rounded-lg bg-slate-900 border border-slate-800"
              role="tablist"
              aria-label="Modo de entrada do Alvo B"
            >
              <button
                type="button"
                role="tab"
                [attr.aria-selected]="modeB() === 'file'"
                (click)="setMode('B', 'file')"
                class="py-1.5 px-2.5 rounded-md text-[11px] font-mono font-medium transition"
                [class]="modeB() === 'file' ? 'bg-slate-800 text-white shadow-sm' : 'text-slate-400 hover:text-slate-200'"
              >
                Arquivo Áudio/MIDI
              </button>
              <button
                type="button"
                role="tab"
                [attr.aria-selected]="modeB() === 'manual'"
                (click)="setMode('B', 'manual')"
                class="py-1.5 px-2.5 rounded-md text-[11px] font-mono font-medium transition"
                [class]="modeB() === 'manual' ? 'bg-slate-800 text-white shadow-sm' : 'text-slate-400 hover:text-slate-200'"
              >
                Notas Manuais
              </button>
            </div>

            @if (modeB() === 'file') {
              <!-- Accessible Dropzone + File Input B -->
              <div
                class="rounded-lg border border-dashed transition px-3.5 py-3 focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)]"
                [class]="dragOverB() ? 'border-rose-400 bg-rose-500/10' : 'border-rose-500/40 bg-slate-900/70 hover:border-rose-400/70'"
                (dragover)="onDragOver($event, 'B')"
                (dragleave)="onDragLeave('B')"
                (drop)="onDrop($event, 'B')"
              >
                <input
                  id="custom-file-b"
                  type="file"
                  [attr.accept]="acceptExtensions"
                  (change)="onFileSelected($event, 'B')"
                  class="sr-only arkhe-focus-ring border-[color:var(--arkhe-input-border,#71717a)] focus-visible:outline-2 focus-visible:outline-offset-2"
                />
                <label
                  for="custom-file-b"
                  class="flex items-center gap-3 cursor-pointer"
                >
                  <mat-icon
                    class="!text-rose-400 text-xl shrink-0"
                    aria-hidden="true"
                    [svgIcon]="uploadedB()?.kind === 'midi' ? 'piano' : uploadedB()?.kind === 'audio' ? 'audio_file' : 'upload_file'"
                  ></mat-icon>
                  <div class="min-w-0 flex-1">
                    @if (analyzingB()) {
                      <p class="text-xs font-mono text-rose-300 animate-pulse">
                        Analisando áudio/MIDI localmente…
                      </p>
                      <p class="text-[10px] text-slate-400">
                        Processamento offline em Web Worker
                      </p>
                    } @else if (uploadedB(); as mediaB) {
                      <p class="text-xs font-mono text-slate-100 truncate" [title]="mediaB.fileName">
                        {{ mediaSummaryLine(mediaB) }}
                      </p>
                      <p class="text-[10px] text-slate-400">
                        Clique ou solte outro arquivo para substituir
                      </p>
                    } @else {
                      <p class="text-xs font-mono text-slate-200">
                        Arraste ou selecione Áudio/MIDI para o Alvo B
                      </p>
                      <p class="text-[10px] text-slate-400">
                        .mid, .midi, .wav, .mp3, .ogg, .flac · máx. 25 MB / 120 s
                      </p>
                    }
                  </div>
                </label>

                @if (analyzingB()) {
                  <div class="mt-2 flex justify-end">
                    <button
                      type="button"
                      (click)="cancelAnalysis('B')"
                      class="px-2.5 py-1 rounded-md border border-slate-700 bg-slate-800 hover:bg-slate-700 text-[10px] font-mono text-slate-200 transition"
                    >
                      Cancelar análise
                    </button>
                  </div>
                }
              </div>

              @if (uploadedB(); as mediaB) {
                @if (mediaB.kind === 'midi' && mediaB.tracks.length > 1) {
                  <app-accessible-select
                    controlId="custom-track-b"
                    label="Selecionar faixa MIDI do Alvo B"
                    [labelSrOnly]="true"
                    [value]="String(mediaB.selectedTrackIndex)"
                    [options]="trackOptionsB()"
                    accent="rose"
                    [compact]="true"
                    selectClass="w-full font-mono"
                    (valueChange)="onTrackChange('B', $event)"
                  />
                }

                <!-- Compact Note Summary -->
                <div class="flex items-center justify-between px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs">
                  <span class="text-slate-300">
                    @if (mediaB.kind === 'midi') {
                      {{ mediaB.notes.length }} notas MIDI · durações reais
                    } @else {
                      {{ mediaB.notes.length }} notas extraídas · processamento local
                    }
                  </span>
                  <mat-icon
                    class="!text-rose-400 text-base shrink-0"
                    aria-hidden="true"
                    [svgIcon]="mediaB.kind === 'midi' ? 'tune' : 'graphic_eq'"
                  ></mat-icon>
                </div>

                <!-- Polyphonic Audio Accuracy Notice -->
                @if (mediaB.kind === 'audio') {
                  <div class="flex items-start gap-2 px-3 py-2 rounded-lg bg-amber-500/10 border border-amber-500/30 text-[11px] text-amber-200">
                    <mat-icon class="!text-amber-400 text-sm shrink-0 mt-0.5" aria-hidden="true" svgIcon="warning"></mat-icon>
                    <span>
                      Rastreamento monofônico local (YIN): áudios polifônicos podem perder precisão; isolamento vocal exige o pipeline Python CLI (Demucs).
                    </span>
                  </div>
                }

                <!-- Verified Emerald Monospace Hash Line -->
                <div
                  class="flex items-center gap-2 px-3 py-1.5 rounded-md bg-emerald-500/10 border border-emerald-500/30"
                  [title]="mediaB.sha256"
                >
                  <mat-icon class="!text-emerald-400 text-sm shrink-0" aria-hidden="true" svgIcon="verified"></mat-icon>
                  <span class="text-[11px] font-mono text-emerald-300 truncate">
                    {{ mediaB.kind === 'midi' ? 'SHA-256 MIDI:' : 'SHA-256:' }} {{ shortHash(mediaB.sha256) }}
                  </span>
                </div>
              }
            } @else {
              <app-accessible-text-input
                controlId="custom-notes-b"
                label="NOTAS DO ALVO B (Suposta Infração / Comparação):"
                labelClass="text-[11px] font-mono text-rose-400 font-bold block"
                [value]="notesInputB()"
                (valueChange)="notesInputB.set($event)"
                placeholder="F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4"
                accent="rose"
              />
            }

            <!-- Compact Title & Artist Inputs -->
            <div class="grid grid-cols-1 gap-2.5 pt-1">
              <app-accessible-text-input
                controlId="custom-title-b"
                label="Título do Alvo B"
                labelClass="text-[11px] font-mono text-slate-400 font-medium block"
                size="sm"
                [value]="titleB()"
                (valueChange)="titleB.set($event)"
                placeholder="Riff B"
                accent="rose"
                [compact]="true"
              />
              <app-accessible-text-input
                controlId="custom-artist-b"
                label="Artista do Alvo B"
                labelClass="text-[11px] font-mono text-slate-400 font-medium block"
                size="sm"
                [value]="artistB()"
                (valueChange)="artistB.set($event)"
                placeholder="Compositor B"
                accent="rose"
                [compact]="true"
              />
            </div>
          </section>
        </div>

        <!-- Slim Neutral Notice Bar -->
        <div class="px-3.5 py-2.5 rounded-lg bg-slate-950/80 border border-slate-800 flex items-center gap-2.5">
          <mat-icon class="!text-slate-400 text-base shrink-0" aria-hidden="true" svgIcon="info"></mat-icon>
          <p class="text-xs text-slate-300">
            Sessão personalizada isolada: metadados de presets anteriores (ano, MBID, ISRC) não serão copiados para o relatório.
          </p>
        </div>

        @if (error()) {
          <p
            role="alert"
            class="px-3.5 py-2.5 rounded-lg bg-rose-950/60 border border-rose-500/40 text-rose-200 text-xs font-mono"
          >
            {{ error() }}
          </p>
        }
      </div>

      <!-- Footer Bar -->
      <div class="px-5 sm:px-6 py-4 border-t border-slate-800 bg-slate-950/60 flex items-center justify-end gap-3">
        <button
          type="button"
          (click)="closeModal()"
          class="px-4 py-2 rounded-xl border border-slate-700 bg-slate-800 text-slate-300 text-xs font-mono hover:bg-slate-700 transition"
        >
          Cancelar
        </button>
        <button
          type="button"
          (click)="applyCustom()"
          [disabled]="analyzingA() || analyzingB()"
          class="px-4 sm:px-5 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-slate-950 font-bold text-xs font-mono transition shadow-lg shadow-amber-500/20"
        >
          Aplicar ao Pipeline e Executar S-W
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
  readonly acceptExtensions = SUPPORTED_UPLOAD_EXTENSIONS.join(',');
  readonly String = String;

  readonly error = signal('');

  readonly modeA = signal<TargetPanelMode>('file');
  readonly modeB = signal<TargetPanelMode>('file');

  readonly dragOverA = signal(false);
  readonly dragOverB = signal(false);

  readonly analyzingA = signal(false);
  readonly analyzingB = signal(false);

  readonly uploadedA = signal<IngestedMediaResult | null>(null);
  readonly uploadedB = signal<IngestedMediaResult | null>(null);

  readonly notesInputA = signal<string>('F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4 G4 F4 D4');
  readonly titleA = signal<string>('Melodia Personalizada A');
  readonly artistA = signal<string>('Compositor A');

  readonly notesInputB = signal<string>('F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4 G4 F4 D4');
  readonly titleB = signal<string>('Melodia Personalizada B');
  readonly artistB = signal<string>('Compositor B');

  private abortControllerA: AbortController | null = null;
  private abortControllerB: AbortController | null = null;

  readonly trackOptionsA = computed<AccessibleSelectOption[]>(() => {
    const media = this.uploadedA();
    if (!media || media.kind !== 'midi') return [];
    return media.tracks.map((track) => ({
      value: String(track.index),
      label: `${track.name} — ${track.noteCount} notas`,
    }));
  });

  readonly trackOptionsB = computed<AccessibleSelectOption[]>(() => {
    const media = this.uploadedB();
    if (!media || media.kind !== 'midi') return [];
    return media.tracks.map((track) => ({
      value: String(track.index),
      label: `${track.name} — ${track.noteCount} notas`,
    }));
  });

  ngOnDestroy(): void {
    this.abortControllerA?.abort();
    this.abortControllerB?.abort();
  }

  closeModal(): void {
    this.abortControllerA?.abort();
    this.abortControllerB?.abort();
    this.dialogRef.close();
  }

  setMode(slot: TargetSlot, mode: TargetPanelMode): void {
    this.error.set('');
    if (slot === 'A') {
      this.modeA.set(mode);
    } else {
      this.modeB.set(mode);
    }
  }

  clearUpload(slot: TargetSlot): void {
    this.cancelAnalysis(slot);
    this.error.set('');
    if (slot === 'A') {
      this.uploadedA.set(null);
    } else {
      this.uploadedB.set(null);
    }
  }

  cancelAnalysis(slot: TargetSlot): void {
    if (slot === 'A') {
      this.abortControllerA?.abort();
      this.abortControllerA = null;
      this.analyzingA.set(false);
    } else {
      this.abortControllerB?.abort();
      this.abortControllerB = null;
      this.analyzingB.set(false);
    }
  }

  onDragOver(event: DragEvent, slot: TargetSlot): void {
    event.preventDefault();
    if (slot === 'A') {
      this.dragOverA.set(true);
    } else {
      this.dragOverB.set(true);
    }
  }

  onDragLeave(slot: TargetSlot): void {
    if (slot === 'A') {
      this.dragOverA.set(false);
    } else {
      this.dragOverB.set(false);
    }
  }

  onDrop(event: DragEvent, slot: TargetSlot): void {
    event.preventDefault();
    this.onDragLeave(slot);
    const file = event.dataTransfer?.files?.[0];
    if (file) {
      void this.handleFile(file, slot);
    }
  }

  onFileSelected(event: Event, slot: TargetSlot): void {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (file) {
      void this.handleFile(file, slot);
    }
  }

  async handleFile(file: File, slot: TargetSlot): Promise<void> {
    this.error.set('');
    this.cancelAnalysis(slot);

    const controller = new AbortController();
    if (slot === 'A') {
      this.abortControllerA = controller;
      this.analyzingA.set(true);
    } else {
      this.abortControllerB = controller;
      this.analyzingB.set(true);
    }

    try {
      const result = await this.mediaIngestion.ingestFile(file, { signal: controller.signal });
      if (controller.signal.aborted) return;

      const baseTitle = file.name.replace(/\.[^.]+$/, '').replace(/[_-]+/g, ' ').trim();

      if (slot === 'A') {
        this.uploadedA.set(result);
        if (this.titleA() === 'Melodia Personalizada A' && baseTitle) {
          this.titleA.set(baseTitle);
        }
      } else {
        this.uploadedB.set(result);
        if (this.titleB() === 'Melodia Personalizada B' && baseTitle) {
          this.titleB.set(baseTitle);
        }
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        return;
      }
      this.error.set(
        err instanceof Error
          ? err.message
          : 'Não foi possível processar o arquivo enviado.',
      );
    } finally {
      if (slot === 'A') {
        this.analyzingA.set(false);
        if (this.abortControllerA === controller) {
          this.abortControllerA = null;
        }
      } else {
        this.analyzingB.set(false);
        if (this.abortControllerB === controller) {
          this.abortControllerB = null;
        }
      }
    }
  }

  onTrackChange(slot: TargetSlot, value: string): void {
    const idx = Number(value);
    const current = slot === 'A' ? this.uploadedA() : this.uploadedB();
    if (!current || current.kind !== 'midi') return;
    const track = current.tracks.find((t) => t.index === idx);
    if (!track) return;

    const updated: IngestedMediaResult = {
      ...current,
      selectedTrackIndex: track.index,
      notes: track.notes,
      durationSeconds: track.durationSeconds,
    };
    if (slot === 'A') {
      this.uploadedA.set(updated);
    } else {
      this.uploadedB.set(updated);
    }
  }

  shortHash(hash: string): string {
    if (!hash || hash.length < 12) return hash;
    return `${hash.slice(0, 4)}...${hash.slice(-4)}`;
  }

  mediaSummaryLine(media: IngestedMediaResult): string {
    if (media.kind === 'midi') {
      const track = media.tracks.find((t) => t.index === media.selectedTrackIndex) ?? media.tracks[0];
      const trackLabel = track ? track.name : 'Faixa 1';
      return `${media.fileName} · ${trackLabel} · ${media.bpm} BPM`;
    }
    return `${media.fileName} · ${media.durationSeconds.toFixed(1)} s · ${media.bpm} BPM`;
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

  private buildTargetForSlot(slot: TargetSlot) {
    const isA = slot === 'A';
    const mode = isA ? this.modeA() : this.modeB();
    const uploaded = isA ? this.uploadedA() : this.uploadedB();
    const title = isA ? this.titleA() : this.titleB();
    const artist = isA ? this.artistA() : this.artistB();
    const manualInput = isA ? this.notesInputA() : this.notesInputB();

    if (mode === 'file' && uploaded) {
      if (uploaded.notes.length < 2) {
        throw new Error(`O arquivo do Alvo ${slot} precisa conter ao menos 2 notas.`);
      }
      if (uploaded.kind === 'midi') {
        const track =
          uploaded.tracks.find((t) => t.index === uploaded.selectedTrackIndex) ??
          uploaded.tracks[0];
        return this.pipeline.createCustomTarget({
          id: slot,
          title,
          artist,
          notes: uploaded.notes,
          bpm: uploaded.bpm,
          inputMode: 'midi',
          midiSha256: uploaded.sha256,
          fileName: uploaded.fileName,
          durationSeconds: uploaded.durationSeconds,
          trackName: track?.name,
        });
      }

      return this.pipeline.createCustomTarget({
        id: slot,
        title,
        artist,
        notes: uploaded.notes,
        bpm: uploaded.bpm,
        inputMode: 'audio',
        sha256: uploaded.sha256,
        fileName: uploaded.fileName,
        durationSeconds: uploaded.durationSeconds,
      });
    }

    const notes = this.parseNotes(manualInput);
    return this.pipeline.createCustomTarget({
      id: slot,
      title,
      artist,
      notes,
      bpm: 120,
      inputMode: 'manual',
    });
  }

  applyCustom(): void {
    this.error.set('');
    try {
      const targetA = this.buildTargetForSlot('A');
      const targetB = this.buildTargetForSlot('B');

      this.pipeline.applyCustomTargets(targetA, targetB);
      this.dialogRef.close();
    } catch (error) {
      this.error.set(
        error instanceof Error ? error.message : 'Não foi possível ler as notas.',
      );
    }
  }
}
