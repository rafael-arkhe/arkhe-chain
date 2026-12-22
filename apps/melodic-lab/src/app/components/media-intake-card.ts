import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  Injector,
  afterNextRender,
  computed,
  inject,
  input,
  model,
  output,
  signal,
} from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { ArkheStatusRegionComponent } from '@arkhe/preflight-a11y';
import { ArkheControlButtonDirective } from '../shared/accessible-control-button';
import {
  AccessibleSelect,
  AccessibleSelectOption,
  AccessibleTextInput,
} from '../shared/accessible-form-controls';
import {
  IngestedAudioResult,
  IngestedMediaResult,
  IngestedMidiResult,
  LOW_VOICING_THRESHOLD,
  MediaIngestionProgress,
  MediaIngestionService,
  MediaIngestionStage,
} from '../services/media-ingestion.service';
import { MAX_MIDI_NOTES, ParsedMidiTrack } from '../services/midi-parser';

export type CliCopyState = 'idle' | 'copied' | 'error';

export const CLI_COPY_RESET_MS = 2500;

export function escapeCliArg(value: string): string {
  const sanitized = value.replace(/[\0\r\n]+/g, '');
  return `'${sanitized.replace(/'/g, `'\\''`)}'`;
}

interface WaveformBar {
  x: number;
  y: number;
  width: number;
  height: number;
}

interface NoteMarker {
  cx: number;
  cy: number;
  label: string;
}

const SVG_WIDTH = 384;
const SVG_HEIGHT = 64;
const SVG_MID_Y = SVG_HEIGHT / 2;

const STAGE_ORDER: readonly MediaIngestionStage[] = ['hashing', 'decoding', 'tracking'];

@Component({
  selector: 'app-media-intake-card',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, AccessibleTextInput, AccessibleSelect, ArkheStatusRegionComponent, ArkheControlButtonDirective],
  template: `
    <section
      class="rounded-xl bg-slate-950/80 border p-4 space-y-3 flex flex-col justify-between h-full"
      [class]="accent() === 'amber' ? 'border-amber-500/40' : 'border-rose-500/40'"
    >
      <arkhe-status-region
        [visuallyHidden]="true"
        [useLiveAnnouncer]="false"
        data-testid="media-intake-status-live"
      >
        {{ statusAnnouncement() }}
      </arkhe-status-region>

      <div class="space-y-3">
        <!-- Card Header -->
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex items-center gap-2 font-mono">
            <span
              class="w-2 h-2 rounded-full"
              [class]="accent() === 'amber' ? 'bg-amber-400' : 'bg-rose-500'"
            ></span>
            <span
              class="text-xs font-bold tracking-wider"
              [class]="accent() === 'amber' ? 'text-amber-400' : 'text-rose-400'"
            >
              ALVO {{ side() }}
            </span>
          </div>

          @if (media(); as loaded) {
            <div
              data-testid="media-sha256-badge"
              class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-mono text-[11px]"
              [title]="(loaded.kind === 'audio' ? 'ÁUDIO SHA-256: ' : 'MIDI SHA-256: ') + loaded.sha256"
            >
              <mat-icon class="text-xs" aria-hidden="true" svgIcon="verified"></mat-icon>
              <span>
                {{ loaded.kind === 'audio' ? 'ÁUDIO' : 'MIDI' }} SHA-256: {{ shortHash(loaded.sha256) }}
              </span>
            </div>
          }
        </div>

        <!-- Ingestion Progress State -->
        @if (isIngesting()) {
          <div
            data-testid="ingestion-progress-panel"
            class="rounded-lg bg-slate-900 border border-slate-700/80 p-3 space-y-2.5"
          >
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-1.5 text-[11px] font-mono text-slate-200 min-w-0">
                <mat-icon
                  class="text-sm shrink-0"
                  [class]="accent() === 'amber' ? 'text-amber-400' : 'text-rose-400'"
                  aria-hidden="true"
                  svgIcon="graphic_eq"
                ></mat-icon>
                <span class="truncate">{{ progress()?.label || 'Analisando mídia localmente…' }}</span>
              </div>
              <button
                type="button"
                appControlButton
                data-testid="cancel-ingestion-btn"
                (click)="cancelIngestion(true)"
                class="px-2 py-1 rounded border bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] font-mono transition cursor-pointer shrink-0"
              >
                Cancelar
              </button>
            </div>

            <!-- Staged Step Indicators -->
            <div class="flex items-center gap-1.5 text-[10px] font-mono">
              @for (step of stageSteps(); track step.id) {
                <span
                  class="px-2 py-0.5 rounded border"
                  [class]="
                    step.state === 'done'
                      ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300'
                      : step.state === 'active'
                        ? accent() === 'amber'
                          ? 'bg-amber-500/15 border-amber-500/40 text-amber-200'
                          : 'bg-rose-500/15 border-rose-500/40 text-rose-200'
                        : 'bg-slate-950 border-slate-800 text-slate-400'
                  "
                >
                  {{ step.label }}
                </span>
              }
              <span class="ml-auto text-slate-400">{{ progressPercent() }}%</span>
            </div>

            <!-- Accessible Progress Bar -->
            <div
              role="progressbar"
              aria-valuemin="0"
              aria-valuemax="100"
              [attr.aria-valuenow]="progressPercent()"
              [attr.aria-label]="'Progresso da análise do Alvo ' + side()"
              class="w-full h-1.5 rounded-full bg-slate-800 border border-slate-500 overflow-hidden"
            >
              <div
                class="h-full rounded-full transition-all duration-150"
                [class]="accent() === 'amber' ? 'bg-amber-400' : 'bg-rose-400'"
                [style.width.%]="progressPercent()"
              ></div>
            </div>

            <!-- Keep hidden file input mounted with explicit label for a11y consistency -->
            <label [attr.for]="fileInputId()" class="sr-only">
              Selecionar arquivo de áudio ou MIDI do Alvo {{ side() }}
              <input
                [id]="fileInputId()"
                type="file"
                [attr.accept]="acceptAttr"
                class="sr-only"
                disabled
              />
            </label>
          </div>
        } @else if (audioResult(); as audio) {
          <!-- Populated Audio Bar + Waveform Preview -->
          <div class="rounded-lg bg-slate-900 border border-slate-700/80 p-3 space-y-2.5">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2 min-w-0 font-mono text-xs text-slate-200">
                <mat-icon
                  class="text-base shrink-0"
                  [class]="accent() === 'amber' ? 'text-amber-400' : 'text-rose-400'"
                  aria-hidden="true"
                  svgIcon="audio_file"
                ></mat-icon>
                <span class="truncate" [title]="audio.fileName">{{ audio.fileName }}</span>
              </div>
              <div class="flex items-center gap-1.5 shrink-0">
                <label
                  appControlButton
                  [attr.for]="fileInputId()"
                  class="relative inline-flex items-center px-2 py-1 rounded border bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] font-mono cursor-pointer transition focus-within:outline-2 focus-within:outline-offset-2 focus-within:ring-2 focus-within:ring-offset-2 focus-within:ring-offset-slate-900"
                  [class]="
                    accent() === 'amber'
                      ? 'focus-within:outline-amber-400 focus-within:ring-amber-400'
                      : 'focus-within:outline-rose-400 focus-within:ring-rose-400'
                  "
                >
                  <input
                    [id]="fileInputId()"
                    type="file"
                    [attr.accept]="acceptAttr"
                    class="sr-only"
                    (change)="onFileSelected($event)"
                  />
                  Trocar
                </label>
                <button
                  type="button"
                  appControlButton
                  (click)="clearMedia()"
                  [attr.aria-label]="'Remover arquivo do Alvo ' + side()"
                  [title]="'Remover arquivo do Alvo ' + side()"
                  class="inline-flex items-center justify-center p-1.5 rounded border text-slate-400 hover:text-white hover:bg-slate-800 transition cursor-pointer"
                >
                  <mat-icon class="text-sm" aria-hidden="true" svgIcon="close"></mat-icon>
                </button>
              </div>
            </div>

            <!-- Compact Inline SVG Waveform Preview with Melodic Note Markers -->
            <div class="rounded-md bg-slate-950 border border-slate-800/90 px-2 py-1.5">
              <svg
                data-testid="waveform-preview-svg"
                [attr.viewBox]="'0 0 ' + svgWidth + ' ' + svgHeight"
                preserveAspectRatio="none"
                role="img"
                [attr.aria-label]="waveformAriaLabel()"
                class="w-full h-14 block"
              >
                <line
                  x1="0"
                  [attr.y1]="svgMidY"
                  [attr.x2]="svgWidth"
                  [attr.y2]="svgMidY"
                  stroke="rgba(148, 163, 184, 0.2)"
                  stroke-width="1"
                />
                @for (bar of waveformBars(); track $index) {
                  <rect
                    data-testid="waveform-bar"
                    [attr.x]="bar.x"
                    [attr.y]="bar.y"
                    [attr.width]="bar.width"
                    [attr.height]="bar.height"
                    rx="1"
                    [attr.fill]="accent() === 'amber' ? 'rgba(251, 191, 36, 0.65)' : 'rgba(251, 113, 133, 0.65)'"
                  />
                }
                @for (marker of noteMarkers(); track $index) {
                  <circle
                    data-testid="waveform-note-marker"
                    [attr.cx]="marker.cx"
                    [attr.cy]="marker.cy"
                    r="2.4"
                    [attr.fill]="accent() === 'amber' ? '#fde68a' : '#fecdd3'"
                    [attr.stroke]="accent() === 'amber' ? '#d97706' : '#e11d48'"
                    stroke-width="0.8"
                  >
                    <title>{{ marker.label }}</title>
                  </circle>
                }
              </svg>
            </div>

            <!-- Audio Metadata Badges -->
            <div class="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-300">
              <span class="px-2 py-0.5 rounded bg-slate-950 border border-slate-800">
                {{ audio.durationSeconds.toFixed(1) }} s
              </span>
              <span class="px-2 py-0.5 rounded bg-slate-950 border border-slate-800">
                {{ audio.bpm }} BPM
              </span>
              <span class="px-2 py-0.5 rounded bg-slate-950 border border-slate-800">
                {{ audio.notes.length }} notas
              </span>
              <span
                data-testid="voiced-confidence-badge"
                class="px-2 py-0.5 rounded border"
                [class]="
                  isLowVoicing()
                    ? 'bg-amber-500/15 border-amber-500/40 text-amber-300'
                    : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                "
              >
                Confiança vocal: {{ voicedPercent() }}%
              </span>
            </div>

            <!-- Low-Voicing Fallback Banner (< 25%) -->
            @if (isLowVoicing()) {
              <div
                data-testid="low-voicing-fallback"
                class="rounded-lg bg-amber-950/40 border border-amber-500/40 p-2.5 space-y-2 text-[11px] text-amber-100"
              >
                <div class="flex items-start gap-2">
                  <mat-icon class="text-amber-400 text-base shrink-0 mt-0.5" aria-hidden="true" svgIcon="warning_amber"></mat-icon>
                  <p class="leading-relaxed">
                    Baixa confiança vocal ({{ voicedPercent() }}%). Em mixagens polifônicas densas, o rastreador YIN local captura poucos quadros vocais. Edite as notas manualmente ou use o CLI com separação Demucs.
                  </p>
                </div>
                <div class="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    appControlButton
                    data-testid="fallback-manual-notes-btn"
                    (click)="openManualEditor()"
                    class="inline-flex items-center gap-1 px-2.5 py-1 rounded border bg-amber-500/15 hover:bg-amber-500/25 text-amber-200 font-mono transition cursor-pointer"
                  >
                    <mat-icon class="text-xs" aria-hidden="true" svgIcon="edit_note"></mat-icon>
                    <span>Editar notas manualmente</span>
                  </button>
                  <button
                    type="button"
                    appControlButton
                    data-testid="fallback-copy-cli-btn"
                    (click)="copyCliCommand()"
                    class="inline-flex items-center gap-1 px-2.5 py-1 rounded border font-mono transition cursor-pointer"
                    [class]="
                      cliCopyState() === 'error'
                        ? 'border-rose-500/50 bg-rose-950/60 hover:bg-rose-900/60 text-rose-200'
                        : 'bg-slate-900 hover:bg-slate-800 text-slate-200'
                    "
                  >
                    <mat-icon
                      class="text-xs"
                      aria-hidden="true"
                      [svgIcon]="
                        cliCopyState() === 'copied'
                          ? 'check'
                          : cliCopyState() === 'error'
                            ? 'error_outline'
                            : 'content_copy'
                      "
                    ></mat-icon>
                    <span>
                      {{
                        cliCopyState() === 'copied'
                          ? 'Comando copiado!'
                          : cliCopyState() === 'error'
                            ? 'Falha ao copiar comando'
                            : 'Copiar comando CLI (Demucs)'
                      }}
                    </span>
                  </button>
                </div>
                @if (cliCopyError()) {
                  <p
                    data-testid="fallback-copy-cli-error"
                    class="text-rose-200 text-[11px] font-medium"
                  >
                    {{ cliCopyError() }}
                  </p>
                }
              </div>
            }
          </div>
        } @else if (midiResult(); as midi) {
          <!-- Populated MIDI Bar -->
          <div class="rounded-lg bg-slate-900 border border-slate-700/80 px-3 py-2.5 flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2 min-w-0 font-mono text-xs text-slate-200">
              <mat-icon
                class="text-base shrink-0"
                [class]="accent() === 'amber' ? 'text-amber-400' : 'text-rose-400'"
                aria-hidden="true"
                svgIcon="audio_file"
              ></mat-icon>
              <span class="truncate">
                {{ midi.fileName }} &middot; {{ midi.bpm }} BPM &middot; {{ activeMidiTrack()?.notes?.length || 0 }} notas
                @if (activeMidiTrack()?.truncated) {
                  <span class="text-amber-300">(limite {{ maxMidiNotes }})</span>
                }
              </span>
            </div>
            <div class="flex items-center gap-2 shrink-0">
              <app-accessible-select
                [controlId]="trackSelectId()"
                [label]="'Selecionar faixa MIDI do Alvo ' + side()"
                [labelSrOnly]="true"
                [compact]="true"
                [accent]="accent()"
                [value]="'' + midi.selectedTrackIndex"
                [options]="midiTrackOptions()"
                (valueChange)="onMidiTrackChange($event)"
              />
              <label
                appControlButton
                [attr.for]="fileInputId()"
                class="relative inline-flex items-center px-2 py-1 rounded border bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] font-mono cursor-pointer transition focus-within:outline-2 focus-within:outline-offset-2 focus-within:ring-2 focus-within:ring-offset-2 focus-within:ring-offset-slate-900"
                [class]="
                  accent() === 'amber'
                    ? 'focus-within:outline-amber-400 focus-within:ring-amber-400'
                    : 'focus-within:outline-rose-400 focus-within:ring-rose-400'
                "
              >
                <input
                  [id]="fileInputId()"
                  type="file"
                  [attr.accept]="acceptAttr"
                  class="sr-only"
                  (change)="onFileSelected($event)"
                />
                Trocar
              </label>
              <button
                type="button"
                appControlButton
                (click)="clearMedia()"
                [attr.aria-label]="'Remover arquivo MIDI do Alvo ' + side()"
                [title]="'Remover arquivo MIDI do Alvo ' + side()"
                class="inline-flex items-center justify-center p-1.5 rounded border text-slate-400 hover:text-white hover:bg-slate-800 transition cursor-pointer"
              >
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="close"></mat-icon>
              </button>
            </div>
          </div>
        } @else {
          <!-- Empty Dropzone -->
          <label
            [attr.for]="fileInputId()"
            (dragover)="onDragOver($event)"
            (dragleave)="onDragLeave()"
            (drop)="onDrop($event)"
            class="arkhe-file-upload-dropzone relative rounded-lg bg-slate-900/80 px-4 py-3.5 flex items-center justify-center gap-2.5 cursor-pointer transition text-center focus-within:outline-2 focus-within:outline-offset-2 focus-within:ring-2 focus-within:ring-offset-2 focus-within:ring-offset-slate-950"
            [class]="dropzoneClasses()"
          >
            <input
              [id]="fileInputId()"
              type="file"
              [attr.accept]="acceptAttr"
              class="sr-only"
              (change)="onFileSelected($event)"
            />
            <mat-icon
              class="text-lg shrink-0"
              [class]="accent() === 'amber' ? 'text-amber-400' : 'text-rose-400'"
              aria-hidden="true"
              svgIcon="upload_file"
            ></mat-icon>
            <span class="text-xs leading-snug">
              Arraste <strong class="font-mono text-slate-100">.wav, .mp3, .ogg, .flac, .mid</strong> ou clique &middot; máx. 25 MB / 2 min
            </span>
          </label>
        }

        @if (cardError()) {
          <p
            role="alert"
            class="rounded-lg bg-rose-950/60 border border-rose-500/40 px-3 py-2 text-rose-200 text-[11px] font-medium"
          >
            {{ cardError() }}
          </p>
        }

        <!-- Compact Title & Artist -->
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <app-accessible-text-input
            [controlId]="titleInputId()"
            label="Título"
            labelClass="text-[11px] text-slate-400 font-medium block"
            size="sm"
            [value]="title()"
            (valueChange)="title.set($event)"
            [placeholder]="titlePlaceholder()"
            [accent]="accent()"
            [compact]="true"
          />
          <app-accessible-text-input
            [controlId]="artistInputId()"
            label="Artista"
            labelClass="text-[11px] text-slate-400 font-medium block"
            size="sm"
            [value]="artist()"
            (valueChange)="artist.set($event)"
            [placeholder]="artistPlaceholder()"
            [accent]="accent()"
            [compact]="true"
          />
        </div>
      </div>

      <!-- Collapsible Manual Notes Disclosure -->
      <div class="pt-1">
        <button
          type="button"
          (click)="showManual.set(!showManual())"
          [attr.aria-expanded]="showManual()"
          [attr.aria-controls]="manualPanelId()"
          class="inline-flex items-center gap-1 text-xs text-slate-400 transition cursor-pointer"
          [class]="accent() === 'amber' ? 'hover:text-amber-300' : 'hover:text-rose-300'"
        >
          <mat-icon
            class="text-base transition-transform duration-150"
            [class.rotate-90]="showManual()"
            aria-hidden="true"
            svgIcon="chevron_right"
          ></mat-icon>
          <span>Ou editar notas manualmente</span>
        </button>
        <div [id]="manualPanelId()" class="mt-2 font-mono" [class.hidden]="!showManual()">
          <app-accessible-text-input
            [controlId]="notesInputId()"
            [label]="resolvedManualNotesLabel()"
            [labelClass]="accent() === 'amber' ? 'text-[11px] text-amber-400 font-bold block' : 'text-[11px] text-rose-400 font-bold block'"
            [value]="notesInput()"
            (valueChange)="notesInput.set($event)"
            placeholder="F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4"
            [accent]="accent()"
          />
        </div>
      </div>
    </section>
  `,
})
export class MediaIntakeCard {
  private readonly ingestion = inject(MediaIngestionService);
  private readonly destroyRef = inject(DestroyRef);
  private readonly injector = inject(Injector);

  readonly side = input.required<'A' | 'B'>();
  readonly accent = input<'amber' | 'rose'>('amber');
  readonly defaultTitle = input<string>('');
  readonly titlePlaceholder = input<string>('Ex: Tema Principal');
  readonly artistPlaceholder = input<string>('Ex: Compositor / Intérprete');
  readonly manualNotesLabel = input<string>('');
  readonly abortSignal = input<AbortSignal | null>(null);

  readonly title = model<string>('');
  readonly artist = model<string>('');
  readonly notesInput = model<string>('');
  readonly media = model<IngestedMediaResult | null>(null);
  readonly showManual = model<boolean>(false);

  readonly ingestingChange = output<boolean>();

  readonly maxMidiNotes = MAX_MIDI_NOTES;
  readonly svgWidth = SVG_WIDTH;
  readonly svgHeight = SVG_HEIGHT;
  readonly svgMidY = SVG_MID_Y;
  readonly acceptAttr =
    '.mid,.midi,.wav,.mp3,.ogg,.flac,audio/midi,audio/x-midi,audio/wav,audio/mpeg,audio/ogg,audio/flac';

  readonly dragOver = signal<boolean>(false);
  readonly isIngesting = signal<boolean>(false);
  readonly progress = signal<MediaIngestionProgress | null>(null);
  readonly cardError = signal<string>('');
  readonly cliCopyState = signal<CliCopyState>('idle');
  readonly cliCopyError = signal<string>('');
  readonly cliCopied = computed(() => this.cliCopyState() === 'copied');
  readonly statusAnnouncement = signal<string>('');

  private activeController: AbortController | null = null;
  private lastAnnouncedStage: MediaIngestionStage | null = null;
  private cliCopyResetTimer: ReturnType<typeof setTimeout> | null = null;
  private destroyed = false;

  constructor() {
    this.destroyRef.onDestroy(() => {
      this.destroyed = true;
      this.clearCliCopyResetTimer();
      this.cancelIngestion();
    });
  }

  readonly sideLower = computed(() => this.side().toLowerCase());
  readonly fileInputId = computed(() => `custom-midi-${this.sideLower()}`);
  readonly titleInputId = computed(() => `custom-title-${this.sideLower()}`);
  readonly artistInputId = computed(() => `custom-artist-${this.sideLower()}`);
  readonly notesInputId = computed(() => `custom-notes-${this.sideLower()}`);
  readonly trackSelectId = computed(() => `custom-track-${this.sideLower()}`);
  readonly manualPanelId = computed(() => `manual-notes-panel-${this.sideLower()}`);

  readonly resolvedManualNotesLabel = computed(() => {
    const custom = this.manualNotesLabel();
    if (custom) return custom;
    return this.side() === 'A'
      ? 'NOTAS MANUAIS DO ALVO A (ex.: F4 G4 A4 F4 D4 C4 D4 ou 65 67 69):'
      : 'NOTAS MANUAIS DO ALVO B (Suposta Infração / Comparação):';
  });

  readonly audioResult = computed<IngestedAudioResult | null>(() => {
    const current = this.media();
    return current?.kind === 'audio' ? current : null;
  });

  readonly midiResult = computed<IngestedMidiResult | null>(() => {
    const current = this.media();
    return current?.kind === 'midi' ? current : null;
  });

  readonly activeMidiTrack = computed<ParsedMidiTrack | null>(() => {
    const midi = this.midiResult();
    if (!midi) return null;
    return midi.tracks[midi.selectedTrackIndex] ?? midi.tracks[0] ?? null;
  });

  readonly midiTrackOptions = computed<AccessibleSelectOption[]>(() => {
    const midi = this.midiResult();
    if (!midi) return [];
    return midi.tracks.map((track, idx) => ({
      value: String(idx),
      label: `Faixa ${track.index}: ${track.name}`,
    }));
  });

  readonly voicedPercent = computed(() => {
    const audio = this.audioResult();
    if (!audio) return 0;
    return Math.round(Math.max(0, Math.min(1, audio.voicedFrameRatio)) * 100);
  });

  readonly isLowVoicing = computed(() => {
    const audio = this.audioResult();
    return audio !== null && audio.voicedFrameRatio < LOW_VOICING_THRESHOLD;
  });

  readonly progressPercent = computed(() => {
    const p = this.progress();
    if (!p) return 5;
    if (p.stage === 'hashing') return Math.round(p.progress * 20);
    if (p.stage === 'decoding') return Math.round(20 + p.progress * 25);
    return Math.round(45 + p.progress * 55);
  });

  readonly stageSteps = computed(() => {
    const currentStage = this.progress()?.stage ?? 'hashing';
    const currentIdx = STAGE_ORDER.indexOf(currentStage);
    const labels: Record<MediaIngestionStage, string> = {
      hashing: 'SHA-256',
      decoding: 'Decodificação',
      tracking: 'Extração YIN',
    };
    return STAGE_ORDER.map((stage, idx) => ({
      id: stage,
      label: labels[stage],
      state: idx < currentIdx ? 'done' : idx === currentIdx ? 'active' : 'pending',
    }));
  });

  readonly waveformBars = computed<WaveformBar[]>(() => {
    const audio = this.audioResult();
    if (!audio || audio.waveformPeaks.length === 0) return [];
    const peaks = audio.waveformPeaks;
    const step = SVG_WIDTH / peaks.length;
    const barWidth = Math.max(1.5, step * 0.68);
    const maxHalfHeight = SVG_MID_Y - 5;

    return peaks.map((peak, index) => {
      const clamped = Math.max(0, Math.min(1, peak));
      const halfH = Math.max(1.5, clamped * maxHalfHeight);
      return {
        x: Math.round((index * step + (step - barWidth) / 2) * 100) / 100,
        y: Math.round((SVG_MID_Y - halfH) * 100) / 100,
        width: Math.round(barWidth * 100) / 100,
        height: Math.round(halfH * 2 * 100) / 100,
      };
    });
  });

  readonly noteMarkers = computed<NoteMarker[]>(() => {
    const audio = this.audioResult();
    if (!audio || audio.notes.length === 0) return [];
    const notes = audio.notes;
    const beatsPerSec = audio.bpm > 0 ? audio.bpm / 60 : 2;
    const lastNote = notes[notes.length - 1];
    const notesSpanSec = lastNote ? (lastNote.onset + lastNote.duration) / beatsPerSec : 0;
    const totalSec = Math.max(audio.durationSeconds, notesSpanSec, 0.1);

    let minPitch = Infinity;
    let maxPitch = -Infinity;
    for (const n of notes) {
      if (n.pitch < minPitch) minPitch = n.pitch;
      if (n.pitch > maxPitch) maxPitch = n.pitch;
    }
    const pitchSpan = Math.max(1, maxPitch - minPitch);

    return notes.map((note) => {
      const onsetSec = note.onset / beatsPerSec;
      const normX = Math.max(0.015, Math.min(0.985, onsetSec / totalSec));
      const normY = (note.pitch - minPitch) / pitchSpan;
      const cx = Math.round(normX * SVG_WIDTH * 100) / 100;
      const cy = Math.round((SVG_HEIGHT - 8 - normY * (SVG_HEIGHT - 16)) * 100) / 100;
      return {
        cx,
        cy,
        label: `${note.pitchName} (${onsetSec.toFixed(2)}s)`,
      };
    });
  });

  readonly waveformAriaLabel = computed(() => {
    const audio = this.audioResult();
    if (!audio) return '';
    return `Forma de onda de ${audio.fileName}: ${audio.notes.length} notas extraídas, ${audio.bpm} BPM, duração ${audio.durationSeconds.toFixed(1)} segundos, confiança vocal ${this.voicedPercent()}%`;
  });

  readonly dropzoneClasses = computed(() => {
    const isAmber = this.accent() === 'amber';
    const focusClasses = isAmber
      ? 'focus-within:outline-amber-400 focus-within:ring-amber-400'
      : 'focus-within:outline-rose-400 focus-within:ring-rose-400';
    if (this.dragOver()) {
      return isAmber
        ? `${focusClasses} arkhe-file-upload-dragging border-amber-400 bg-amber-500/10 text-amber-200`
        : `${focusClasses} arkhe-file-upload-dragging border-rose-400 bg-rose-500/10 text-rose-200`;
    }
    return isAmber
      ? `${focusClasses} hover:border-amber-500/60 text-slate-300`
      : `${focusClasses} hover:border-rose-500/60 text-slate-300`;
  });

  shortHash(hash: string): string {
    if (hash.length <= 12) return hash;
    return `${hash.slice(0, 4)}...${hash.slice(-4)}`;
  }

  onDragOver(event: DragEvent): void {
    event.preventDefault();
    this.dragOver.set(true);
  }

  onDragLeave(): void {
    this.dragOver.set(false);
  }

  onDrop(event: DragEvent): void {
    event.preventDefault();
    this.dragOver.set(false);
    const file = event.dataTransfer?.files?.[0];
    if (file) {
      void this.handleFile(file);
    }
  }

  onFileSelected(event: Event): void {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (file) {
      void this.handleFile(file);
    }
  }

  async handleFile(file: File): Promise<void> {
    const parentSignal = this.abortSignal();
    if (this.destroyed || parentSignal?.aborted) {
      return;
    }

    this.cancelIngestion();
    this.cardError.set('');
    this.resetCliCopyState();

    const controller = new AbortController();
    this.activeController = controller;
    const isStale = () =>
      this.destroyed ||
      controller.signal.aborted ||
      Boolean(parentSignal?.aborted) ||
      this.activeController !== controller;

    const onParentAbort = () => {
      if (this.activeController === controller) {
        this.activeController = null;
        this.lastAnnouncedStage = null;
      }
      if (!controller.signal.aborted) {
        controller.abort();
      }
      if (!this.destroyed) {
        this.isIngesting.set(false);
        this.progress.set(null);
        this.ingestingChange.emit(false);
      }
    };
    parentSignal?.addEventListener('abort', onParentAbort, { once: true });

    this.isIngesting.set(true);
    this.ingestingChange.emit(true);
    const initialLabel = 'Iniciando verificação local…';
    this.progress.set({
      stage: 'hashing',
      progress: 0.05,
      label: initialLabel,
    });
    this.lastAnnouncedStage = 'hashing';
    this.announceStatus(`Alvo ${this.side()}: ${initialLabel}`);

    try {
      const result = await this.ingestion.ingestFile(file, {
        signal: controller.signal,
        onProgress: (update) => {
          if (!isStale()) {
            this.progress.set(update);
            if (update.stage !== this.lastAnnouncedStage) {
              this.lastAnnouncedStage = update.stage;
              this.announceStatus(`Alvo ${this.side()}: ${update.label}`);
            }
          }
        },
      });

      if (isStale()) {
        return;
      }

      this.media.set(result);
      const derivedTitle = file.name
        .replace(/\.(mid|midi|wav|mp3|ogg|flac)$/i, '')
        .replace(/[_-]+/g, ' ')
        .trim();
      if (derivedTitle && (!this.title().trim() || this.title() === this.defaultTitle())) {
        this.title.set(derivedTitle);
      }
      if (result.kind === 'audio') {
        if (this.isLowVoicing()) {
          this.announceStatus(
            `Alvo ${this.side()}: áudio ${result.fileName} analisado com baixa confiança vocal (${this.voicedPercent()}%). Edite as notas manualmente ou use o CLI com separação Demucs.`,
          );
        } else {
          this.announceStatus(
            `Alvo ${this.side()}: áudio ${result.fileName} analisado com ${result.notes.length} notas extraídas.`,
          );
        }
      } else {
        const noteCount = this.activeMidiTrack()?.notes.length ?? result.notes.length;
        this.announceStatus(
          `Alvo ${this.side()}: arquivo MIDI ${result.fileName} carregado com ${noteCount} notas.`,
        );
      }
    } catch (err) {
      if (this.destroyed || controller.signal.aborted || parentSignal?.aborted) {
        return;
      }
      if (err instanceof DOMException && err.name === 'AbortError') {
        return;
      }
      if (err && typeof err === 'object' && 'name' in err && (err as { name?: string }).name === 'AbortError') {
        return;
      }
      this.cardError.set(
        err instanceof Error ? err.message : 'Não foi possível processar o arquivo selecionado.',
      );
    } finally {
      parentSignal?.removeEventListener('abort', onParentAbort);
      if (this.activeController === controller) {
        this.activeController = null;
        this.lastAnnouncedStage = null;
        if (!this.destroyed) {
          this.isIngesting.set(false);
          this.progress.set(null);
          this.ingestingChange.emit(false);
        }
      }
    }
  }

  cancelIngestion(restoreFocus = false): void {
    if (this.activeController) {
      const controller = this.activeController;
      this.activeController = null;
      this.lastAnnouncedStage = null;
      controller.abort();
      if (!this.destroyed) {
        this.isIngesting.set(false);
        this.progress.set(null);
        this.ingestingChange.emit(false);
        this.announceStatus(`Análise do Alvo ${this.side()} cancelada.`);
        if (restoreFocus) {
          this.focusElementAfterRender(this.fileInputId());
        }
      }
    }
  }

  onMidiTrackChange(rawIndex: string): void {
    const idx = Number.parseInt(rawIndex, 10);
    if (!Number.isInteger(idx) || idx < 0) return;

    const current = this.midiResult();
    if (!current || idx >= current.tracks.length) return;
    const track = current.tracks[idx];
    this.media.set({
      ...current,
      selectedTrackIndex: idx,
      notes: track.notes,
      durationSeconds: this.ingestion.estimateMidiDurationSeconds(track.notes, current.bpm),
    });
  }

  clearMedia(): void {
    this.cancelIngestion();
    this.media.set(null);
    this.cardError.set('');
    this.resetCliCopyState();
    this.announceStatus(`Arquivo do Alvo ${this.side()} removido.`);
    this.focusElementAfterRender(this.fileInputId());
  }

  openManualEditor(): void {
    this.showManual.set(true);
    this.focusElementAfterRender(this.notesInputId());
  }

  buildCliCommand(): string {
    const audio = this.audioResult();
    const flag = this.side() === 'A' ? '--audio-a' : '--audio-b';
    const rawName =
      audio?.fileName?.replace(/[\0\r\n]+/g, '').trim() || `alvo_${this.sideLower()}.wav`;
    return `python3 arkhe_melodic_pipeline.py ${flag} ${escapeCliArg(rawName)} --separate-vocals --out arkhe_report.json`;
  }

  async copyCliCommand(): Promise<void> {
    this.clearCliCopyResetTimer();
    this.cliCopyError.set('');

    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      const errorMessage = `Área de transferência indisponível para copiar o comando CLI do Alvo ${this.side()}.`;
      this.cliCopyState.set('error');
      this.cliCopyError.set(errorMessage);
      this.announceStatus(errorMessage, true);
      return;
    }

    const cmd = this.buildCliCommand();
    try {
      await navigator.clipboard.writeText(cmd);
      if (this.destroyed) {
        return;
      }
      this.cliCopyState.set('copied');
      this.cliCopyError.set('');
      this.announceStatus(
        `Comando CLI do Alvo ${this.side()} copiado para a área de transferência.`,
        true,
      );
      this.cliCopyResetTimer = setTimeout(() => {
        this.cliCopyResetTimer = null;
        if (this.cliCopyState() === 'copied') {
          this.cliCopyState.set('idle');
        }
      }, CLI_COPY_RESET_MS);
    } catch {
      if (this.destroyed) {
        return;
      }
      const errorMessage = `Não foi possível copiar o comando CLI do Alvo ${this.side()}. Verifique as permissões da área de transferência.`;
      this.cliCopyState.set('error');
      this.cliCopyError.set(errorMessage);
      this.announceStatus(errorMessage, true);
    }
  }

  private clearCliCopyResetTimer(): void {
    if (this.cliCopyResetTimer !== null) {
      clearTimeout(this.cliCopyResetTimer);
      this.cliCopyResetTimer = null;
    }
  }

  private resetCliCopyState(): void {
    this.clearCliCopyResetTimer();
    this.cliCopyState.set('idle');
    this.cliCopyError.set('');
  }

  private announceStatus(message: string, forceRepeat = false): void {
    if (forceRepeat && this.statusAnnouncement() === message) {
      this.statusAnnouncement.set('');
      afterNextRender(
        () => {
          this.statusAnnouncement.set(message);
        },
        { injector: this.injector },
      );
      return;
    }
    this.statusAnnouncement.set(message);
  }

  private focusElementAfterRender(elementId: string): void {
    afterNextRender(
      () => {
        const target = document.getElementById(elementId);
        if (target instanceof HTMLElement && !target.hasAttribute('disabled')) {
          target.focus();
        }
      },
      { injector: this.injector },
    );
  }
}
