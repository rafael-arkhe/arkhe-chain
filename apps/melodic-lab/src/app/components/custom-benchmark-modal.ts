import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  computed,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { NativeDialogRef } from '../shared/accessible-dialog';
import { MatIconModule } from '@angular/material/icon';
import { PipelineService } from '../services/pipeline.service';
import { MelodicNote } from '../models/pipeline.model';
import {
  IngestedMediaResult,
  IngestedMidiResult,
} from '../services/media-ingestion.service';
import { ParsedMidiTrack } from '../services/midi-parser';
import { AccessibleSelectOption } from '../shared/accessible-form-controls';
import { MediaIntakeCard } from './media-intake-card';

export const CUSTOM_BENCHMARK_DIALOG_TITLE_ID = 'custom-benchmark-dialog-title';
@Component({
  selector: 'app-custom-benchmark-modal',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, MediaIntakeCard],
  template: `
    <div class="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-[860px] max-h-[90vh] flex flex-col shadow-2xl overflow-hidden mx-auto">
      <!-- Modal Header -->
      <div class="px-5 py-4 border-b border-slate-800 flex items-start justify-between gap-4 bg-slate-950/70">
        <div class="flex items-start gap-3">
          <div class="w-10 h-10 rounded-lg bg-amber-500/15 border border-amber-500/30 text-amber-400 flex items-center justify-center shrink-0 mt-0.5">
            <mat-icon class="text-xl" aria-hidden="true" svgIcon="music_note"></mat-icon>
          </div>
          <div>
            <h2 [id]="titleId" class="text-base font-bold text-white">Comparador Melódico Personalizado</h2>
            <p class="text-xs text-slate-400 mt-0.5">
              Importe áudio (.wav, .mp3, .ogg, .flac), MIDI (.mid) com durações reais ou digite notas manuais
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
        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          <app-media-intake-card
            #cardA
            side="A"
            accent="amber"
            defaultTitle="Melodia Personalizada A"
            titlePlaceholder="Ex: Tema Principal"
            artistPlaceholder="Ex: Compositor / Intérprete"
            [abortSignal]="closeSignal"
            [(title)]="titleA"
            [(artist)]="artistA"
            [(notesInput)]="notesInputA"
            [(media)]="mediaA"
            [(showManual)]="showManualA"
            (ingestingChange)="ingestingA.set($event)"
          />

          <app-media-intake-card
            #cardB
            side="B"
            accent="rose"
            defaultTitle="Melodia Personalizada B"
            titlePlaceholder="Ex: Obra Contestada"
            artistPlaceholder="Ex: Compositor / Intérprete"
            [abortSignal]="closeSignal"
            [(title)]="titleB"
            [(artist)]="artistB"
            [(notesInput)]="notesInputB"
            [(media)]="mediaB"
            [(showManual)]="showManualB"
            (ingestingChange)="ingestingB.set($event)"
          />
        </div>

        <!-- Slim Slate Info Strip: Local Processing & CLI Guidance -->
        <div class="rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2.5 flex items-start gap-2.5 text-slate-400">
          <mat-icon class="text-slate-400 text-base shrink-0 mt-0.5" aria-hidden="true" svgIcon="graphic_eq"></mat-icon>
          <p class="text-xs leading-relaxed">
            Áudio (.wav, .mp3, .ogg, .flac) e MIDI (.mid, .midi) são processados 100% localmente no navegador (SHA-256 + YIN, limite de 25 MB e 120 s). Para separação vocal com Demucs e embeddings CLAP em mixagens densas, use
            <code class="font-mono text-slate-200">arkhe_melodic_pipeline.py</code> na aba Relatório. Metadados de presets anteriores são limpos automaticamente.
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
          class="px-4 py-2 rounded-lg border melodic-control-border bg-slate-800 text-slate-200 text-xs font-medium hover:bg-slate-700 transition cursor-pointer"
        >
          Cancelar
        </button>
        <button
          type="button"
          [disabled]="isBusy()"
          (click)="applyCustom()"
          class="px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 font-bold text-xs transition shadow-lg shadow-amber-500/20 inline-flex items-center gap-1.5 cursor-pointer"
        >
          <mat-icon class="text-base" aria-hidden="true" svgIcon="play_arrow"></mat-icon>
          <span>Aplicar ao Pipeline e Executar S-W</span>
        </button>
      </div>
    </div>
  `,
})
export class CustomBenchmarkModal {
  readonly pipeline = inject(PipelineService);
  readonly dialogRef = inject(NativeDialogRef<void>);
  private readonly destroyRef = inject(DestroyRef);
  private readonly closeAbortController = new AbortController();
  readonly closeSignal = this.closeAbortController.signal;
  readonly titleId = CUSTOM_BENCHMARK_DIALOG_TITLE_ID;

  readonly cardA = viewChild<MediaIntakeCard>('cardA');
  readonly cardB = viewChild<MediaIntakeCard>('cardB');

  readonly error = signal('');

  readonly notesInputA = signal<string>('F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4 G4 F4 D4');
  readonly titleA = signal<string>('Melodia Personalizada A');
  readonly artistA = signal<string>('Compositor A');

  readonly notesInputB = signal<string>('F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4 G4 F4 D4');
  readonly titleB = signal<string>('Melodia Personalizada B');
  readonly artistB = signal<string>('Compositor B');

  readonly mediaA = signal<IngestedMediaResult | null>(null);
  readonly mediaB = signal<IngestedMediaResult | null>(null);

  readonly showManualA = signal<boolean>(false);
  readonly showManualB = signal<boolean>(false);

  readonly ingestingA = signal<boolean>(false);
  readonly ingestingB = signal<boolean>(false);
  readonly isBusy = computed(() => this.ingestingA() || this.ingestingB());

  constructor() {
    const closed$ = this.dialogRef.afterClosed?.() ?? this.dialogRef.closed;
    const closedSubscription = closed$?.subscribe(() => {
      this.abortOnClose();
    });
    this.destroyRef.onDestroy(() => {
      closedSubscription?.unsubscribe();
      this.abortOnClose();
    });
  }

  private abortOnClose(): void {
    if (this.closeAbortController.signal.aborted) {
      return;
    }
    this.closeAbortController.abort();
    this.cardA()?.cancelIngestion();
    this.cardB()?.cancelIngestion();
    this.ingestingA.set(false);
    this.ingestingB.set(false);
  }

  readonly midiA = computed<IngestedMidiResult | null>(() => {
    const m = this.mediaA();
    return m?.kind === 'midi' ? m : null;
  });

  readonly midiB = computed<IngestedMidiResult | null>(() => {
    const m = this.mediaB();
    return m?.kind === 'midi' ? m : null;
  });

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

  private buildTrackOptions(loaded: IngestedMidiResult | null): AccessibleSelectOption[] {
    if (!loaded) return [];
    return loaded.tracks.map((track, idx) => ({
      value: String(idx),
      label: `Faixa ${track.index}: ${track.name}`,
    }));
  }

  async handleMidiFile(side: 'A' | 'B', file: File): Promise<void> {
    return this.handleMediaFile(side, file);
  }

  async handleMediaFile(side: 'A' | 'B', file: File): Promise<void> {
    if (this.closeAbortController.signal.aborted) {
      return;
    }
    this.error.set('');
    const card = side === 'A' ? this.cardA() : this.cardB();
    if (card) {
      await card.handleFile(file);
    }
  }

  onTrackChange(side: 'A' | 'B', rawIndex: string): void {
    const card = side === 'A' ? this.cardA() : this.cardB();
    card?.onMidiTrackChange(rawIndex);
  }

  clearMidi(side: 'A' | 'B'): void {
    this.clearMedia(side);
  }

  clearMedia(side: 'A' | 'B'): void {
    const card = side === 'A' ? this.cardA() : this.cardB();
    card?.clearMedia();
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
        source: 'browser_audio_yin',
        sha256: loaded.sha256,
        fileName: loaded.fileName,
        durationSeconds: loaded.durationSeconds,
        voicedFrameRatio: loaded.voicedFrameRatio,
      });
    }

    if (loaded?.kind === 'midi') {
      const track = loaded.tracks[loaded.selectedTrackIndex] ?? loaded.tracks[0];
      if (!track || track.notes.length < 2) {
        throw new Error(`A faixa selecionada do Alvo ${side} precisa conter pelo menos 2 notas.`);
      }
      return this.pipeline.createCustomTarget({
        id: side,
        title,
        artist,
        notes: track.notes,
        bpm: loaded.bpm,
        inputMode: 'midi',
        source: 'uploaded_midi',
        midiSha256: loaded.sha256,
        fileName: loaded.fileName,
        durationSeconds: loaded.durationSeconds,
        trackName: track.name,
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
      source: 'provided_notes',
      midiSha256: '',
    });
  }

  applyCustom(): void {
    if (this.isBusy() || this.closeAbortController.signal.aborted) return;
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
