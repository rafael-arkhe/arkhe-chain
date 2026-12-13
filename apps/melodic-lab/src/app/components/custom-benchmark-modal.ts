import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { NativeDialogRef } from '../shared/accessible-dialog';
import { MatIconModule } from '@angular/material/icon';
import { PipelineService } from '../services/pipeline.service';
import { MelodicNote } from '../models/pipeline.model';
import { AccessibleTextInput } from '../shared/accessible-form-controls';

export const CUSTOM_BENCHMARK_DIALOG_TITLE_ID = 'custom-benchmark-dialog-title';

@Component({
  selector: 'app-custom-benchmark-modal',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, AccessibleTextInput],
  template: `
    <div class="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-2xl max-h-[90vh] flex flex-col shadow-2xl overflow-hidden mx-auto">
      <div class="p-4 sm:p-5 border-b border-slate-800 flex items-center justify-between bg-slate-950/60">
        <div class="flex items-center space-x-3">
          <div class="p-2 rounded-lg bg-amber-500/10 text-amber-400 border border-amber-500/20">
            <mat-icon class="text-xl" aria-hidden="true" svgIcon="edit_note"></mat-icon>
          </div>
          <div>
            <h3 [id]="titleId" class="text-base font-bold text-white">Comparador Melódico Personalizado</h3>
            <p class="text-xs text-slate-400">
              Informe sequências de notas personalizadas ou alturas MIDI para testar o alinhamento Smith-Waterman
            </p>
          </div>
        </div>

        <button
          type="button"
          (click)="dialogRef.close()"
          aria-label="Fechar comparador melódico personalizado"
          title="Fechar modal"
          class="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
        >
          <mat-icon class="text-lg" aria-hidden="true" svgIcon="close"></mat-icon>
        </button>
      </div>

      <div class="p-5 overflow-y-auto space-y-4 text-xs font-mono">
        <!-- Target A Input -->
        <div class="space-y-2 p-3.5 rounded-xl bg-slate-950 border border-amber-500/30">
          <app-accessible-text-input
            controlId="custom-notes-a"
            label="NOTAS DO ALVO A (ex.: F4 G4 A4 F4 D4 C4 D4 ou 65 67 69 65 62 60 62):"
            labelClass="text-amber-400 font-bold block"
            [value]="notesInputA()"
            (valueChange)="notesInputA.set($event)"
            placeholder="F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4"
            inputClass="w-full bg-slate-900 border border-slate-500 rounded-lg p-2.5 text-slate-100 text-xs focus:ring-2 focus:ring-amber-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-dark-focus-ring,#22d3ee)]"
          />
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <app-accessible-text-input
              controlId="custom-title-a"
              label="Título do Alvo A"
              labelClass="text-[11px] text-slate-400 font-medium block"
              [value]="titleA()"
              (valueChange)="titleA.set($event)"
              placeholder="Título A"
              inputClass="w-full bg-slate-900 border border-slate-500 rounded p-1.5 text-slate-300 text-xs focus:ring-2 focus:ring-amber-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-dark-focus-ring,#22d3ee)]"
            />
            <app-accessible-text-input
              controlId="custom-artist-a"
              label="Artista do Alvo A"
              labelClass="text-[11px] text-slate-400 font-medium block"
              [value]="artistA()"
              (valueChange)="artistA.set($event)"
              placeholder="Artista A"
              inputClass="w-full bg-slate-900 border border-slate-500 rounded p-1.5 text-slate-300 text-xs focus:ring-2 focus:ring-amber-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-dark-focus-ring,#22d3ee)]"
            />
          </div>
        </div>

        <!-- Target B Input -->
        <div class="space-y-2 p-3.5 rounded-xl bg-slate-950 border border-rose-500/30">
          <app-accessible-text-input
            controlId="custom-notes-b"
            label="NOTAS DO ALVO B (Suposta Infração / Comparação):"
            labelClass="text-rose-400 font-bold block"
            [value]="notesInputB()"
            (valueChange)="notesInputB.set($event)"
            placeholder="F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4"
            inputClass="w-full bg-slate-900 border border-slate-500 rounded-lg p-2.5 text-slate-100 text-xs focus:ring-2 focus:ring-rose-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-dark-focus-ring,#22d3ee)]"
          />
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <app-accessible-text-input
              controlId="custom-title-b"
              label="Título do Alvo B"
              labelClass="text-[11px] text-slate-400 font-medium block"
              [value]="titleB()"
              (valueChange)="titleB.set($event)"
              placeholder="Título B"
              inputClass="w-full bg-slate-900 border border-slate-500 rounded p-1.5 text-slate-300 text-xs focus:ring-2 focus:ring-rose-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-dark-focus-ring,#22d3ee)]"
            />
            <app-accessible-text-input
              controlId="custom-artist-b"
              label="Artista do Alvo B"
              labelClass="text-[11px] text-slate-400 font-medium block"
              [value]="artistB()"
              (valueChange)="artistB.set($event)"
              placeholder="Artista B"
              inputClass="w-full bg-slate-900 border border-slate-500 rounded p-1.5 text-slate-300 text-xs focus:ring-2 focus:ring-rose-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-dark-focus-ring,#22d3ee)]"
            />
          </div>
        </div>
      </div>

      @if (error()) { <p role="alert" class="px-4 text-red-300 text-sm">{{ error() }}</p> }
      <div class="p-4 border-t border-slate-800 bg-slate-950/60 flex justify-end space-x-2">
        <button
          type="button"
          (click)="dialogRef.close()"
          class="px-4 py-2 rounded-xl border border-slate-700 bg-slate-800 text-slate-300 text-xs font-mono hover:bg-slate-700 transition"
        >
          Cancelar
        </button>
        <button
          type="button"
          (click)="applyCustom()"
          class="px-4 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs font-mono transition shadow-lg shadow-amber-500/20"
        >
          Aplicar ao Pipeline e Executar S-W
        </button>
      </div>
    </div>
  `,
})
export class CustomBenchmarkModal {
  readonly pipeline = inject(PipelineService);
  readonly dialogRef = inject(NativeDialogRef<void>);
  readonly titleId = CUSTOM_BENCHMARK_DIALOG_TITLE_ID;

  readonly error = signal('');

  readonly notesInputA = signal<string>('F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4 G4 F4 D4');
  readonly titleA = signal<string>('Melodia Personalizada A');
  readonly artistA = signal<string>('Compositor A');

  readonly notesInputB = signal<string>('F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4 G4 F4 D4');
  readonly titleB = signal<string>('Melodia Personalizada B');
  readonly artistB = signal<string>('Compositor B');

  private parseNotes(str: string): MelodicNote[] {
    const tokens = str.trim().split(/\s+/).filter(Boolean);
    if (tokens.length < 2 || tokens.length > 128) throw new Error('Informe entre 2 e 128 notas em cada melodia.');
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
        } else { throw new Error('Nota inválida: ' + token); }
      }

      if (!Number.isInteger(midi) || midi < 0 || midi > 127) throw new Error('Nota fora do intervalo MIDI 0–127: ' + token);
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

  applyCustom(): void {
    this.error.set('');
    try {
      const notesA = this.parseNotes(this.notesInputA());
      const notesB = this.parseNotes(this.notesInputB());

      const curA = this.pipeline.activeTargetA();
      const curB = this.pipeline.activeTargetB();

      this.pipeline.activeTargetA.set({
        ...curA,
        title: this.titleA() || 'Personalizada A',
        artist: this.artistA() || 'Autor A',
        notes: notesA,
      });

      this.pipeline.activeTargetB.set({
        ...curB,
        title: this.titleB() || 'Personalizada B',
        artist: this.artistB() || 'Autor B',
        notes: notesB,
      });

      this.dialogRef.close();
    } catch (error) { this.error.set(error instanceof Error ? error.message : 'Não foi possível ler as notas.'); }
  }
}
