import { ChangeDetectionStrategy, Component, inject, output, signal } from '@angular/core';
import { PipelineService } from '../services/pipeline.service';
import { MelodicNote } from '../models/pipeline.model';
import { AccessibleModalShell } from './accessible-modal-shell';
import { LabeledField } from './labeled-field';

@Component({
  selector: 'app-custom-benchmark-modal',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [AccessibleModalShell, LabeledField],
  template: `
    <app-accessible-modal-shell
      title="Comparador Melódico Personalizado"
      subtitle="Informe sequências de notas personalizadas ou alturas MIDI para testar o alinhamento Smith-Waterman"
      icon="edit_note"
      closeLabel="Fechar comparador melódico personalizado"
      (closeModal)="closeModal.emit()"
    >
      <div class="p-5 overflow-y-auto space-y-4 text-xs font-mono">
        <!-- Target A Input -->
        <div class="space-y-2 p-3.5 rounded-xl bg-slate-950 border border-amber-500/30">
          <app-labeled-field
            #notesAField
            label="NOTAS DO ALVO A (ex.: F4 G4 A4 F4 D4 C4 D4 ou 65 67 69 65 62 60 62):"
            labelClass="text-amber-400 font-bold block mb-2"
          >
            <input
              [id]="notesAField.resolvedId()"
              type="text"
              [value]="notesInputA()"
              (input)="notesInputA.set($any($event.target).value)"
              class="w-full bg-slate-900 border border-slate-700 rounded-lg p-2.5 text-slate-100 text-xs focus:ring-2 focus:ring-amber-500 outline-none"
              placeholder="F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4"
            />
          </app-labeled-field>
          <div class="flex gap-2">
            <app-labeled-field
              #titleAField
              class="w-1/2"
              label="Título do Alvo A"
              [srOnly]="true"
            >
              <input
                [id]="titleAField.resolvedId()"
                type="text"
                [value]="titleA()"
                (input)="titleA.set($any($event.target).value)"
                class="w-full bg-slate-900 border border-slate-800 rounded p-1.5 text-slate-300 text-xs"
                placeholder="Título A"
              />
            </app-labeled-field>
            <app-labeled-field
              #artistAField
              class="w-1/2"
              label="Artista do Alvo A"
              [srOnly]="true"
            >
              <input
                [id]="artistAField.resolvedId()"
                type="text"
                [value]="artistA()"
                (input)="artistA.set($any($event.target).value)"
                class="w-full bg-slate-900 border border-slate-800 rounded p-1.5 text-slate-300 text-xs"
                placeholder="Artista A"
              />
            </app-labeled-field>
          </div>
        </div>

        <!-- Target B Input -->
        <div class="space-y-2 p-3.5 rounded-xl bg-slate-950 border border-rose-500/30">
          <app-labeled-field
            #notesBField
            label="NOTAS DO ALVO B (Suposta Infração / Comparação):"
            labelClass="text-rose-400 font-bold block mb-2"
          >
            <input
              [id]="notesBField.resolvedId()"
              type="text"
              [value]="notesInputB()"
              (input)="notesInputB.set($any($event.target).value)"
              class="w-full bg-slate-900 border border-slate-700 rounded-lg p-2.5 text-slate-100 text-xs focus:ring-2 focus:ring-rose-500 outline-none"
              placeholder="F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4"
            />
          </app-labeled-field>
          <div class="flex gap-2">
            <app-labeled-field
              #titleBField
              class="w-1/2"
              label="Título do Alvo B"
              [srOnly]="true"
            >
              <input
                [id]="titleBField.resolvedId()"
                type="text"
                [value]="titleB()"
                (input)="titleB.set($any($event.target).value)"
                class="w-full bg-slate-900 border border-slate-800 rounded p-1.5 text-slate-300 text-xs"
                placeholder="Título B"
              />
            </app-labeled-field>
            <app-labeled-field
              #artistBField
              class="w-1/2"
              label="Artista do Alvo B"
              [srOnly]="true"
            >
              <input
                [id]="artistBField.resolvedId()"
                type="text"
                [value]="artistB()"
                (input)="artistB.set($any($event.target).value)"
                class="w-full bg-slate-900 border border-slate-800 rounded p-1.5 text-slate-300 text-xs"
                placeholder="Artista B"
              />
            </app-labeled-field>
          </div>
        </div>
      </div>

      @if (error()) { <p role="alert" class="px-4 text-red-300 text-sm">{{ error() }}</p> }
      <div class="p-4 border-t border-slate-800 bg-slate-950/60 flex justify-end space-x-2">
        <button
          type="button"
          (click)="closeModal.emit()"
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
    </app-accessible-modal-shell>
  `,
})
export class CustomBenchmarkModal {
  readonly pipeline = inject(PipelineService);
  readonly closeModal = output<void>();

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

    this.closeModal.emit();
    } catch (error) { this.error.set(error instanceof Error ? error.message : 'Não foi possível ler as notas.'); }
  }
}
