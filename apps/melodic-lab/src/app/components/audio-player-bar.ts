import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  effect,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { ArkheLiveAnnouncerService } from '@arkhe/preflight-a11y';
import { AudioSynthService } from '../services/audio-synth.service';
import { PipelineService } from '../services/pipeline.service';
import { AccessibleRangeSlider } from '../shared/accessible-form-controls';

@Component({
  selector: 'app-audio-player-bar',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, AccessibleRangeSlider],
  template: `
    <div class="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 sm:p-5 space-y-4">
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 class="text-base font-bold text-white flex items-center gap-2">
            <mat-icon class="text-amber-400 text-lg" svgIcon="audiotrack"></mat-icon>
            Sintetizador Forense de Áudio e Comparação Auditiva
          </h2>
          <p class="text-xs text-slate-400">
            Sintetizador Web Audio API: comparação auditiva dos motivos monofônicos extraídos de {{ targetA().artist }} (Alvo A) e {{ targetB().artist }} (Alvo B).
          </p>
        </div>

        <!-- Controls -->
        <div class="flex flex-wrap items-center gap-2 font-mono text-xs">
          <!-- Play A -->
          <button
            #playAButton
            type="button"
            (click)="playA()"
            [disabled]="audio.isPlaying() && audio.playingSide() === 'A'"
            class="flex items-center space-x-1.5 px-3 py-2 rounded-xl border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 text-amber-300 font-semibold transition disabled:opacity-50"
            [title]="'Reproduzir melodia do Alvo A (' + targetA().title + ' - ' + targetA().artist + ' · ' + targetA().bpm + ' BPM)'"
          >
            <mat-icon class="text-base" [svgIcon]="audio.isPlaying() && audio.playingSide() === 'A' ? 'volume_up' : 'play_arrow'"></mat-icon>
            <span>Tocar A ({{ targetA().title }})</span>
          </button>

          <!-- Play B -->
          <button
            #playBButton
            type="button"
            (click)="playB()"
            [disabled]="audio.isPlaying() && audio.playingSide() === 'B'"
            class="flex items-center space-x-1.5 px-3 py-2 rounded-xl border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 font-semibold transition disabled:opacity-50"
            [title]="'Reproduzir melodia do Alvo B (' + targetB().title + ' - ' + targetB().artist + ' · ' + targetB().bpm + ' BPM)'"
          >
            <mat-icon class="text-base" [svgIcon]="audio.isPlaying() && audio.playingSide() === 'B' ? 'volume_up' : 'play_arrow'"></mat-icon>
            <span>Tocar B ({{ targetB().title }})</span>
          </button>

          <!-- Play Both Simultaneous -->
          <button
            #playBothButton
            type="button"
            (click)="playBoth()"
            [disabled]="audio.isPlaying() && audio.playingSide() === 'both'"
            class="flex items-center space-x-1.5 px-3.5 py-2 rounded-xl border border-purple-500/40 bg-purple-500/20 hover:bg-purple-500/30 text-purple-200 font-bold transition shadow-lg shadow-purple-500/10 disabled:opacity-50"
            [title]="'Reproduzir ambos em estéreo simultâneo (Esquerda: ' + targetA().artist + ', Direita: ' + targetB().artist + ')'"
          >
            <mat-icon class="text-base" [svgIcon]="audio.isPlaying() && audio.playingSide() === 'both' ? 'graphic_eq' : 'compare_arrows'"></mat-icon>
            <span>Tocar em Estéreo Duplo (E &times; D)</span>
          </button>

          <!-- Play Transposed Match -->
          <button
            #playTransposedButton
            type="button"
            (click)="playBothTransposed()"
            [disabled]="audio.isPlaying()"
            class="flex items-center space-x-1.5 px-3 py-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-300 font-semibold transition disabled:opacity-50"
            [title]="'Transpõe o Alvo A para a tonalidade do Alvo B para alinhamento auditivo direto sem deslocamento de escala'"
          >
            <mat-icon class="text-base" svgIcon="tune"></mat-icon>
            <span>Ouvir na Mesma Tonalidade</span>
          </button>

          <!-- Stop -->
          @if (audio.isPlaying()) {
            <button
              #stopButton
              type="button"
              (click)="stop()"
              class="flex items-center space-x-1 px-3 py-2 rounded-xl border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium transition"
            >
              <mat-icon class="text-base text-rose-400" svgIcon="stop"></mat-icon>
              <span>Parar</span>
            </button>
          }
        </div>
      </div>

      <!-- Playback Timeline & Tempo Slider -->
      <div class="grid grid-cols-1 md:grid-cols-4 gap-4 items-center pt-2 border-t border-slate-800/80">
        <!-- Progress Bar -->
        <div class="md:col-span-2 space-y-1.5">
          <div class="flex justify-between items-center text-[11px] font-mono text-slate-400">
            <span role="status" aria-live="polite" aria-atomic="true">
              STATUS:
              @if (audio.isPlaying()) {
                <span class="text-amber-300 font-bold uppercase animate-pulse">
                  Reproduzindo ({{ audio.playingSide() === 'both' ? 'Estéreo Duplo E/D' : 'Alvo ' + audio.playingSide() }})
                </span>
              } @else {
                <span class="text-[color:var(--arkhe-dark-text-muted)]">Inativo / Pronto</span>
              }
            </span>
            <span>{{ audio.playbackProgress().toFixed(0) }}%</span>
          </div>
          <div class="w-full bg-slate-950 rounded-full h-2 overflow-hidden border border-slate-800">
            <div
              class="h-2 rounded-full transition-all duration-75"
              [class]="audio.playingSide() === 'A' ? 'bg-amber-400' : audio.playingSide() === 'B' ? 'bg-rose-400' : 'bg-gradient-to-r from-amber-400 via-purple-400 to-rose-400'"
              [style.width.%]="audio.playbackProgress()"
            ></div>
          </div>
        </div>

        <!-- Quick Tempo Presets & Slider -->
        <div class="md:col-span-2 flex flex-col sm:flex-row items-center gap-3">
          <div class="flex items-center gap-1 text-[11px] font-mono text-slate-400">
            <span>PRESETS:</span>
            <button
              type="button"
              (click)="setBpm(targetA().bpm || 120)"
              class="px-2 py-0.5 rounded border border-slate-700 hover:bg-slate-800 text-xs transition truncate max-w-[130px]"
              [class]="playbackBpm() === targetA().bpm ? 'bg-amber-500/20 text-amber-300 border-amber-500/40' : 'text-slate-300'"
              [title]="targetA().bpm + ' BPM (' + targetA().title + ')'"
            >
              {{ targetA().bpm }} ({{ targetA().title.slice(0, 8) }}...)
            </button>
            <button
              type="button"
              (click)="setBpm(targetB().bpm || 116)"
              class="px-2 py-0.5 rounded border border-slate-700 hover:bg-slate-800 text-xs transition truncate max-w-[130px]"
              [class]="playbackBpm() === targetB().bpm ? 'bg-rose-500/20 text-rose-300 border-rose-500/40' : 'text-slate-300'"
              [title]="targetB().bpm + ' BPM (' + targetB().title + ')'"
            >
              {{ targetB().bpm }} ({{ targetB().title.slice(0, 8) }}...)
            </button>
          </div>

          <!-- Tempo / BPM slider -->
          <app-accessible-range-slider
            class="flex-1 w-full"
            controlId="audio-player-bpm-slider"
            label="ANDAMENTO:"
            layout="inline"
            [min]="70"
            [max]="170"
            [step]="1"
            [value]="playbackBpm()"
            [valueDisplay]="playbackBpm() + ' BPM'"
            valueClass="text-slate-200 font-bold min-w-14 shrink-0"
            accentClass="accent-amber-500"
            (valueChange)="onBpmChange($event)"
          />
        </div>
      </div>

      <!-- Musical analysis tip -->
      <div class="flex flex-wrap items-center justify-between text-[11px] text-slate-400 bg-slate-950/50 p-2.5 rounded-xl border border-slate-800/60 font-mono gap-2">
        <span class="text-amber-300 flex items-center gap-1">
          <mat-icon class="text-xs" svgIcon="info"></mat-icon>
          <strong>{{ targetA().title }} ({{ targetA().artist }}):</strong> {{ targetA().originalKey }} &bull; {{ targetA().notes.length }} notas
        </span>
        <span class="text-rose-300 flex items-center gap-1">
          <mat-icon class="text-xs" svgIcon="graphic_eq"></mat-icon>
          <strong>{{ targetB().title }} ({{ targetB().artist }}):</strong> {{ targetB().originalKey }} &bull; {{ targetB().notes.length }} notas
        </span>
        <span class="text-emerald-300">
          Similaridade Smith-Waterman: {{ (pipeline.similarityResult().normalizedScore * 100).toFixed(1) }}%
        </span>
      </div>
    </div>
  `,
})
export class AudioPlayerBar {
  readonly audio = inject(AudioSynthService);
  readonly pipeline = inject(PipelineService);
  readonly announcer = inject(ArkheLiveAnnouncerService);
  readonly playbackBpm = signal<number>(120);

  readonly playAButton = viewChild<ElementRef<HTMLButtonElement>>('playAButton');
  readonly playBButton = viewChild<ElementRef<HTMLButtonElement>>('playBButton');
  readonly playBothButton = viewChild<ElementRef<HTMLButtonElement>>('playBothButton');
  readonly playTransposedButton = viewChild<ElementRef<HTMLButtonElement>>('playTransposedButton');
  readonly stopButton = viewChild<ElementRef<HTMLButtonElement>>('stopButton');

  private lastPlayTrigger: 'A' | 'B' | 'both' | 'transposed' = 'A';
  private wasPlaying = false;
  private readonly pendingFocusTarget = signal<'stop' | 'play' | null>(null);

  readonly playAButton = viewChild<ElementRef<HTMLButtonElement>>('playABtn');
  readonly playBButton = viewChild<ElementRef<HTMLButtonElement>>('playBBtn');
  readonly playBothButton = viewChild<ElementRef<HTMLButtonElement>>('playBothBtn');
  readonly playTransposedButton = viewChild<ElementRef<HTMLButtonElement>>('playTransposedBtn');
  readonly stopButton = viewChild<ElementRef<HTMLButtonElement>>('stopBtn');

  private readonly playRequestCount = signal(0);
  private lastPlayTrigger: 'A' | 'B' | 'both' | 'transposed' | null = null;
  private shouldFocusStop = false;
  private shouldRestorePlayFocus = false;
  private wasPlaying = false;

  constructor() {
    effect(() => {
      const a = this.pipeline.activeTargetA();
      if (a && a.bpm) {
        this.playbackBpm.set(a.bpm);
      }
      this.audio.stop();
    });

    effect(() => {
      const target = this.pendingFocusTarget();
      const stopBtn = this.stopButton();
      const playing = this.audio.isPlaying();

      if (playing) {
        this.wasPlaying = true;
        if (target === 'stop' && stopBtn) {
          stopBtn.nativeElement.focus();
          this.pendingFocusTarget.set(null);
        }
      } else if (target === 'play' || this.wasPlaying) {
        const endedNaturally = this.wasPlaying && target !== 'play';
        this.wasPlaying = false;
        this.pendingFocusTarget.set(null);
        if (endedNaturally) {
          this.announcer.announce('Reprodução interrompida.', 'polite');
        }
        const playBtn = this.getLastPlayButton()?.nativeElement;
        queueMicrotask(() => {
          if (playBtn?.isConnected && !playBtn.disabled) {
            playBtn.focus();
          }
        });
      }
    });
  }

  private getLastPlayButton(): ElementRef<HTMLButtonElement> | undefined {
    switch (this.lastPlayTrigger) {
      case 'B':
        return this.playBButton();
      case 'both':
        return this.playBothButton();
      case 'transposed':
        return this.playTransposedButton();
      default:
        return this.playAButton();
    }
  }

  targetA() {
    return this.pipeline.activeTargetA();
  }

  targetB() {
    return this.pipeline.activeTargetB();
  }

  playA(): void {
    this.lastPlayTrigger = 'A';
    const notes = this.targetA().notes;
    this.requestFocusStop('A');
    this.audio.playMelody(notes, 'A', this.playbackBpm(), 0, 'warm');
    this.pendingFocusTarget.set('stop');
    this.announcer.announce(`Reproduzindo Alvo A: ${this.targetA().title}.`, 'polite');
  }

  playB(): void {
    this.lastPlayTrigger = 'B';
    const notes = this.targetB().notes;
    this.requestFocusStop('B');
    this.audio.playMelody(notes, 'B', this.playbackBpm(), 0, 'synth');
    this.pendingFocusTarget.set('stop');
    this.announcer.announce(`Reproduzindo Alvo B: ${this.targetB().title}.`, 'polite');
  }

  playBoth(): void {
    this.lastPlayTrigger = 'both';
    const notesA = this.targetA().notes;
    const notesB = this.targetB().notes;
    this.requestFocusStop('both');
    this.audio.playBothSimultaneously(notesA, notesB, this.playbackBpm());
    this.pendingFocusTarget.set('stop');
    this.announcer.announce('Reproduzindo ambos os alvos em estéreo duplo.', 'polite');
  }

  playBothTransposed(): void {
    this.lastPlayTrigger = 'transposed';
    const notesA = this.targetA().notes;
    const notesB = this.targetB().notes;
    if (!notesA.length || !notesB.length) return;

    // Transpose Target A by the difference of starting pitches between B and A
    const diff = notesB[0].pitch - notesA[0].pitch;
    const transposedA = notesA.map((n) => ({
      ...n,
      pitch: n.pitch + diff,
      pitchName: this.audio.pitchToName(n.pitch + diff),
    }));
    this.requestFocusStop('transposed');
    this.audio.playBothSimultaneously(transposedA, notesB, this.playbackBpm());
    this.pendingFocusTarget.set('stop');
    this.announcer.announce('Reproduzindo ambos os alvos na mesma tonalidade.', 'polite');
  }

  stop(): void {
    this.shouldFocusStop = false;
    this.shouldRestorePlayFocus = true;
    this.audio.stop();
    this.pendingFocusTarget.set('play');
    this.announcer.announce('Reprodução interrompida.', 'polite');
  }

  setBpm(val: number): void {
    this.playbackBpm.set(val);
  }

  onBpmChange(val: number): void {
    this.playbackBpm.set(val);
  }
}
