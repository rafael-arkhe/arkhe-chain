import {
  ChangeDetectionStrategy,
  Component,
  computed,
  DestroyRef,
  ElementRef,
  inject,
  signal,
  viewChild,
  afterNextRender,
  effect,
} from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import * as d3 from 'd3';
import { MelodicNote } from '../models/pipeline.model';
import { PipelineService } from '../services/pipeline.service';
import { AudioSynthService } from '../services/audio-synth.service';
import { ContourSplitView } from './contour-split-view';
import { ContourDeltaView } from './contour-delta-view';

export interface ContourTableRow {
  beat: number;
  pitchA: number | null;
  pitchNameA: string | null;
  pitchB: number | null;
  pitchNameB: string | null;
  delta: number | null;
}

export interface ContourHoverData {
  beat: number;
  pitchA: number | null;
  pitchB: number | null;
}

export interface ContourHoverEvent {
  data: ContourHoverData;
  position: { x: number; y: number };
}

export interface ContourPitchBounds {
  minPitch: number;
  maxPitch: number;
}

export interface ContourViewportContract {
  notesA: readonly MelodicNote[];
  notesB: readonly MelodicNote[];
  titleA: string;
  titleB: string;
  pitchBounds: ContourPitchBounds;
  maxBeat: number;
  contourRows: readonly ContourTableRow[];
  isStepped: boolean;
  playbackProgress: number;
  chartSummary: string;
  onHoverChange: (event: ContourHoverEvent | null) => void;
}

export function computeContourPitchBounds(
  notesA: readonly MelodicNote[],
  notesB: readonly MelodicNote[],
): ContourPitchBounds {
  const pitches: number[] = [];
  for (const note of notesA) {
    if (Number.isFinite(note.pitch)) {
      pitches.push(note.pitch);
    }
  }
  for (const note of notesB) {
    if (Number.isFinite(note.pitch)) {
      pitches.push(note.pitch);
    }
  }

  if (pitches.length === 0) {
    return { minPitch: 60, maxPitch: 72 };
  }

  const rawMin = Math.min(...pitches);
  const rawMax = Math.max(...pitches);
  let minPitch = Math.max(0, Math.floor(rawMin) - 2);
  let maxPitch = Math.min(127, Math.ceil(rawMax) + 2);

  if (minPitch >= maxPitch) {
    if (maxPitch < 127) {
      maxPitch = Math.min(127, minPitch + 2);
    } else {
      minPitch = Math.max(0, maxPitch - 2);
    }
  }

  return { minPitch, maxPitch };
}

@Component({
  selector: 'app-melodic-contour-d3',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, ContourSplitView, ContourDeltaView],
  template: `
    <div class="rounded-2xl border border-slate-800 bg-slate-900/50 p-5 space-y-4">
      <!-- Section Header -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div>
          <h2 class="text-base font-bold text-white flex items-center gap-2">
            <mat-icon class="text-amber-400 text-lg" svgIcon="show_chart"></mat-icon>
            Comparador D3 de Contorno Melódico e Motivo Skyline
          </h2>
          <p class="text-xs text-slate-400">
            Visualização interativa de contorno de altura contínua com D3.js. Verifique facilmente a congruência de forma entre "{{ targetA().title }}" e "{{ targetB().title }}".
          </p>
        </div>

        <!-- Mode Toggles -->
        <div class="flex flex-wrap items-center gap-2 text-xs font-mono">
          <!-- View Mode -->
          <div
            role="group"
            aria-label="Modo de visualização do contorno"
            class="flex rounded-lg border border-slate-500 hover:border-slate-400 bg-slate-950 p-0.5"
          >
            <button
              type="button"
              (click)="viewMode.set('superimposed')"
              [attr.aria-pressed]="viewMode() === 'superimposed'"
              class="px-2.5 py-1 rounded text-[11px] font-bold transition"
              [class]="viewMode() === 'superimposed' ? 'bg-amber-500 text-slate-950 shadow' : 'text-slate-400 hover:text-white'"
            >
              Sobreposto
            </button>
            <button
              type="button"
              (click)="viewMode.set('split')"
              [attr.aria-pressed]="viewMode() === 'split'"
              class="px-2.5 py-1 rounded text-[11px] font-bold transition"
              [class]="viewMode() === 'split' ? 'bg-amber-500 text-slate-950 shadow' : 'text-slate-400 hover:text-white'"
            >
              Dividido
            </button>
            <button
              type="button"
              (click)="viewMode.set('diff')"
              [attr.aria-pressed]="viewMode() === 'diff'"
              class="px-2.5 py-1 rounded text-[11px] font-bold transition"
              [class]="viewMode() === 'diff' ? 'bg-amber-500 text-slate-950 shadow' : 'text-slate-400 hover:text-white'"
            >
              Delta (&Delta;)
            </button>
          </div>

          <!-- Curve Style -->
          <button
            type="button"
            (click)="toggleCurveType()"
            [attr.aria-pressed]="isStepped()"
            class="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border transition"
            [class]="isStepped() ? 'border-amber-500/40 bg-amber-500/15 text-amber-300 font-bold' : 'border-slate-500 hover:border-slate-400 bg-slate-800 hover:bg-slate-700 text-slate-200'"
          >
            <mat-icon class="text-sm text-sky-400" aria-hidden="true" svgIcon="gesture"></mat-icon>
            <span>Curva em Degrau</span>
          </button>

          <!-- Accessible Data Table Toggle -->
          <button
            type="button"
            (click)="toggleDataTable()"
            [attr.aria-expanded]="showDataTable()"
            aria-controls="melodic-contour-data-table"
            class="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border transition"
            [class]="showDataTable() ? 'border-amber-500/40 bg-amber-500/15 text-amber-300 font-bold' : 'border-slate-500 hover:border-slate-400 bg-slate-800 hover:bg-slate-700 text-slate-200'"
          >
            <mat-icon class="text-sm text-amber-400" aria-hidden="true" svgIcon="table_chart"></mat-icon>
            <span>{{ showDataTable() ? 'Ocultar Tabela' : 'Tabela de Dados' }}</span>
          </button>
        </div>
      </div>

      <!-- Chart Legend & Congruence Banner -->
      <div class="flex flex-wrap items-center justify-between gap-3 text-xs font-mono bg-slate-950/70 p-3 rounded-xl border border-slate-800">
        <div class="flex items-center space-x-4">
          <div class="flex items-center space-x-2">
            <span class="w-3.5 h-1.5 rounded bg-amber-400 inline-block shadow-sm shadow-amber-500"></span>
            <span class="text-amber-300 font-bold">Alvo A: {{ targetA().title }}</span>
            <span class="text-slate-400">({{ targetA().artist }}@if (targetA().year !== null) {, {{ targetA().year }}})</span>
          </div>
          <div class="flex items-center space-x-2">
            <span class="w-3.5 h-1.5 rounded bg-rose-400 inline-block shadow-sm shadow-rose-500"></span>
            <span class="text-rose-300 font-bold">Alvo B: {{ targetB().title }}</span>
            <span class="text-slate-400">({{ targetB().artist }}@if (targetB().year !== null) {, {{ targetB().year }}})</span>
          </div>
        </div>

        <div class="flex items-center space-x-2 text-[11px]">
          <span
            data-testid="smith-waterman-badge"
            [attr.data-decision-status]="pipeline.decisionStatus()"
            class="px-2 py-0.5 rounded-full border font-bold flex items-center gap-1"
            [class]="decisionBadge().classes"
          >
            <mat-icon
              class="text-xs"
              aria-hidden="true"
              [svgIcon]="decisionBadge().icon"
              [attr.data-icon-name]="decisionBadge().icon"
            ></mat-icon>
            Alinhamento Smith-Waterman: {{ (pipeline.similarityResult().normalizedScore * 100).toFixed(1) }}%
            (Status: {{ decisionBadge().label }})
          </span>
        </div>
      </div>

      <!-- D3 Chart Canvas Container -->
      <div
        class="relative bg-slate-950 rounded-xl border border-slate-800/80 p-2 sm:p-4 overflow-hidden select-none focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-amber-400"
        tabindex="0"
        role="region"
        [attr.aria-label]="chartSummary() + '. Use as setas esquerda e direita para inspecionar cada tempo.'"
        (focus)="onChartFocus()"
        (blur)="onChartBlur()"
        (keydown)="onChartKeydown($event)"
      >
        @switch (viewMode()) {
          @case ('superimposed') {
            <div #chartContainer class="w-full h-80 sm:h-96" data-contour-view="superimposed"></div>
          }
          @case ('split') {
            <app-contour-split-view
              [notesA]="targetA().notes"
              [notesB]="targetB().notes"
              [titleA]="targetA().title"
              [titleB]="targetB().title"
              [pitchBounds]="pitchBounds()"
              [maxBeat]="maxBeat()"
              [contourRows]="contourRows()"
              [isStepped]="isStepped()"
              [playbackProgress]="audio.playbackProgress()"
              [chartSummary]="chartSummary()"
              (hoverChange)="onSubcomponentHover($event)"
            />
          }
          @case ('diff') {
            <app-contour-delta-view
              [titleA]="targetA().title"
              [titleB]="targetB().title"
              [maxBeat]="maxBeat()"
              [contourRows]="contourRows()"
              [isStepped]="isStepped()"
              [playbackProgress]="audio.playbackProgress()"
              [chartSummary]="chartSummary()"
              (hoverChange)="onSubcomponentHover($event)"
            />
          }
        }
        <p class="sr-only" aria-live="polite" aria-atomic="true">{{ keyboardAnnouncement() }}</p>

        <!-- Tooltip overlay -->
        @if (hoveredData()) {
          <div
            class="pointer-events-none absolute z-30 p-2.5 rounded-lg bg-slate-900/95 border border-slate-700 text-[11px] font-mono text-slate-200 shadow-xl backdrop-blur-sm transition-all"
            [style.left.px]="tooltipPos().x"
            [style.top.px]="tooltipPos().y"
          >
            <div class="text-slate-400 text-[10px] mb-1">TEMPO {{ hoveredData()!.beat.toFixed(2) }}</div>
            <div class="flex items-center space-x-2">
              <span class="text-amber-400 font-bold">A ({{ targetA().title }}):</span>
              <span>{{ hoveredData()!.pitchA !== null ? pitchToName(hoveredData()!.pitchA!) + ' (' + hoveredData()!.pitchA + ')' : '—' }}</span>
            </div>
            <div class="flex items-center space-x-2">
              <span class="text-rose-400 font-bold">B ({{ targetB().title }}):</span>
              <span>{{ hoveredData()!.pitchB !== null ? pitchToName(hoveredData()!.pitchB!) + ' (' + hoveredData()!.pitchB + ')' : '—' }}</span>
            </div>
            <div class="mt-1 pt-1 border-t border-slate-800 text-[10px] font-bold">
              @if (hoveredData()!.pitchA !== null && hoveredData()!.pitchB !== null) {
                <span [class]="hoveredData()!.pitchA === hoveredData()!.pitchB ? 'text-emerald-400' : 'text-amber-300'">
                  &Delta; Diferença: {{ Math.abs(hoveredData()!.pitchA! - hoveredData()!.pitchB!) }} semitons
                  {{ hoveredData()!.pitchA === hoveredData()!.pitchB ? '(Altura Idêntica)' : '' }}
                </span>
              }
            </div>
          </div>
        }
      </div>

      <!-- Accessible Companion Data Table -->
      @if (showDataTable()) {
        <div
          id="melodic-contour-data-table"
          class="bg-slate-950 rounded-xl border border-slate-800 overflow-x-auto custom-scrollbar"
        >
          <table class="w-full border-collapse text-xs font-mono text-left">
            <caption class="px-4 py-2.5 text-left text-xs text-slate-300 border-b border-slate-800 bg-slate-900/60">
              Tabela de contorno melódico comparando {{ targetA().title }} e {{ targetB().title }} ({{ contourRows().length }} tempos)
            </caption>
            <thead>
              <tr class="border-b border-slate-800 text-slate-300 bg-slate-900/40">
                <th scope="col" class="px-4 py-2.5 font-bold">Tempo (Beat)</th>
                <th scope="col" class="px-4 py-2.5 font-bold text-amber-300">Alvo A ({{ targetA().title }})</th>
                <th scope="col" class="px-4 py-2.5 font-bold text-rose-300">Alvo B ({{ targetB().title }})</th>
                <th scope="col" class="px-4 py-2.5 font-bold text-emerald-300">Delta (&Delta; Semitons)</th>
              </tr>
            </thead>
            <tbody>
              @for (row of contourRows(); track row.beat) {
                <tr class="border-b border-slate-800/60 hover:bg-slate-900/40">
                  <td class="px-4 py-2 text-slate-200">{{ row.beat.toFixed(2) }}</td>
                  <td class="px-4 py-2 text-amber-200">
                    {{ row.pitchA !== null ? row.pitchNameA + ' (MIDI ' + row.pitchA + ')' : '—' }}
                  </td>
                  <td class="px-4 py-2 text-rose-200">
                    {{ row.pitchB !== null ? row.pitchNameB + ' (MIDI ' + row.pitchB + ')' : '—' }}
                  </td>
                  <td class="px-4 py-2 font-bold" [class]="row.delta === 0 ? 'text-emerald-400' : 'text-slate-200'">
                    {{ row.delta !== null ? row.delta + (row.delta === 1 ? ' semitom' : ' semitons') : '—' }}
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      }

      <!-- Visual Motif Explanation Footer -->
      <div class="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono text-slate-300">
        @if (pipeline.activeSession().kind === 'custom') {
          <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1">
            <span class="text-amber-400 font-bold block">1. Alvo A: {{ targetA().title }}</span>
            <p class="text-slate-400 text-[11px] leading-relaxed">
              {{ targetA().artist }} · {{ targetA().notes.length }} notas analisadas em {{ targetA().bpm }} BPM na sessão personalizada atual.
            </p>
          </div>

          <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1">
            <span class="text-rose-400 font-bold block">2. Alvo B: {{ targetB().title }}</span>
            <p class="text-slate-400 text-[11px] leading-relaxed">
              {{ targetB().artist }} · {{ targetB().notes.length }} notas analisadas em {{ targetB().bpm }} BPM para comparação de contorno relativo.
            </p>
          </div>

          <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1">
            <span class="text-emerald-400 font-bold block">3. Alinhamento Personalizado</span>
            <p class="text-slate-400 text-[11px] leading-relaxed">
              Alinhamento Smith-Waterman de {{ (pipeline.similarityResult().normalizedScore * 100).toFixed(1) }}% com {{ pipeline.similarityResult().alignedLength }} intervalos alinhados (limiar conformal τ = {{ (pipeline.calibrationResult().threshold * 100).toFixed(1) }}%).
            </p>
          </div>
        } @else if (pipeline.activePresetId() === 'benjor-stewart') {
          <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1">
            <span class="text-amber-400 font-bold block">1. Descida Inicial do Gancho (Compasso 1)</span>
            <p class="text-slate-400 text-[11px] leading-relaxed">
              Jorge Ben inicia em <strong class="text-slate-200">C#5 (73)</strong> descendo por A4 &rarr; F#4 &rarr; D4 (queda em tríade pentatônica menor até a tônica). Rod Stewart espelha o movimento partindo de <strong class="text-slate-200">C5 (72)</strong> descendo por A4 &rarr; F4 &rarr; D4.
            </p>
          </div>

            <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1">
              <span class="text-rose-400 font-bold block">2. Riff Sincopado de Retorno (Compasso 2)</span>
              <p class="text-slate-400 text-[11px] leading-relaxed">
                O salto de retorno característico <strong class="text-slate-200">F#4/F4 &rarr; D4</strong> replica o balanço sincopado do samba-rock no sintetizador principal ARP Quadra em ritmo disco.
              </p>
            </div>

            <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1">
              <span class="text-emerald-400 font-bold block">3. Invariância à Transposição (&Delta; = 1 semitom)</span>
              <p class="text-slate-400 text-[11px] leading-relaxed">
                Quando normalizada por transposição, a série de intervalos relativos (-4, -3, -4, +4, -4) corresponde 100%, corroborando a derivação melódica inconsciente documentada na autobiografia de Stewart.
              </p>
            </div>
          } @else if (pipeline.activePresetId() === 'chiffons-harrison') {
            <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1">
              <span class="text-amber-400 font-bold block">1. Motivo A (G4 &rarr; E4 &rarr; D4)</span>
              <p class="text-slate-400 text-[11px] leading-relaxed">
                A frase inicial característica de 3 notas de Ronnie Mack ("Doo-lang doo-lang") é reproduzida diretamente por Harrison em "My Sweet Lord" ("My sweet Lord").
              </p>
            </div>

            <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1">
              <span class="text-rose-400 font-bold block">2. Motivo B (Escalar C5 &rarr; B4 &rarr; A4 &rarr; G4)</span>
              <p class="text-slate-400 text-[11px] leading-relaxed">
                A resposta escalar descendente na frase 2 ("I really want to see you") consolida o contorno harmônico e melódico idêntico que o juiz Owen classificou como "cópia inconsciente".
              </p>
            </div>

            <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1">
              <span class="text-emerald-400 font-bold block">3. Alinhamento Smith-Waterman</span>
              <p class="text-slate-400 text-[11px] leading-relaxed">
                O alinhamento atinge {{ (pipeline.similarityResult().normalizedScore * 100).toFixed(1) }}%, bem acima do limiar conformal (&tau; = {{ (pipeline.calibrationResult().threshold * 100).toFixed(1) }}%).
              </p>
            </div>
          } @else {
            <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1">
              <span class="text-amber-400 font-bold block">1. Alvo A: {{ targetA().title }}</span>
              <p class="text-slate-400 text-[11px] leading-relaxed">
                {{ targetA().historicalContext }}
              </p>
            </div>

            <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1">
              <span class="text-rose-400 font-bold block">2. Alvo B: {{ targetB().title }}</span>
              <p class="text-slate-400 text-[11px] leading-relaxed">
                {{ targetB().historicalContext }}
              </p>
            </div>

            <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 space-y-1">
              <span class="text-emerald-400 font-bold block">3. Decisão Conformal</span>
              <p class="text-slate-400 text-[11px] leading-relaxed">
                Discriminação de verdadeiro negativo com pontuação de alinhamento de {{ (pipeline.similarityResult().normalizedScore * 100).toFixed(1) }}%, confirmando controle rigoroso sobre falsos positivos (&le; {{ (pipeline.alpha() * 100).toFixed(0) }}%).
              </p>
            </div>
        }
      </div>
    </div>
  `,
})
export class MelodicContourD3 {
  readonly pipeline = inject(PipelineService);
  readonly audio = inject(AudioSynthService);
  private readonly destroyRef = inject(DestroyRef);

  readonly chartContainer = viewChild<ElementRef<HTMLDivElement>>('chartContainer');

  readonly viewMode = signal<'superimposed' | 'split' | 'diff'>('superimposed');
  readonly isStepped = signal<boolean>(false);
  readonly showDataTable = signal<boolean>(false);
  readonly focusedRowIndex = signal<number>(-1);

  readonly hoveredData = signal<ContourHoverData | null>(null);
  readonly tooltipPos = signal<{ x: number; y: number }>({ x: 0, y: 0 });
  readonly dismissedAnnouncement = signal<string>('');

  readonly Math = Math;

  readonly pitchBounds = computed<ContourPitchBounds>(() =>
    computeContourPitchBounds(this.pipeline.activeTargetA().notes, this.pipeline.activeTargetB().notes),
  );

  readonly maxBeat = computed<number>(() => {
    const notesA = this.pipeline.activeTargetA().notes;
    const notesB = this.pipeline.activeTargetB().notes;
    const maxBeatA = notesA.length ? notesA[notesA.length - 1].onset + notesA[notesA.length - 1].duration : 10;
    const maxBeatB = notesB.length ? notesB[notesB.length - 1].onset + notesB[notesB.length - 1].duration : 10;
    return Math.max(maxBeatA, maxBeatB, 9.5);
  });

  readonly decisionBadge = computed<{
    icon: 'check_circle' | 'info' | 'warning_amber';
    label: string;
    classes: string;
  }>(() => {
    switch (this.pipeline.decisionStatus()) {
      case 'above_threshold':
        return {
          icon: 'check_circle',
          label: 'Acima do Limiar',
          classes: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/20',
        };
      case 'below_threshold':
        return {
          icon: 'info',
          label: 'Abaixo do Limiar',
          classes: 'bg-sky-500/10 text-sky-300 border-sky-500/20',
        };
      case 'uncalibrated':
        return {
          icon: 'warning_amber',
          label: 'Não Calibrado',
          classes: 'bg-amber-500/10 text-amber-300 border-amber-500/20',
        };
    }
  });

  readonly contourRows = computed<ContourTableRow[]>(() => {
    const notesA = this.pipeline.activeTargetA().notes;
    const notesB = this.pipeline.activeTargetB().notes;
    const mapA = new Map<number, { pitch: number; name: string }>();
    const mapB = new Map<number, { pitch: number; name: string }>();
    const beatSet = new Set<number>();

    for (const note of notesA) {
      const beat = Math.round(note.onset * 100) / 100;
      beatSet.add(beat);
      mapA.set(beat, { pitch: note.pitch, name: note.pitchName || this.pitchToName(note.pitch) });
    }
    for (const note of notesB) {
      const beat = Math.round(note.onset * 100) / 100;
      beatSet.add(beat);
      mapB.set(beat, { pitch: note.pitch, name: note.pitchName || this.pitchToName(note.pitch) });
    }

    return Array.from(beatSet)
      .sort((a, b) => a - b)
      .map((beat) => {
        const a = mapA.get(beat) ?? null;
        const b = mapB.get(beat) ?? null;
        return {
          beat,
          pitchA: a ? a.pitch : null,
          pitchNameA: a ? a.name : null,
          pitchB: b ? b.pitch : null,
          pitchNameB: b ? b.name : null,
          delta: a && b ? Math.abs(a.pitch - b.pitch) : null,
        };
      });
  });

  readonly availableBeats = computed<number[]>(() => this.contourRows().map((row) => row.beat));

  readonly chartSummary = computed(() => {
    const a = this.pipeline.activeTargetA();
    const b = this.pipeline.activeTargetB();
    const score = (this.pipeline.similarityResult().normalizedScore * 100).toFixed(1);
    return `Gráfico de contorno melódico comparando ${a.title} (${a.artist}) e ${b.title} (${b.artist}), com ${this.contourRows().length} tempos e ${score}% de similaridade Smith-Waterman`;
  });

  readonly keyboardAnnouncement = computed(() => {
    const data = this.hoveredData();
    if (!data) return this.dismissedAnnouncement();
    const partA =
      data.pitchA !== null
        ? `Alvo A ${this.pitchToName(data.pitchA)} MIDI ${data.pitchA}`
        : 'Alvo A sem nota';
    const partB =
      data.pitchB !== null
        ? `Alvo B ${this.pitchToName(data.pitchB)} MIDI ${data.pitchB}`
        : 'Alvo B sem nota';
    const delta =
      data.pitchA !== null && data.pitchB !== null
        ? `, diferença de ${Math.abs(data.pitchA - data.pitchB)} semitons`
        : '';
    return `Tempo ${data.beat.toFixed(2)}: ${partA}, ${partB}${delta}.`;
  });

  constructor() {
    afterNextRender(() => {
      this.renderChart();
      window.addEventListener('resize', this.onResize);
      this.destroyRef.onDestroy(() => {
        window.removeEventListener('resize', this.onResize);
      });
    });

    effect(() => {
      // Re-render superimposed chart whenever notes, preset, viewMode, curve type, or host container changes
      this.pipeline.activeTargetA();
      this.pipeline.activeTargetB();
      const mode = this.viewMode();
      this.isStepped();
      this.chartContainer();
      this.focusedRowIndex.set(-1);
      this.hoveredData.set(null);
      if (mode === 'superimposed') {
        this.renderChart();
      }
    });

    effect(() => {
      // Update playhead line position in superimposed mode
      const progress = this.audio.playbackProgress();
      if (this.viewMode() === 'superimposed') {
        this.updatePlayhead(progress);
      }
    });
  }

  private onResize = () => {
    if (this.viewMode() === 'superimposed') {
      this.renderChart();
    }
  };

  onSubcomponentHover(event: ContourHoverEvent | null): void {
    if (!event) {
      this.hoveredData.set(null);
      return;
    }
    this.hoveredData.set(event.data);
    this.tooltipPos.set(event.position);
  }

  targetA() {
    return this.pipeline.activeTargetA();
  }

  targetB() {
    return this.pipeline.activeTargetB();
  }

  toggleCurveType(): void {
    this.isStepped.update((v) => !v);
  }

  toggleDataTable(): void {
    this.showDataTable.update((v) => !v);
  }

  onChartFocus(): void {
    const rows = this.contourRows();
    if (!rows.length) return;
    const idx = this.focusedRowIndex() >= 0 && this.focusedRowIndex() < rows.length ? this.focusedRowIndex() : 0;
    this.selectKeyboardRow(idx);
  }

  onChartBlur(): void {
    this.hoveredData.set(null);
  }

  onChartKeydown(event: KeyboardEvent): void {
    const rows = this.contourRows();
    if (!rows.length) return;

    let nextIndex = this.focusedRowIndex();
    if (event.key === 'ArrowRight') {
      event.preventDefault();
      nextIndex = nextIndex < rows.length - 1 ? nextIndex + 1 : 0;
    } else if (event.key === 'ArrowLeft') {
      event.preventDefault();
      nextIndex = nextIndex > 0 ? nextIndex - 1 : rows.length - 1;
    } else if (event.key === 'Home') {
      event.preventDefault();
      nextIndex = 0;
    } else if (event.key === 'End') {
      event.preventDefault();
      nextIndex = rows.length - 1;
    } else if (event.key === 'Escape') {
      event.preventDefault();
      this.focusedRowIndex.set(-1);
      this.hoveredData.set(null);
      this.dismissedAnnouncement.set('Inspeção do gráfico encerrada.');
      return;
    } else {
      return;
    }

    this.selectKeyboardRow(nextIndex);
  }

  private selectKeyboardRow(index: number): void {
    const rows = this.contourRows();
    const row = rows[index];
    if (!row) return;
    this.dismissedAnnouncement.set('');
    this.focusedRowIndex.set(index);
    this.hoveredData.set({
      beat: row.beat,
      pitchA: row.pitchA,
      pitchB: row.pitchB,
    });
    this.tooltipPos.set({ x: 16, y: 16 });
  }

  pitchToName(midi: number): string {
    return this.audio.pitchToName(midi);
  }

  private updatePlayhead(progressPercent: number): void {
    const el = this.chartContainer()?.nativeElement;
    if (!el) return;
    const playhead = d3.select(el).select<SVGLineElement>('.d3-playhead');
    const playheadGlow = d3.select(el).select<SVGLineElement>('.d3-playhead-glow');
    if (playhead.empty()) return;

    const width = el.clientWidth || 700;
    const margin = { left: 45, right: 30 };
    const innerWidth = width - margin.left - margin.right;
    const x = margin.left + (progressPercent / 100) * innerWidth;

    playhead.attr('x1', x).attr('x2', x).style('opacity', progressPercent > 0 && progressPercent < 100 ? 1 : 0);
    playheadGlow.attr('x1', x).attr('x2', x).style('opacity', progressPercent > 0 && progressPercent < 100 ? 0.6 : 0);
  }

  renderChart(): void {
    const container = this.chartContainer()?.nativeElement;
    if (!container) return;

    // Clear previous SVG
    d3.select(container).selectAll('*').remove();

    const width = container.clientWidth || 700;
    const height = container.clientHeight || 340;
    const margin = { top: 25, right: 35, bottom: 35, left: 50 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;

    const notesA = this.targetA().notes;
    const notesB = this.targetB().notes;

    if (!notesA.length && !notesB.length) return;

    // Maximum beat length
    const maxBeat = this.maxBeat();

    // Create SVG
    const svg = d3
      .select(container)
      .append('svg')
      .attr('width', width)
      .attr('height', height)
      .attr('viewBox', `0 0 ${width} ${height}`)
      .attr('role', 'img')
      .attr('aria-label', this.chartSummary())
      .attr('class', 'overflow-visible');

    svg.append('title').text(this.chartSummary());

    // Defs for gradients and glow filters
    const defs = svg.append('defs');

    // Amber gradient (Target A)
    const gradA = defs.append('linearGradient').attr('id', 'grad-a').attr('x1', '0').attr('y1', '0').attr('x2', '0').attr('y2', '1');
    gradA.append('stop').attr('offset', '0%').attr('stop-color', '#f59e0b').attr('stop-opacity', 0.4);
    gradA.append('stop').attr('offset', '100%').attr('stop-color', '#f59e0b').attr('stop-opacity', 0.0);

    // Rose gradient (Target B)
    const gradB = defs.append('linearGradient').attr('id', 'grad-b').attr('x1', '0').attr('y1', '0').attr('x2', '0').attr('y2', '1');
    gradB.append('stop').attr('offset', '0%').attr('stop-color', '#f43f5e').attr('stop-opacity', 0.35);
    gradB.append('stop').attr('offset', '100%').attr('stop-color', '#f43f5e').attr('stop-opacity', 0.0);

    // Scales
    const xScale = d3.scaleLinear().domain([0, maxBeat]).range([margin.left, margin.left + innerWidth]);

    const { minPitch, maxPitch } = this.pitchBounds();
    const yScale = d3.scaleLinear().domain([minPitch, maxPitch]).range([margin.top + innerHeight, margin.top]);

    // Curve factory
    const curveFactory = this.isStepped() ? d3.curveStepAfter : d3.curveMonotoneX;

    // Gridlines (Pitches / Horizontal) with adaptive tick density for wide pitch spans
    const pitchSpan = Math.max(1, maxPitch - minPitch);
    const pitchStep = pitchSpan <= 16 ? 1 : pitchSpan <= 32 ? 2 : pitchSpan <= 48 ? 4 : pitchSpan <= 72 ? 6 : 12;
    const pitches = d3.range(minPitch, maxPitch + 1, pitchStep);
    svg
      .append('g')
      .attr('class', 'grid-horizontal')
      .selectAll('line')
      .data(pitches)
      .join('line')
      .attr('x1', margin.left)
      .attr('x2', margin.left + innerWidth)
      .attr('y1', (d) => yScale(d))
      .attr('y2', (d) => yScale(d))
      .attr('stroke', (d) => (d % 12 === 0 ? 'rgba(148, 163, 184, 0.25)' : 'rgba(51, 65, 85, 0.4)'))
      .attr('stroke-width', (d) => (d % 12 === 0 ? 1.5 : 1))
      .attr('stroke-dasharray', (d) => (d % 12 === 0 ? 'none' : '2 3'));

    // Gridlines (Beats / Vertical)
    const beats = d3.range(0, Math.ceil(maxBeat) + 1);
    svg
      .append('g')
      .attr('class', 'grid-vertical')
      .selectAll('line')
      .data(beats)
      .join('line')
      .attr('x1', (d) => xScale(d))
      .attr('x2', (d) => xScale(d))
      .attr('y1', margin.top)
      .attr('y2', margin.top + innerHeight)
      .attr('stroke', (d) => (d % 4 === 0 ? 'rgba(148, 163, 184, 0.25)' : 'rgba(51, 65, 85, 0.3)'))
      .attr('stroke-dasharray', '2 3');

    // Y-Axis
    const yAxis = d3
      .axisLeft(yScale)
      .tickValues(pitches)
      .tickFormat((d) => this.pitchToName(d as number));

    const yAxisGroup = svg
      .append('g')
      .attr('transform', `translate(${margin.left}, 0)`)
      .call(yAxis)
      .attr('color', 'var(--arkhe-chart-tick-text, #94a3b8)')
      .attr('font-family', 'JetBrains Mono, monospace')
      .attr('font-size', '10px');
    yAxisGroup.select('.domain').attr('stroke', 'var(--arkhe-chart-axis-stroke, #71717a)');
    yAxisGroup.selectAll('.tick line').attr('stroke', 'var(--arkhe-chart-axis-stroke, #71717a)');

    // X-Axis
    const xAxis = d3
      .axisBottom(xScale)
      .ticks(Math.min(12, Math.ceil(maxBeat)))
      .tickFormat((d) => `Tempo ${d}`);

    const xAxisGroup = svg
      .append('g')
      .attr('transform', `translate(0, ${margin.top + innerHeight})`)
      .call(xAxis)
      .attr('color', 'var(--arkhe-chart-tick-text, #94a3b8)')
      .attr('font-family', 'JetBrains Mono, monospace')
      .attr('font-size', '10px');
    xAxisGroup.select('.domain').attr('stroke', 'var(--arkhe-chart-axis-stroke, #71717a)');
    xAxisGroup.selectAll('.tick line').attr('stroke', 'var(--arkhe-chart-axis-stroke, #71717a)');

    // Data points converter
    const dataPointsA = notesA.map((n) => ({ beat: n.onset, pitch: n.pitch, name: n.pitchName, dur: n.duration }));
    const dataPointsB = notesB.map((n) => ({ beat: n.onset, pitch: n.pitch, name: n.pitchName, dur: n.duration }));

    // Line and Area generators
    const lineGenA = d3
      .line<{ beat: number; pitch: number }>()
      .x((d) => xScale(d.beat))
      .y((d) => yScale(d.pitch))
      .curve(curveFactory);

    const areaGenA = d3
      .area<{ beat: number; pitch: number }>()
      .x((d) => xScale(d.beat))
      .y0(margin.top + innerHeight)
      .y1((d) => yScale(d.pitch))
      .curve(curveFactory);

    const lineGenB = d3
      .line<{ beat: number; pitch: number }>()
      .x((d) => xScale(d.beat))
      .y((d) => yScale(d.pitch))
      .curve(curveFactory);

    const areaGenB = d3
      .area<{ beat: number; pitch: number }>()
      .x((d) => xScale(d.beat))
      .y0(margin.top + innerHeight)
      .y1((d) => yScale(d.pitch))
      .curve(curveFactory);

    // Superimposed view: Area fills, lines, note markers, and pitch labels
    svg
      .append('path')
      .datum(dataPointsA)
      .attr('fill', 'url(#grad-a)')
      .attr('d', areaGenA);

    svg
      .append('path')
      .datum(dataPointsB)
      .attr('fill', 'url(#grad-b)')
      .attr('d', areaGenB);

    svg
      .append('path')
      .datum(dataPointsB)
      .attr('fill', 'none')
      .attr('stroke', '#f43f5e')
      .attr('stroke-width', 2.8)
      .attr('stroke-dasharray', '5 4')
      .attr('d', lineGenB);

    svg
      .append('path')
      .datum(dataPointsA)
      .attr('fill', 'none')
      .attr('stroke', '#f59e0b')
      .attr('stroke-width', 3)
      .attr('d', lineGenA);

    svg
      .append('g')
      .attr('data-series', 'target-a')
      .selectAll('circle')
      .data(dataPointsA)
      .join('circle')
      .attr('cx', (d) => xScale(d.beat))
      .attr('cy', (d) => yScale(d.pitch))
      .attr('r', 4.5)
      .attr('fill', '#f59e0b')
      .attr('stroke', '#1e293b')
      .attr('stroke-width', 1.5);

    svg
      .append('g')
      .attr('data-series', 'target-b')
      .selectAll('circle')
      .data(dataPointsB)
      .join('circle')
      .attr('cx', (d) => xScale(d.beat))
      .attr('cy', (d) => yScale(d.pitch))
      .attr('r', 3.5)
      .attr('fill', '#f43f5e')
      .attr('stroke', '#1e293b')
      .attr('stroke-width', 1.5);

    svg
      .append('g')
      .selectAll('text')
      .data(dataPointsA)
      .join('text')
      .attr('x', (d) => xScale(d.beat))
      .attr('y', (d) => yScale(d.pitch) - 8)
      .attr('text-anchor', 'middle')
      .attr('fill', 'rgba(254, 240, 138, 0.9)')
      .attr('font-size', '9px')
      .attr('font-family', 'JetBrains Mono, monospace')
      .attr('font-weight', 'bold')
      .text((d) => d.name);

    // Playhead glowing lines
    svg
      .append('line')
      .attr('class', 'd3-playhead-glow')
      .attr('x1', margin.left)
      .attr('x2', margin.left)
      .attr('y1', margin.top)
      .attr('y2', margin.top + innerHeight)
      .attr('stroke', '#38bdf8')
      .attr('stroke-width', 6)
      .style('opacity', 0)
      .attr('stroke-linecap', 'round');

    svg
      .append('line')
      .attr('class', 'd3-playhead')
      .attr('x1', margin.left)
      .attr('x2', margin.left)
      .attr('y1', margin.top)
      .attr('y2', margin.top + innerHeight)
      .attr('stroke', '#ffffff')
      .attr('stroke-width', 2)
      .style('opacity', 0);

    // Interactive Hover Overlay (Invisible rect)
    const overlay = svg
      .append('rect')
      .attr('x', margin.left)
      .attr('y', margin.top)
      .attr('width', innerWidth)
      .attr('height', innerHeight)
      .attr('fill', 'transparent')
      .attr('cursor', 'crosshair');

    overlay.on('mousemove', (event: MouseEvent) => {
      const [mx, my] = d3.pointer(event);
      const beat = xScale.invert(mx);

      // Find nearest notes
      const findNearest = (pts: typeof dataPointsA) => {
        let best = pts[0];
        let minDist = 999;
        for (const p of pts) {
          const d = Math.abs(p.beat - beat);
          if (d < minDist) {
            minDist = d;
            best = p;
          }
        }
        return minDist < 0.6 ? best : null;
      };

      const matchA = findNearest(dataPointsA);
      const matchB = findNearest(dataPointsB);

      this.hoveredData.set({
        beat: Math.max(0, beat),
        pitchA: matchA ? matchA.pitch : null,
        pitchB: matchB ? matchB.pitch : null,
      });

      this.tooltipPos.set({
        x: Math.min(mx + 15, width - 180),
        y: Math.max(my - 40, 20),
      });
    });

    overlay.on('mouseleave', () => {
      this.hoveredData.set(null);
    });
  }
}
