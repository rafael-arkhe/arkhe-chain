import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { PipelineService } from '../services/pipeline.service';
import { MatrixCell } from '../models/pipeline.model';
import { AccessibleRangeSlider } from '../shared/accessible-form-controls';

@Component({
  selector: 'app-smith-waterman-view',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, AccessibleRangeSlider],
  template: `
    <div class="rounded-2xl border border-slate-800 bg-slate-900/40 p-5 space-y-5">
      <!-- Section Header -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div>
          <h2 class="text-base font-bold text-white flex items-center gap-2">
            <mat-icon class="text-amber-400 text-lg" svgIcon="grid_on"></mat-icon>
            Matriz de Alinhamento por Programação Dinâmica Smith-Waterman
          </h2>
          <p class="text-xs text-slate-400">
            Alinhamento melódico local sobre vetores de intervalos relativos. Caminho de traceback destacado em esmeralda.
          </p>
        </div>

        <!-- Formula Callout -->
        <div class="px-3 py-1.5 rounded-xl bg-slate-950/80 border border-slate-800 text-[11px] font-mono text-slate-300 flex items-center gap-2">
          <span class="text-amber-400 font-bold">NORMALIZAÇÃO:</span>
          <span>max(H) / (match &times; min(m, n))</span>
          <span class="text-emerald-400 font-bold">= {{ (pipeline.similarityResult().normalizedScore * 100).toFixed(1) }}%</span>
        </div>
      </div>

      <!-- Parameter Sliders -->
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono bg-slate-950/60 p-3.5 rounded-xl border border-slate-800">
        <!-- Tolerance -->
        <app-accessible-range-slider
          controlId="sw-tolerance-slider"
          label="TOLERÂNCIA:"
          [min]="0"
          [max]="3"
          [step]="1"
          [value]="pipeline.tolerance()"
          [valueDisplay]="'±' + pipeline.tolerance() + ' semitom'"
          valueClass="text-amber-300 font-bold"
          accentClass="accent-amber-500"
          (valueChange)="onTolChange($event)"
        />

        <!-- Match Score -->
        <app-accessible-range-slider
          controlId="sw-match-slider"
          label="PONTUAÇÃO DE MATCH:"
          [min]="1"
          [max]="5"
          [step]="1"
          [value]="pipeline.matchScore()"
          [valueDisplay]="'+' + pipeline.matchScore()"
          valueClass="text-emerald-300 font-bold"
          accentClass="accent-emerald-500"
          (valueChange)="onMatchChange($event)"
        />

        <!-- Mismatch Score -->
        <app-accessible-range-slider
          controlId="sw-mismatch-slider"
          label="DIVERGÊNCIA:"
          [min]="-4"
          [max]="0"
          [step]="1"
          [value]="pipeline.mismatchScore()"
          [valueDisplay]="'' + pipeline.mismatchScore()"
          valueClass="text-rose-300 font-bold"
          accentClass="accent-rose-500"
          (valueChange)="onMismatchChange($event)"
        />

        <!-- Gap Score -->
        <app-accessible-range-slider
          controlId="sw-gap-slider"
          label="PENALIDADE DE GAP:"
          [min]="-4"
          [max]="0"
          [step]="1"
          [value]="pipeline.gapScore()"
          [valueDisplay]="'' + pipeline.gapScore()"
          valueClass="text-purple-300 font-bold"
          accentClass="accent-purple-500"
          (valueChange)="onGapChange($event)"
        />
      </div>

      <!-- Matrix Interactive Heatmap Grid -->
      <div class="space-y-2">
        <div class="flex items-center justify-between text-xs font-mono text-slate-400">
          <span>Linhas: intervalos do Alvo A ({{ pipeline.similarityResult().intervalsALength }}) &bull; Colunas: intervalos do Alvo B ({{ pipeline.similarityResult().intervalsBLength }})</span>
          <span class="text-emerald-400 font-bold flex items-center gap-1">
            <span class="w-2.5 h-2.5 rounded bg-emerald-500 inline-block" aria-hidden="true"></span>
            <span aria-hidden="true">★</span>
            Caminho Ótimo de Traceback (Extensão: {{ pipeline.similarityResult().alignedLength }})
          </span>
        </div>

        <div class="bg-slate-950 rounded-xl border border-slate-800 p-3 overflow-x-auto custom-scrollbar select-none">
          <table class="border-collapse text-[10px] font-mono min-w-full">
            <thead>
              <tr>
                <th class="p-1.5 text-slate-400 bg-slate-950 sticky left-0 z-10 border-b border-r border-slate-800">i &#92; j</th>
                <th class="p-1.5 text-slate-400 bg-slate-950 border-b border-slate-800">0</th>
                @for (valB of pipeline.similarityResult().intervalsB; track $index) {
                  <th class="p-1.5 text-rose-300 bg-slate-900/60 border-b border-slate-800 text-center font-bold" title="Intervalo B {{ $index }}">
                    {{ valB > 0 ? '+' : '' }}{{ valB }}
                  </th>
                }
              </tr>
            </thead>
            <tbody>
              @for (row of pipeline.similarityResult().matrix; track $index; let r = $index) {
                <tr>
                  <!-- Row header with Interval A value -->
                  <th class="p-1.5 text-center sticky left-0 z-10 bg-slate-950 border-r border-slate-800 font-bold" [class.text-amber-300]="r > 0" [class.text-slate-400]="r === 0">
                    @if (r === 0) {
                      0
                    } @else {
                      {{ pipeline.similarityResult().intervalsA[r - 1] > 0 ? '+' : '' }}{{ pipeline.similarityResult().intervalsA[r - 1] }}
                    }
                  </th>

                  <!-- Cells -->
                  @for (cell of row; track $index; let c = $index) {
                    <td class="p-0 border border-slate-900/60">
                      <button
                        type="button"
                        (focus)="onHoverCell(r, c, cell)"
                        (click)="onHoverCell(r, c, cell)"
                        (mouseenter)="onHoverCell(r, c, cell)"
                        (mouseleave)="onLeaveCell($event)"
                        [attr.aria-label]="getCellAriaLabel(r, c, cell)"
                        class="w-full h-full p-1.5 text-center transition-all cursor-pointer font-mono focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-amber-400"
                        [class]="getCellClass(cell)"
                      >
                        <span>{{ cell.score }}</span>
                        @if (cell.inTrace) {
                          <span aria-hidden="true" class="ml-0.5 text-[9px]">★</span>
                        }
                      </button>
                    </td>
                  }
                </tr>
              }
            </tbody>
          </table>
        </div>
      </div>

      <!-- Hover Cell Inspector Details -->
      @if (hoveredCell()) {
        <div class="p-3 rounded-xl bg-slate-950 border border-emerald-500/30 text-xs font-mono text-slate-300 flex flex-wrap items-center justify-between gap-2 animate-fadeIn">
          <div class="flex items-center space-x-2">
            <span class="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-bold">
              Célula [{{ hoveredCell()!.r }}, {{ hoveredCell()!.c }}]
            </span>
            <span>Pontuação: <strong class="text-white">{{ hoveredCell()!.cell.score }}</strong></span>
            <span>Direção: <strong class="text-amber-400 uppercase">{{ hoveredCell()!.cell.dir }}</strong></span>
            <span>Extensão alinhada até aqui: <strong class="text-slate-200">{{ hoveredCell()!.cell.len }}</strong></span>
          </div>

          <div class="text-[11px] text-slate-400">
            @if (hoveredCell()!.cell.inTrace) {
              <span class="text-emerald-400 font-bold flex items-center gap-1">
                <mat-icon class="text-xs" svgIcon="star"></mat-icon> No Alinhamento Ótimo de Traceback
              </span>
            } @else {
              <span>Célula não ótima</span>
            }
          </div>
        </div>
      }
    </div>
  `,
})
export class SmithWatermanView {
  readonly pipeline = inject(PipelineService);
  readonly hoveredCell = signal<{ r: number; c: number; cell: MatrixCell } | null>(null);

  getCellClass(cell: MatrixCell): string {
    if (cell.inTrace) {
      return 'bg-emerald-500/30 text-emerald-200 font-extrabold border-2 border-emerald-400 ring-1 ring-emerald-400 shadow-sm shadow-emerald-500/40';
    }
    if (cell.score === 0) {
      return 'text-slate-400 bg-slate-950';
    }
    if (cell.score > 15) {
      return 'bg-amber-500/25 text-amber-200 font-bold';
    }
    if (cell.score > 8) {
      return 'bg-amber-500/15 text-amber-300';
    }
    return 'bg-slate-900/60 text-slate-400';
  }

  getCellAriaLabel(r: number, c: number, cell: MatrixCell): string {
    const traceStatus = cell.inTrace
      ? 'no caminho ótimo de traceback'
      : 'fora do caminho ótimo de traceback';
    return `Célula linha ${r}, coluna ${c}: pontuação ${cell.score}, direção ${cell.dir}, ${traceStatus}`;
  }

  onHoverCell(r: number, c: number, cell: MatrixCell): void {
    this.hoveredCell.set({ r, c, cell });
  }

  onLeaveCell(event?: MouseEvent): void {
    if (event?.currentTarget && document.activeElement === event.currentTarget) {
      return;
    }
    this.hoveredCell.set(null);
  }

  onTolChange(val: number): void {
    this.pipeline.tolerance.set(val);
  }

  onMatchChange(val: number): void {
    this.pipeline.matchScore.set(val);
  }

  onMismatchChange(val: number): void {
    this.pipeline.mismatchScore.set(val);
  }

  onGapChange(val: number): void {
    this.pipeline.gapScore.set(val);
  }
}
