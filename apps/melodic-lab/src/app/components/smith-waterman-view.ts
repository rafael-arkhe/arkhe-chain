import { ChangeDetectionStrategy, Component, ElementRef, computed, inject, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { PipelineService } from '../services/pipeline.service';
import { MatrixCell } from '../models/pipeline.model';
import { AccessibleRangeSlider } from '../shared/accessible-form-controls';

interface GridCoords {
  r: number;
  c: number;
}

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
            <mat-icon class="text-amber-400 text-lg" aria-hidden="true" svgIcon="grid_on"></mat-icon>
            Matriz de Alinhamento por Programação Dinâmica Smith-Waterman
          </h2>
          <p class="text-xs text-slate-400">
            Alinhamento melódico local sobre vetores de intervalos relativos. Caminho de traceback destacado com estrela (★) e borda reforçada. Use as setas para navegar, Enter/Espaço para fixar e Esc para limpar.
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
        <div class="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-400">
          <span>Linhas: intervalos do Alvo A ({{ pipeline.similarityResult().intervalsALength }}) &bull; Colunas: intervalos do Alvo B ({{ pipeline.similarityResult().intervalsBLength }})</span>
          <span class="text-emerald-300 font-bold flex items-center gap-1.5">
            <span
              class="inline-flex items-center justify-center px-1 rounded bg-emerald-500/30 border-2 border-emerald-400 text-emerald-200 text-[10px] leading-tight"
              aria-hidden="true"
            >★</span>
            Caminho Ótimo de Traceback (Extensão: {{ pipeline.similarityResult().alignedLength }})
          </span>
        </div>

        <div class="bg-slate-950 rounded-xl border border-slate-800 p-3 overflow-x-auto custom-scrollbar select-none">
          <table
            role="grid"
            aria-label="Matriz de alinhamento Smith-Waterman"
            class="border-collapse text-[10px] font-mono min-w-full"
          >
            <thead>
              <tr role="row">
                <th scope="col" class="min-w-6 min-h-6 p-1.5 text-[color:var(--arkhe-dark-text-muted)] bg-slate-950 sticky left-0 z-10 border-b border-r border-slate-800">i &#92; j</th>
                <th scope="col" class="min-w-6 min-h-6 p-1.5 text-[color:var(--arkhe-dark-text-muted)] bg-slate-950 border-b border-slate-800">0</th>
                @for (valB of pipeline.similarityResult().intervalsB; track $index) {
                  <th scope="col" class="min-w-6 min-h-6 p-1.5 text-rose-300 bg-slate-900/60 border-b border-slate-800 text-center font-bold" title="Intervalo B {{ $index }}">
                    {{ valB > 0 ? '+' : '' }}{{ valB }}
                  </th>
                }
              </tr>
            </thead>
            <tbody>
              @for (row of pipeline.similarityResult().matrix; track $index; let r = $index) {
                <tr role="row">
                  <!-- Row header with Interval A value -->
                  <th
                    scope="row"
                    [class]="r > 0
                      ? 'p-1.5 text-center sticky left-0 z-10 bg-slate-950 border-r border-slate-800 font-bold text-amber-300'
                      : 'p-1.5 text-center sticky left-0 z-10 bg-slate-950 border-r border-slate-800 font-bold text-[color:var(--arkhe-dark-text-muted)]'"
                  >
                    @if (r === 0) {
                      0
                    } @else {
                      {{ pipeline.similarityResult().intervalsA[r - 1] > 0 ? '+' : '' }}{{ pipeline.similarityResult().intervalsA[r - 1] }}
                    }
                  </th>

                  <!-- Cells -->
                  @for (cell of row; track $index; let c = $index) {
                    <td
                      role="gridcell"
                      [attr.tabindex]="isActiveCell(r, c) ? 0 : -1"
                      [attr.data-row]="r"
                      [attr.data-col]="c"
                      [attr.aria-selected]="isPinnedCell(r, c) ? 'true' : 'false'"
                      [attr.aria-label]="getCellAriaLabel(r, c, cell)"
                      (focus)="onFocusCell(r, c)"
                      (blur)="onBlurCell(r, c)"
                      (click)="onTogglePinCell(r, c)"
                      (mouseenter)="onHoverCell(r, c)"
                      (mouseleave)="onLeaveCell()"
                      (keydown)="onCellKeydown($event, r, c)"
                      [class]="getCellClass(cell, isPinnedCell(r, c))"
                    >
                      @if (cell.inTrace) {
                        <span class="inline-flex items-center justify-center gap-0.5">
                          <span>{{ cell.score }}</span>
                          <span aria-hidden="true" class="text-[9px] leading-none">★</span>
                          <span class="sr-only"> (caminho ótimo de traceback)</span>
                        </span>
                      } @else {
                        {{ cell.score }}
                      }
                    </td>
                  }
                </tr>
              }
            </tbody>
          </table>
        </div>
      </div>

      <!-- Polite live region for keyboard / screen-reader cell announcements -->
      <div class="sr-only" aria-live="polite" aria-atomic="true" data-testid="sw-live-region">
        {{ liveAnnouncement() }}
      </div>

      <!-- Cell Inspector Details (keyboard focus, activation, or pointer hover) -->
      @if (inspectedCell(); as info) {
        <div
          data-testid="sw-cell-inspector"
          class="p-3 rounded-xl bg-slate-950 border border-emerald-500/30 text-xs font-mono text-slate-300 flex flex-wrap items-center justify-between gap-2 animate-fadeIn"
        >
          <div class="flex flex-wrap items-center gap-2">
            <span class="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-bold">
              Célula [{{ info.r }}, {{ info.c }}]
            </span>
            @if (info.pinned) {
              <span class="px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-200 font-bold border border-cyan-400/40">
                Fixada
              </span>
            }
            <span>Pontuação: <strong class="text-white">{{ info.cell.score }}</strong></span>
            <span>Direção: <strong class="text-amber-400 uppercase">{{ info.cell.dir }}</strong></span>
            <span>Extensão alinhada até aqui: <strong class="text-slate-200">{{ info.cell.len }}</strong></span>
          </div>

          <div class="text-[11px] text-slate-400">
            @if (info.cell.inTrace) {
              <span class="text-emerald-300 font-bold flex items-center gap-1">
                <mat-icon class="text-xs" aria-hidden="true" svgIcon="star"></mat-icon>
                No Alinhamento Ótimo de Traceback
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
  private readonly hostEl = inject<ElementRef<HTMLElement>>(ElementRef);
  readonly pipeline = inject(PipelineService);

  readonly activeCell = signal<GridCoords>({ r: 0, c: 0 });
  readonly hoveredCoords = signal<GridCoords | null>(null);
  readonly focusedCoords = signal<GridCoords | null>(null);
  readonly pinnedCoords = signal<GridCoords | null>(null);

  readonly clampedActiveCell = computed<GridCoords>(() => {
    const matrix = this.pipeline.similarityResult().matrix;
    const maxR = Math.max(0, matrix.length - 1);
    const maxC = Math.max(0, (matrix[0]?.length ?? 1) - 1);
    const current = this.activeCell();
    return {
      r: Math.min(Math.max(0, current.r), maxR),
      c: Math.min(Math.max(0, current.c), maxC),
    };
  });

  readonly inspectedCell = computed<{ r: number; c: number; cell: MatrixCell; pinned: boolean } | null>(() => {
    const coords = this.hoveredCoords() ?? this.focusedCoords() ?? this.pinnedCoords();
    if (!coords) {
      return null;
    }
    const matrix = this.pipeline.similarityResult().matrix;
    const cell = matrix[coords.r]?.[coords.c];
    if (!cell) {
      return null;
    }
    const pinned = this.isPinnedCell(coords.r, coords.c);
    return { r: coords.r, c: coords.c, cell, pinned };
  });

  readonly liveAnnouncement = computed<string>(() => {
    const info = this.inspectedCell();
    if (!info) {
      return '';
    }
    const base = this.getCellAriaLabel(info.r, info.c, info.cell);
    return info.pinned ? `${base}, seleção fixada` : base;
  });

  isActiveCell(r: number, c: number): boolean {
    const active = this.clampedActiveCell();
    return active.r === r && active.c === c;
  }

  isPinnedCell(r: number, c: number): boolean {
    const pinned = this.pinnedCoords();
    return pinned !== null && pinned.r === r && pinned.c === c;
  }

  getDirectionLabel(dir: MatrixCell['dir']): string {
    switch (dir) {
      case 'diag':
        return 'diagonal';
      case 'up':
        return 'acima';
      case 'left':
        return 'esquerda';
      default:
        return 'nenhuma';
    }
  }

  getCellAriaLabel(r: number, c: number, cell: MatrixCell): string {
    const traceLabel = cell.inTrace ? ', no caminho ótimo de traceback' : ', célula não ótima';
    return `Célula linha ${r}, coluna ${c}, pontuação ${cell.score}, direção ${this.getDirectionLabel(cell.dir)}, extensão alinhada ${cell.len}${traceLabel}`;
  }

  getCellClass(cell: MatrixCell, isPinned: boolean): string {
    const base =
      'min-w-6 min-h-6 w-6 h-6 p-1.5 text-center transition-all cursor-pointer font-mono focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[color:var(--arkhe-dark-focus-ring,#22d3ee)]';
    const pinnedClass = isPinned ? ' ring-2 ring-cyan-400' : '';

    if (cell.inTrace) {
      return `${base} bg-emerald-500/30 text-emerald-200 font-extrabold border-2 border-emerald-400 shadow-sm shadow-emerald-500/40${pinnedClass}`;
    }
    if (cell.score === 0) {
      return `${base} text-[color:var(--arkhe-dark-text-muted)] bg-slate-950 border border-slate-900/60${pinnedClass}`;
    }
    if (cell.score > 15) {
      return `${base} bg-amber-500/25 text-amber-200 font-bold border border-slate-900/60${pinnedClass}`;
    }
    if (cell.score > 8) {
      return `${base} bg-amber-500/15 text-amber-300 border border-slate-900/60${pinnedClass}`;
    }
    return `${base} bg-slate-900/60 text-slate-300 border border-slate-900/60${pinnedClass}`;
  }

  onHoverCell(r: number, c: number): void {
    this.hoveredCoords.set({ r, c });
  }

  onLeaveCell(): void {
    this.hoveredCoords.set(null);
  }

  onFocusCell(r: number, c: number): void {
    this.activeCell.set({ r, c });
    this.focusedCoords.set({ r, c });
  }

  onBlurCell(r: number, c: number): void {
    const current = this.focusedCoords();
    if (current && current.r === r && current.c === c) {
      this.focusedCoords.set(null);
    }
  }

  onTogglePinCell(r: number, c: number): void {
    this.activeCell.set({ r, c });
    if (this.isPinnedCell(r, c)) {
      this.pinnedCoords.set(null);
    } else {
      this.pinnedCoords.set({ r, c });
    }
  }

  clearSelection(): void {
    this.pinnedCoords.set(null);
    this.focusedCoords.set(null);
    this.hoveredCoords.set(null);
  }

  onCellKeydown(event: KeyboardEvent, r: number, c: number): void {
    const matrix = this.pipeline.similarityResult().matrix;
    const rows = matrix.length;
    const cols = matrix[0]?.length ?? 0;
    if (rows === 0 || cols === 0) {
      return;
    }

    switch (event.key) {
      case 'ArrowUp':
        event.preventDefault();
        this.moveFocus(Math.max(0, r - 1), c);
        break;
      case 'ArrowDown':
        event.preventDefault();
        this.moveFocus(Math.min(rows - 1, r + 1), c);
        break;
      case 'ArrowLeft':
        event.preventDefault();
        this.moveFocus(r, Math.max(0, c - 1));
        break;
      case 'ArrowRight':
        event.preventDefault();
        this.moveFocus(r, Math.min(cols - 1, c + 1));
        break;
      case 'Home':
        event.preventDefault();
        this.moveFocus(event.ctrlKey ? 0 : r, 0);
        break;
      case 'End':
        event.preventDefault();
        this.moveFocus(event.ctrlKey ? rows - 1 : r, cols - 1);
        break;
      case 'Enter':
      case ' ':
        event.preventDefault();
        this.onTogglePinCell(r, c);
        break;
      case 'Escape':
        event.preventDefault();
        this.clearSelection();
        break;
    }
  }

  private moveFocus(r: number, c: number): void {
    this.activeCell.set({ r, c });
    this.focusedCoords.set({ r, c });
    const cellEl = this.hostEl.nativeElement.querySelector<HTMLElement>(
      `td[data-row="${r}"][data-col="${c}"]`,
    );
    cellEl?.focus();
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
