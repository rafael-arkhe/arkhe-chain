import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { PipelineService } from '../services/pipeline.service';
import {
  AccessibleRangeSlider,
  AccessibleSelect,
  AccessibleSelectOption,
} from '../shared/accessible-form-controls';

interface CalibrationScatterPoint {
  score: number;
  label: string;
  name?: string;
}

@Component({
  selector: 'app-calibration-view',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, AccessibleRangeSlider, AccessibleSelect],
  template: `
    <div class="rounded-2xl border border-slate-800 bg-slate-900/40 p-5 space-y-5">
      <!-- Section Header -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div>
          <h2 class="text-base font-bold text-white flex items-center gap-2">
            <mat-icon class="text-teal-400 text-lg" aria-hidden="true" svgIcon="science"></mat-icon>
            Bancada de Calibração Conformal (<code class="text-teal-300 font-mono text-sm">calibrate_threshold</code>)
          </h2>
          <p class="text-xs text-slate-400">
            Garantia de falsos positivos em amostra finita via distribuição nula empírica de negativos (quantis conformais).
          </p>
        </div>

        <div class="flex items-center space-x-2 text-xs font-mono" role="status" aria-live="polite">
          <span class="px-2.5 py-1 rounded-lg border" [class]="cal().calibration_valid ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30' : 'bg-rose-500/10 text-rose-300 border-rose-500/30'">
            {{ cal().calibration_valid ? 'CALIBRAÇÃO VÁLIDA (ALFA GARANTIDO)' : 'NÃO CALIBRADO' }}
          </span>
        </div>
      </div>

      <!-- Conformal Prediction Theory Explanation -->
      <div class="p-4 rounded-xl bg-slate-950/70 border border-slate-800 text-xs text-slate-300 space-y-2">
        <div class="flex items-center space-x-2 font-bold text-white">
          <mat-icon class="text-teal-400 text-base" aria-hidden="true" svgIcon="balance"></mat-icon>
          <span>Método Conformal de Negativos e Distribuição Nula Empírica</span>
        </div>
        <p class="leading-relaxed text-slate-400">
          Na perícia de direitos autorais, escolher um limiar arbitrário de similaridade (como 0,50) é juridicamente indefensável. O pipeline Arkhe utiliza <strong class="text-slate-200">predição conformal sobre pares negativos</strong>: pares não relacionados definem a distribuição nula. O limiar é definido na estatística de ordem <code class="text-amber-300 font-mono">k = ceil((n_cal + 1)(1 - &alpha;))</code>. Sob permutabilidade, isso fornece uma garantia matemática livre de distribuição de que a taxa de falsos positivos não excederá <strong class="text-teal-300">&alpha; ({{ (pipeline.alpha() * 100).toFixed(0) }}%)</strong>.
        </p>
      </div>

      <!-- Controls for Alpha and Calibration Fraction -->
      <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono bg-slate-950/60 p-3.5 rounded-xl border border-slate-800">
        <!-- Target Alpha -->
        <app-accessible-range-slider
          controlId="calibration-alpha-slider"
          label="α ALVO (FPR MÁX.):"
          [min]="0.01"
          [max]="0.15"
          [step]="0.01"
          [value]="pipeline.alpha()"
          [valueDisplay]="(pipeline.alpha() * 100).toFixed(1) + '%'"
          valueClass="text-teal-300 font-bold"
          accentClass="accent-teal-500"
          (valueChange)="onAlphaChange($event)"
        />

        <!-- Calibration Fraction -->
        <app-accessible-range-slider
          controlId="calibration-fraction-slider"
          label="FRAÇÃO DE CALIBRAÇÃO:"
          [min]="0.2"
          [max]="0.8"
          [step]="0.05"
          [value]="pipeline.calibrationFraction()"
          [valueDisplay]="(pipeline.calibrationFraction() * 100).toFixed(0) + '%'"
          valueClass="text-amber-300 font-bold"
          accentClass="accent-amber-500"
          (valueChange)="onFractionChange($event)"
        />

        <!-- Random Seed -->
        <div class="space-y-1">
          <div class="flex justify-between text-slate-400">
            <span>SEMENTE DE EMBARALHAMENTO:</span>
            <span class="text-sky-300 font-bold">{{ pipeline.randomSeed() }}</span>
          </div>
          <button
            type="button"
            (click)="shuffleSeed()"
            class="w-full py-1.5 rounded-lg border melodic-control-border bg-slate-900 hover:bg-slate-800 text-slate-300 text-xs font-mono flex items-center justify-center gap-1.5 transition"
          >
            <mat-icon class="text-sm text-sky-400" aria-hidden="true" svgIcon="shuffle"></mat-icon>
            <span>Reembaralhar Negativos</span>
          </button>
        </div>
      </div>

      <!-- Forensic Confusion Matrix & Metrics -->
      <div class="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-3 text-xs font-mono">
        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800">
          <span class="text-[color:var(--arkhe-dark-text-muted)] block text-[10px]">&tau; CALIBRADO</span>
          <span class="text-base font-bold text-teal-400">{{ (cal().threshold * 100).toFixed(1) }}%</span>
          <span class="text-[10px] text-slate-400">Limiar de Decisão</span>
        </div>

        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800">
          <span class="text-[color:var(--arkhe-dark-text-muted)] block text-[10px]">FPR EMPÍRICO</span>
          <span class="text-base font-bold text-emerald-400">{{ (cal().fpr * 100).toFixed(1) }}%</span>
          <span class="text-[10px] text-slate-400">&le; {{ (cal().alpha * 100).toFixed(0) }}% limitado</span>
        </div>

        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800">
          <span class="text-[color:var(--arkhe-dark-text-muted)] block text-[10px]">REVOCAÇÃO (TPR)</span>
          <span class="text-base font-bold text-sky-400">{{ (cal().recall * 100).toFixed(1) }}%</span>
          <span class="text-[10px] text-slate-400">{{ cal().tp }} / {{ cal().n_positives }} detectados</span>
        </div>

        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800">
          <span class="text-[color:var(--arkhe-dark-text-muted)] block text-[10px]">PRECISÃO</span>
          <span class="text-base font-bold text-amber-400">{{ (cal().precision * 100).toFixed(1) }}%</span>
          <span class="text-[10px] text-slate-400">Preditivo Positivo</span>
        </div>

        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800">
          <span class="text-[color:var(--arkhe-dark-text-muted)] block text-[10px]">ESCORE F1</span>
          <span class="text-base font-bold text-white">{{ (cal().f1 * 100).toFixed(1) }}%</span>
          <span class="text-[10px] text-slate-400">Média Harmônica</span>
        </div>

        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800">
          <span class="text-[color:var(--arkhe-dark-text-muted)] block text-[10px]">PARES DE BENCHMARK</span>
          <span class="text-base font-bold text-slate-200">{{ cal().n_positives + cal().n_negatives }}</span>
          <span class="text-[10px] text-slate-400">{{ cal().n_positives }} Pos &bull; {{ cal().n_negatives }} Neg</span>
        </div>
      </div>

      <!-- Null Distribution Visual Spectrum -->
      <div class="space-y-2 pt-2">
        <div class="flex justify-between items-center text-xs font-mono text-slate-400">
          <span>Distribuição de Similaridade: Negativos Nulos vs. Precedentes de Benchmark</span>
          <span class="text-teal-400 font-bold" role="status" aria-live="polite">Limiar &tau; = {{ (cal().threshold * 100).toFixed(1) }}%</span>
        </div>

        <div class="relative bg-slate-950 rounded-xl border border-slate-800 p-4 min-h-24 flex items-center select-none">
          <!-- Background Zones -->
          <div class="absolute inset-y-0 left-0 rounded-l-xl bg-slate-900/40" [style.width.%]="cal().threshold * 100"></div>
          <div class="absolute inset-y-0 right-0 rounded-r-xl bg-rose-950/20" [style.left.%]="cal().threshold * 100"></div>

          <!-- Threshold Line -->
          <div class="absolute inset-y-0 w-0.5 bg-teal-400 z-10 shadow-lg shadow-teal-500" [style.left.%]="cal().threshold * 100">
            <span class="absolute -top-1 -translate-x-1/2 px-1.5 py-0.5 rounded bg-[var(--arkhe-badge-accent-bg,#0f766e)] text-[color:var(--arkhe-badge-accent-fg,#ffffff)] text-xs font-mono font-bold whitespace-nowrap">
              &tau; {{ (cal().threshold * 100).toFixed(0) }}%
            </span>
          </div>

          <!-- Active Case Score Pin -->
          <div
            class="absolute top-2 -translate-x-1/2 z-20 flex flex-col items-center"
            [style.left.%]="pipeline.similarityResult().normalizedScore * 100"
          >
            <span class="px-2 py-0.5 rounded-full bg-emerald-500 text-slate-950 font-mono text-[10px] font-extrabold shadow-lg shadow-emerald-500/50 flex items-center gap-1">
              <mat-icon class="text-xs" aria-hidden="true" svgIcon="flag"></mat-icon> Caso Ativo: {{ (pipeline.similarityResult().normalizedScore * 100).toFixed(1) }}%
            </span>
            <div class="w-1 h-12 bg-emerald-400"></div>
          </div>

          <!-- Scatter points of benchmark scores -->
          @for (item of cal().val_scores; track $index) {
            <button
              type="button"
              class="absolute p-0 rounded-full transition-transform hover:scale-150 focus-visible:scale-150 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)]"
              [class]="item.label === 'positive' ? 'w-3 h-3 bg-rose-400 border border-rose-200 z-10 bottom-4' : 'w-2.5 h-2.5 bg-slate-500 border border-slate-300 bottom-3'"
              [class.ring-2]="selectedPoint() === item"
              [class.ring-cyan-400]="selectedPoint() === item"
              [style.left.%]="item.score * 100"
              [attr.aria-label]="getScatterPointLabel(item)"
              [attr.aria-pressed]="selectedPoint() === item ? 'true' : 'false'"
              [title]="getScatterPointLabel(item)"
              (focus)="selectScatterPoint(item)"
              (click)="selectScatterPoint(item)"
            ></button>
          }
        </div>

        <!-- Companion Equivalent Benchmark Selector (WCAG 2.2 SC 2.5.8) -->
        <div class="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-2">
          <app-accessible-select
            class="flex-1 min-w-0"
            controlId="calibration-benchmark-select"
            label="Selecionar ponto de benchmark"
            wrapperClass="flex flex-col sm:flex-row sm:items-center gap-2 [&>div]:flex-1 [&>div]:min-w-0"
            labelClass="text-xs font-mono text-slate-300 whitespace-nowrap shrink-0"
            selectClass="w-full min-h-8 font-mono"
            [value]="selectedPointValue()"
            [options]="benchmarkSelectOptions()"
            (valueChange)="onSelectBenchmarkPoint($event)"
          />
          <div class="flex items-center gap-1.5 self-end sm:self-auto shrink-0">
            <button
              type="button"
              data-testid="calibration-prev-point"
              aria-label="Ponto de benchmark anterior"
              title="Ponto anterior"
              [disabled]="sortedValScores().length === 0"
              (click)="selectPreviousPoint()"
              class="min-h-8 min-w-8 h-8 w-8 inline-flex items-center justify-center rounded-lg border melodic-control-border bg-slate-900 hover:bg-slate-800 text-slate-300 hover:text-white disabled:bg-slate-950 disabled:text-slate-400 disabled:border-slate-600 disabled:cursor-not-allowed transition cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)]"
            >
              <mat-icon class="text-base" aria-hidden="true" svgIcon="chevron_left"></mat-icon>
            </button>
            <button
              type="button"
              data-testid="calibration-next-point"
              aria-label="Próximo ponto de benchmark"
              title="Próximo ponto"
              [disabled]="sortedValScores().length === 0"
              (click)="selectNextPoint()"
              class="min-h-8 min-w-8 h-8 w-8 inline-flex items-center justify-center rounded-lg border melodic-control-border bg-slate-900 hover:bg-slate-800 text-slate-300 hover:text-white disabled:bg-slate-950 disabled:text-slate-400 disabled:border-slate-600 disabled:cursor-not-allowed transition cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)]"
            >
              <mat-icon class="text-base" aria-hidden="true" svgIcon="chevron_right"></mat-icon>
            </button>
          </div>
        </div>

        @if (selectedPoint(); as point) {
          <div
            role="status"
            aria-live="polite"
            data-testid="calibration-selected-point"
            class="px-3 py-1.5 rounded-lg bg-slate-950 border border-teal-500/40 text-xs font-mono text-slate-200 flex flex-wrap items-center justify-between gap-2"
          >
            <span>
              Ponto selecionado: <strong class="text-white">{{ point.name || (point.label === 'positive' ? 'Precedente Positivo' : 'Negativo Nulo') }}</strong>
            </span>
            <span [class]="point.label === 'positive' ? 'text-rose-300 font-bold' : 'text-slate-300 font-bold'">
              {{ point.label === 'positive' ? 'Positivo' : 'Negativo' }} &bull; {{ (point.score * 100).toFixed(1) }}%
            </span>
          </div>
        }

        <div class="flex justify-between items-center text-[10px] font-mono text-[color:var(--arkhe-dark-text-muted)]">
          <span>0,0% (Obras Nulas Não Relacionadas)</span>
          <span class="text-teal-400 font-bold">&larr; Faixa Sem Infração | Domínio de Infração &rarr;</span>
          <span>100,0% (Motivo Idêntico)</span>
        </div>
      </div>
    </div>
  `,
})
export class CalibrationView {
  readonly pipeline = inject(PipelineService);
  readonly selectedPoint = signal<CalibrationScatterPoint | null>(null);

  readonly sortedValScores = computed<CalibrationScatterPoint[]>(() =>
    [...this.pipeline.calibrationResult().val_scores].sort((a, b) => a.score - b.score)
  );

  readonly selectedPointIndex = computed<number>(() => {
    const point = this.selectedPoint();
    if (!point) {
      return -1;
    }
    return this.sortedValScores().indexOf(point);
  });

  readonly selectedPointValue = computed<string>(() => {
    const idx = this.selectedPointIndex();
    return idx >= 0 ? String(idx) : '';
  });

  readonly benchmarkSelectOptions = computed<AccessibleSelectOption[]>(() => [
    { value: '', label: 'Selecione um ponto de benchmark...' },
    ...this.sortedValScores().map((item, idx) => ({
      value: String(idx),
      label: this.formatBenchmarkOptionLabel(item),
    })),
  ]);

  cal() {
    return this.pipeline.calibrationResult();
  }

  formatBenchmarkOptionLabel(item: CalibrationScatterPoint): string {
    const classLabel = item.label === 'positive' ? 'Positivo' : 'Negativo';
    const name = item.name || (item.label === 'positive' ? 'Precedente Positivo' : 'Negativo Nulo');
    return `${name} – ${classLabel} · ${(item.score * 100).toFixed(1)}%`;
  }

  getScatterPointLabel(item: CalibrationScatterPoint): string {
    const classLabel = item.label === 'positive' ? 'precedente positivo' : 'negativo nulo';
    const name = item.name || (item.label === 'positive' ? 'Precedente positivo' : 'Negativo nulo');
    return `${name} (${classLabel}): ${(item.score * 100).toFixed(1)}%`;
  }

  selectScatterPoint(item: CalibrationScatterPoint): void {
    this.selectedPoint.set(item);
  }

  onSelectBenchmarkPoint(rawValue: string): void {
    if (rawValue === '') {
      this.selectedPoint.set(null);
      return;
    }
    const idx = Number(rawValue);
    const points = this.sortedValScores();
    if (Number.isInteger(idx) && idx >= 0 && idx < points.length) {
      this.selectedPoint.set(points[idx]);
    }
  }

  selectPreviousPoint(): void {
    const points = this.sortedValScores();
    if (points.length === 0) {
      return;
    }
    const currentIdx = this.selectedPointIndex();
    const nextIdx = currentIdx <= 0 ? points.length - 1 : currentIdx - 1;
    this.selectedPoint.set(points[nextIdx]);
  }

  selectNextPoint(): void {
    const points = this.sortedValScores();
    if (points.length === 0) {
      return;
    }
    const currentIdx = this.selectedPointIndex();
    const nextIdx = currentIdx < 0 || currentIdx >= points.length - 1 ? 0 : currentIdx + 1;
    this.selectedPoint.set(points[nextIdx]);
  }

  onAlphaChange(val: number): void {
    this.selectedPoint.set(null);
    this.pipeline.alpha.set(val);
  }

  onFractionChange(val: number): void {
    this.selectedPoint.set(null);
    this.pipeline.calibrationFraction.set(val);
  }

  shuffleSeed(): void {
    this.selectedPoint.set(null);
    this.pipeline.randomSeed.update((s) => (s * 31 + 17) % 9999);
  }
}
