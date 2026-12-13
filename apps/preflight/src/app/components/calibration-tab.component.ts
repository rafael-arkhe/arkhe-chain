import {ChangeDetectionStrategy, Component, effect, inject, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {ClopperPearsonResult} from '../models/tab-views.types';
import {PreflightStatusAnnouncerService} from '../services/preflight-status-announcer.service';

@Component({
  selector: 'app-calibration-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    <div class="space-y-6">
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <h2 class="text-base font-semibold text-white flex items-center gap-2">
          <mat-icon class="text-purple-400" svgIcon="query_stats"></mat-icon>
          <span>Simulador Estatístico de Limite Superior Clopper-Pearson</span>
        </h2>
        <p class="text-xs text-slate-400 mt-1">
          O verificador Arkhe impõe um portão de release rigoroso: o quantil binomial exato superior com α = 0.05 deve ser ≤ 0.05.
        </p>

        <div class="grid grid-cols-1 sm:grid-cols-3 gap-4 mt-4 text-xs font-mono">
          <div>
            <label for="cp-trials-input" class="text-slate-400 text-[11px] block">Ensaios de Validação (n):</label>
            <input
              id="cp-trials-input"
              type="number"
              min="1"
              [value]="cpTrials()"
              (input)="onTrialsInput($event)"
              class="w-full bg-slate-950 border preflight-input-border rounded-xl p-2.5 text-white font-bold mt-1">
          </div>
          <div>
            <label for="cp-failures-input" class="text-slate-400 text-[11px] block">Falhas / Falsos Positivos (k):</label>
            <input
              id="cp-failures-input"
              type="number"
              min="0"
              [value]="cpFailures()"
              (input)="onFailuresInput($event)"
              class="w-full bg-slate-950 border preflight-input-border rounded-xl p-2.5 text-white font-bold mt-1">
          </div>
          <div>
            <span class="text-slate-400 text-[11px] block">Limite Superior (Upper Bound):</span>
            <div
              role="status"
              aria-live="polite"
              aria-atomic="true"
              class="p-2.5 rounded-xl border mt-1 font-bold text-sm"
              [class.bg-emerald-950]="cpUpperComputed().passesGate"
              [class.border-emerald-600]="cpUpperComputed().passesGate"
              [class.text-emerald-300]="cpUpperComputed().passesGate"
              [class.bg-rose-950]="!cpUpperComputed().passesGate"
              [class.border-rose-600]="!cpUpperComputed().passesGate"
              [class.text-rose-300]="!cpUpperComputed().passesGate">
              {{ cpUpperComputed().percentage }}% ({{ cpUpperComputed().passesGate ? '✓ Aprova Portão' : '✗ Rejeita Portão' }})
            </div>
          </div>
        </div>
      </div>
    </div>
  `,
})
export class CalibrationTabComponent {
  readonly cpTrials = input.required<number>();
  readonly cpFailures = input.required<number>();
  readonly cpUpperComputed = input.required<ClopperPearsonResult>();

  readonly trialsChange = output<string>();
  readonly failuresChange = output<string>();

  private readonly announcer = inject(PreflightStatusAnnouncerService);
  private outcomeInitialized = false;

  constructor() {
    effect(() => {
      const result = this.cpUpperComputed();
      const trials = this.cpTrials();
      const failures = this.cpFailures();
      if (!this.outcomeInitialized) {
        this.outcomeInitialized = true;
        return;
      }
      const gateText = result.passesGate ? 'Aprova Portão' : 'Rejeita Portão';
      this.announcer.announceDebounced(
        'calibration-gate',
        `Clopper-Pearson para ${trials} ensaios e ${failures} falhas: limite superior ${result.percentage}%, ${gateText}.`,
        300
      );
    });
  }

  onTrialsInput(event: Event): void {
    const target = event.target as HTMLInputElement | null;
    this.trialsChange.emit(target?.value ?? '');
  }

  onFailuresInput(event: Event): void {
    const target = event.target as HTMLInputElement | null;
    this.failuresChange.emit(target?.value ?? '');
  }
}
