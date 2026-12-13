import {ChangeDetectionStrategy, Component, computed, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {ArkheFormFieldComponent, ArkheStatusRegionComponent} from '@arkhe/preflight-a11y';
import {ClopperPearsonResult} from '../models/tab-views.types';

@Component({
  selector: 'app-calibration-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, ArkheFormFieldComponent, ArkheStatusRegionComponent],
  template: `
    <div class="space-y-6">
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <h2 class="text-base font-semibold text-white flex items-center gap-2">
          <mat-icon class="text-purple-400" aria-hidden="true" svgIcon="query_stats"></mat-icon>
          <span>Simulador Estatístico de Limite Superior Clopper-Pearson</span>
        </h2>
        <p class="text-xs text-slate-400 mt-1">
          O verificador Arkhe impõe um portão de release rigoroso: o quantil binomial exato superior com α = 0.05 deve ser ≤ 0.05.
        </p>

        <div class="grid grid-cols-1 sm:grid-cols-3 gap-4 mt-4 text-xs font-mono">
          <arkhe-form-field
            controlId="cp-trials-input"
            label="Ensaios de Validação (n):"
            [visuallyHiddenLabel]="false"
            labelClass="text-slate-400 text-[11px] block"
            type="number"
            [min]="1"
            [value]="cpTrials()"
            controlClass="w-full bg-slate-950 rounded-xl p-2.5 text-white font-bold mt-1"
            (valueChange)="trialsChange.emit($event)" />
          <arkhe-form-field
            controlId="cp-failures-input"
            label="Falhas / Falsos Positivos (k):"
            [visuallyHiddenLabel]="false"
            labelClass="text-slate-400 text-[11px] block"
            type="number"
            [min]="0"
            [value]="cpFailures()"
            controlClass="w-full bg-slate-950 rounded-xl p-2.5 text-white font-bold mt-1"
            (valueChange)="failuresChange.emit($event)" />
          <div>
            <span class="text-slate-400 text-[11px] block">Limite Superior (Upper Bound):</span>
            <arkhe-status-region
              ariaLabel="Resultado do portão estatístico Clopper-Pearson"
              [announcement]="gateStatusAnnouncement()">
              <div
                class="p-2.5 rounded-xl border mt-1 font-bold text-sm"
                [class.bg-emerald-950]="cpUpperComputed().passesGate"
                [class.border-emerald-600]="cpUpperComputed().passesGate"
                [class.text-emerald-300]="cpUpperComputed().passesGate"
                [class.bg-rose-950]="!cpUpperComputed().passesGate"
                [class.border-rose-600]="!cpUpperComputed().passesGate"
                [class.text-rose-300]="!cpUpperComputed().passesGate">
                {{ cpUpperComputed().percentage }}% ({{ cpUpperComputed().passesGate ? '✓ Aprova Portão' : '✗ Rejeita Portão' }})
              </div>
            </arkhe-status-region>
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

  readonly gateStatusAnnouncement = computed(() => {
    const res = this.cpUpperComputed();
    return `Limite superior Clopper-Pearson: ${res.percentage}% (${res.passesGate ? 'Aprova Portão' : 'Rejeita Portão'}).`;
  });
}
