import {ChangeDetectionStrategy, Component, inject, input} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {GoldenVectorResult} from '../models/arkhe.types';
import {I18nService} from '../services/i18n.service';

@Component({
  selector: 'app-selftest-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    <div class="space-y-4">
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <h2 class="text-base font-semibold text-white flex items-center gap-2">
          <mat-icon class="text-cyan-400" svgIcon="science"></mat-icon>
          <span>Suíte de 7 Vetores Dourados Oficiais (Golden Vectors)</span>
        </h2>
        <p class="text-xs text-slate-400 mt-1">
          Execução determinística dos casos de teste padrão da especificação Arkhe v{{ appVersion() }}.
        </p>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        @for (gv of goldenVectors(); track gv.name) {
          <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4 text-xs font-mono">
            <div class="flex items-center justify-between">
              <span class="font-bold text-white">{{ gv.name }}</span>
              <span
                class="px-2 py-0.5 rounded font-bold text-[10px] border"
                [class.bg-emerald-950]="gv.status === 'PASS'"
                [class.text-emerald-300]="gv.status === 'PASS'"
                [class.border-emerald-700]="gv.status === 'PASS'"
                [class.bg-rose-950]="gv.status !== 'PASS'"
                [class.text-rose-300]="gv.status !== 'PASS'"
                [class.border-rose-700]="gv.status !== 'PASS'">
                {{ gv.status === 'PASS' ? '✓ ' + i18n.t('status.pass') : '✗ ' + i18n.t('status.fail') }}
              </span>
            </div>
            <div class="text-[11px] text-slate-400 mt-2 truncate">
              Obtido: {{ gv.actual || gv.detail }}
            </div>
            <div class="text-[10px] text-[color:var(--arkhe-dark-text-muted)] mt-1 flex items-center justify-between">
              <span>{{ gv.detail }}</span>
              <span class="text-emerald-400">Determinístico</span>
            </div>
          </div>
        }
      </div>
    </div>
  `,
})
export class SelftestTabComponent {
  readonly i18n = inject(I18nService);
  readonly appVersion = input.required<string>();
  readonly goldenVectors = input.required<readonly GoldenVectorResult[]>();
}
