import {ChangeDetectionStrategy, Component, computed, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {
  ArkheFormFieldComponent,
  ArkheStatusRegionComponent,
  ArkheToggleButtonDirective,
} from '@arkhe/preflight-a11y';
import {PreflightCheck, PreflightVerificationReport} from '../models/arkhe.types';
import {AccessibleDialogComponent} from './accessible-dialog.component';

@Component({
  selector: 'app-matrix-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [
    MatIconModule,
    AccessibleDialogComponent,
    ArkheFormFieldComponent,
    ArkheStatusRegionComponent,
    ArkheToggleButtonDirective,
  ],
  template: `
    <div class="space-y-5">
      <!-- Filter and Search Header -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-4 flex flex-wrap items-center justify-between gap-4">
        <div class="flex flex-wrap items-center gap-1.5 text-xs">
          <span class="text-slate-400 text-[11px] mr-1">Filtrar:</span>
          <button
            type="button"
            [arkheToggleButton]="matrixFilter() === 'all'"
            (click)="matrixFilterChange.emit('all')"
            class="px-3 py-1.5 rounded-lg font-medium transition-colors cursor-pointer"
            [class.arkhe-chip-active-brand]="matrixFilter() === 'all'"
            [class.font-semibold]="matrixFilter() === 'all'"
            [class.bg-slate-800]="matrixFilter() !== 'all'"
            [class.text-slate-300]="matrixFilter() !== 'all'">
            Todos ({{ verificationReport()?.checks?.length || 0 }})
          </button>
          <button
            type="button"
            [arkheToggleButton]="matrixFilter() === 'fail'"
            (click)="matrixFilterChange.emit('fail')"
            class="px-3 py-1.5 rounded-lg font-medium transition-colors cursor-pointer"
            [class.arkhe-chip-active-fail]="matrixFilter() === 'fail'"
            [class.font-semibold]="matrixFilter() === 'fail'"
            [class.bg-slate-800]="matrixFilter() !== 'fail'"
            [class.text-rose-300]="matrixFilter() !== 'fail'">
            Falhas ({{ failCount() }})
          </button>
          <button
            type="button"
            [arkheToggleButton]="matrixFilter() === 'pass'"
            (click)="matrixFilterChange.emit('pass')"
            class="px-3 py-1.5 rounded-lg font-medium transition-colors cursor-pointer"
            [class.arkhe-chip-active-pass]="matrixFilter() === 'pass'"
            [class.font-semibold]="matrixFilter() === 'pass'"
            [class.bg-slate-800]="matrixFilter() !== 'pass'"
            [class.text-emerald-300]="matrixFilter() !== 'pass'">
            Aprovados ({{ passCount() }})
          </button>
          <button
            type="button"
            [arkheToggleButton]="matrixFilter() === 'warn'"
            (click)="matrixFilterChange.emit('warn')"
            class="px-3 py-1.5 rounded-lg font-medium transition-colors cursor-pointer"
            [class.arkhe-chip-active-warn]="matrixFilter() === 'warn'"
            [class.font-semibold]="matrixFilter() === 'warn'"
            [class.bg-slate-800]="matrixFilter() !== 'warn'"
            [class.text-amber-300]="matrixFilter() !== 'warn'">
            Avisos ({{ warnCount() }})
          </button>
        </div>

        <!-- Search input & Report Export controls -->
        <div class="flex flex-wrap items-center gap-2">
          <div class="w-56">
            <arkhe-form-field
              controlId="matrix-search-input"
              label="Buscar verificação"
              [visuallyHiddenLabel]="true"
              type="text"
              placeholder="Buscar verificação..."
              [value]="matrixSearchQuery()"
              controlClass="w-full bg-slate-950 rounded-xl pl-8 pr-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500"
              (valueChange)="matrixSearchQueryChange.emit($event)">
              <mat-icon
                arkheFieldPrefix
                class="absolute left-2.5 top-2 text-slate-400 text-sm pointer-events-none"
                aria-hidden="true"
                svgIcon="search"></mat-icon>
            </arkhe-form-field>
          </div>
          <div class="flex items-center gap-1.5 text-xs">
            <button
              type="button"
              data-testid="matrix-export-report-json-btn"
              aria-label="Exportar relatório de verificação em JSON"
              [disabled]="!verificationReport()"
              (click)="exportReportJson.emit()"
              class="px-2.5 py-1.5 rounded-lg bg-cyan-950/60 hover:bg-cyan-900/70 border border-cyan-700/60 text-cyan-200 font-medium flex items-center gap-1 transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed">
              <mat-icon class="text-sm" aria-hidden="true" svgIcon="data_object"></mat-icon>
              <span>Relatório JSON</span>
            </button>
            <button
              type="button"
              data-testid="matrix-export-report-csv-btn"
              aria-label="Exportar relatório de verificação em CSV"
              [disabled]="!verificationReport()"
              (click)="exportReportCsv.emit()"
              class="px-2.5 py-1.5 rounded-lg bg-indigo-950/60 hover:bg-indigo-900/60 border border-indigo-700/60 text-indigo-200 font-medium flex items-center gap-1 transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed">
              <mat-icon class="text-sm" aria-hidden="true" svgIcon="table_chart"></mat-icon>
              <span>Relatório CSV</span>
            </button>
            <button
              type="button"
              data-testid="matrix-print-report"
              aria-label="Imprimir relatório de verificação"
              [disabled]="!verificationReport()"
              (click)="printReport.emit()"
              class="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-medium flex items-center gap-1 transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed">
              <mat-icon class="text-sm" aria-hidden="true" svgIcon="print"></mat-icon>
              <span>Imprimir</span>
            </button>
          </div>
        </div>
      </div>

      <arkhe-status-region
        [visuallyHidden]="true"
        [announcement]="filterStatusAnnouncement()">
        {{ filterStatusAnnouncement() }}
      </arkhe-status-region>

      <!-- Table View of Checks -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs">
            <thead class="bg-slate-950/80 text-slate-400 font-mono uppercase text-[10px] border-b border-slate-800">
              <tr>
                <th class="py-3 px-4">Status</th>
                <th class="py-3 px-4">ID</th>
                <th class="py-3 px-4">Nome da Verificação</th>
                <th class="py-3 px-4">Severidade</th>
                <th class="py-3 px-4">Categoria</th>
                <th class="py-3 px-4">Detalhes Criptográficos</th>
                <th class="py-3 px-4 text-right">Ação</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-800/60 font-sans">
              @for (c of filteredChecks(); track c.id) {
                <tr class="hover:bg-slate-800/30 transition-colors">
                  <td class="py-3 px-4 whitespace-nowrap">
                    <span
                      class="inline-flex items-center gap-1 font-mono font-semibold px-2 py-0.5 rounded text-[11px] border"
                      [class.bg-emerald-950]="c.result === 'PASS'"
                      [class.text-emerald-300]="c.result === 'PASS'"
                      [class.border-emerald-800]="c.result === 'PASS'"
                      [class.bg-rose-950]="c.result === 'FAIL'"
                      [class.text-rose-300]="c.result === 'FAIL'"
                      [class.border-rose-800]="c.result === 'FAIL'"
                      [class.bg-amber-950]="c.result === 'WARN'"
                      [class.text-amber-300]="c.result === 'WARN'"
                      [class.border-amber-800]="c.result === 'WARN'"
                      [class.bg-slate-800]="c.result === 'NOT_CHECKED'"
                      [class.text-slate-400]="c.result === 'NOT_CHECKED'"
                      [class.border-slate-700]="c.result === 'NOT_CHECKED'">
                      <mat-icon class="text-xs" [svgIcon]="c.result === 'PASS' ? 'check' : c.result === 'FAIL' ? 'close' : c.result === 'WARN' ? 'warning' : 'remove'"></mat-icon>
                      {{ c.result }}
                    </span>
                  </td>
                  <td class="py-3 px-4 font-mono font-bold text-white">{{ c.id }}</td>
                  <td class="py-3 px-4 font-medium text-slate-200">{{ c.name }}</td>
                  <td class="py-3 px-4">
                    <span
                      class="text-[10px] font-mono px-2 py-0.5 rounded"
                      [class.bg-rose-950/60]="c.severity === 'hard'"
                      [class.text-rose-300]="c.severity === 'hard'"
                      [class.bg-indigo-950/60]="c.severity === 'external'"
                      [class.text-indigo-300]="c.severity === 'external'"
                      [class.bg-slate-800]="c.severity === 'heuristic'"
                      [class.text-slate-400]="c.severity === 'heuristic'">
                      {{ c.severity }}
                    </span>
                  </td>
                  <td class="py-3 px-4 text-slate-400 capitalize">{{ c.category || '—' }}</td>
                  <td class="py-3 px-4 font-mono text-[11px] text-slate-300 max-w-xs truncate" [attr.title]="c.detail">
                    {{ c.detail }}
                  </td>
                  <td class="py-3 px-4 text-right">
                    <button
                      type="button"
                      (click)="openCheck.emit(c)"
                      class="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] cursor-pointer">
                      Ver
                    </button>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </div>

      <!-- Check Details Modal -->
      @if (selectedCheck(); as chk) {
        <app-accessible-dialog
          [badge]="chk.id"
          [dialogTitle]="chk.name"
          titleId="check-details-dialog-title"
          closeLabel="Fechar detalhes da verificação"
          (closed)="closeCheck.emit()">
          <div class="mt-4 space-y-3 text-xs">
            <div>
              <span class="text-slate-400 block text-[11px]">Resultado &amp; Severidade</span>
              <div class="flex items-center gap-2 mt-1">
                <span
                  class="font-mono font-bold"
                  [class.text-emerald-400]="chk.result === 'PASS'"
                  [class.text-rose-400]="chk.result === 'FAIL'"
                  [class.text-amber-400]="chk.result === 'WARN'"
                  [class.text-slate-400]="chk.result === 'NOT_CHECKED'">{{ chk.result }}</span>
                <span class="text-slate-400">•</span>
                <span class="font-mono text-slate-300">severidade {{ chk.severity }}</span>
              </div>
            </div>
            <div>
              <span class="text-slate-400 block text-[11px]">Detalhe Criptográfico Executado</span>
              <div class="p-3 bg-slate-950 rounded-xl border border-slate-800 font-mono text-[11px] text-slate-200 break-all mt-1">
                {{ chk.detail }}
              </div>
            </div>
            <div>
              <span class="text-slate-400 block text-[11px]">Especificação Arkhe Preflight v{{ appVersion() }} ({{ releaseDate() }})</span>
              <p class="text-slate-300 mt-1 leading-relaxed">
                Esta verificação cumpre o contrato do verificador em conformidade com o script oficial de release <code class="text-cyan-400">arkhe_preflight_v{{ appVersion() }}.py</code>.
              </p>
            </div>
            <div class="mt-6 flex flex-wrap items-center justify-end gap-2">
              @if (chk.id === 'I10vA' || chk.id === 'I10vB' || chk.id === 'I10c') {
                <button
                  type="button"
                  data-testid="modal-download-cli-btn"
                  (click)="downloadPythonScript.emit()"
                  class="px-3.5 py-2 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer">
                  <mat-icon class="text-sm text-amber-300" svgIcon="download"></mat-icon>
                  <span>Baixar arkhe_preflight_v{{ appVersion() }}.py</span>
                </button>
              }
              <button
                type="button"
                (click)="closeCheck.emit()"
                class="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-white text-xs font-medium cursor-pointer">
                Fechar
              </button>
            </div>
          </div>
        </app-accessible-dialog>
      }
    </div>
  `,
})
export class MatrixTabComponent {
  readonly verificationReport = input<PreflightVerificationReport | null>(null);
  readonly filteredChecks = input.required<readonly PreflightCheck[]>();
  readonly matrixFilter = input.required<string>();
  readonly matrixSearchQuery = input.required<string>();
  readonly passCount = input.required<number>();
  readonly failCount = input.required<number>();
  readonly warnCount = input.required<number>();
  readonly selectedCheck = input<PreflightCheck | null>(null);
  readonly appVersion = input.required<string>();
  readonly releaseDate = input.required<string>();

  readonly matrixFilterChange = output<string>();
  readonly matrixSearchQueryChange = output<string>();
  readonly openCheck = output<PreflightCheck>();
  readonly closeCheck = output<void>();
  readonly downloadPythonScript = output<void>();
  readonly exportReportJson = output<void>();
  readonly exportReportCsv = output<void>();
  readonly printReport = output<void>();

  readonly filterStatusAnnouncement = computed(() => {
    const shown = this.filteredChecks().length;
    const total = this.verificationReport()?.checks?.length ?? 0;
    return `Exibindo ${shown} de ${total} verificações na matriz.`;
  });
}
