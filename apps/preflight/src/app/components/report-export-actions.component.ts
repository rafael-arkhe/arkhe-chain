import {ChangeDetectionStrategy, Component, computed, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';

export type ReportExportTestIdPrefix = 'cockpit' | 'matrix';

@Component({
  selector: 'app-report-export-actions',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  styles: `
    :host {
      display: contents;
    }
  `,
  template: `
    <button
      type="button"
      [attr.data-testid]="testIdPrefix() + '-export-report-json-btn'"
      aria-label="Relatório JSON: exportar verificação"
      [disabled]="disabled()"
      (click)="exportJson.emit()"
      [class]="jsonButtonClass()">
      <mat-icon class="text-sm" aria-hidden="true" svgIcon="data_object"></mat-icon>
      <span>Relatório JSON</span>
    </button>
    <button
      type="button"
      [attr.data-testid]="testIdPrefix() + '-export-report-csv-btn'"
      aria-label="Relatório CSV: exportar verificação"
      [disabled]="disabled()"
      (click)="exportCsv.emit()"
      [class]="csvButtonClass()">
      <mat-icon class="text-sm" aria-hidden="true" svgIcon="description"></mat-icon>
      <span>Relatório CSV</span>
    </button>
  `,
})
export class ReportExportActionsComponent {
  readonly testIdPrefix = input.required<ReportExportTestIdPrefix>();
  readonly disabled = input<boolean>(false);
  readonly compact = input<boolean>(false);

  readonly exportJson = output<void>();
  readonly exportCsv = output<void>();

  private readonly paddingClass = computed(() =>
    this.compact() ? 'px-3 py-1.5' : 'px-3.5 py-2',
  );

  readonly jsonButtonClass = computed(
    () =>
      `${this.paddingClass()} rounded-xl bg-cyan-950/60 hover:bg-cyan-900/60 border border-cyan-700/60 text-cyan-200 text-xs font-medium transition-colors flex items-center gap-1.5 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed`,
  );

  readonly csvButtonClass = computed(
    () =>
      `${this.paddingClass()} rounded-xl bg-indigo-950/60 hover:bg-indigo-900/60 border border-indigo-700/60 text-indigo-200 text-xs font-medium transition-colors flex items-center gap-1.5 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed`,
  );
}
