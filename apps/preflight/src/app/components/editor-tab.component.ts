import {ChangeDetectionStrategy, Component, computed, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {ArkheFormFieldComponent} from '@arkhe/preflight-a11y';

@Component({
  selector: 'app-editor-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, ArkheFormFieldComponent],
  template: `
    <div class="space-y-6">
      <!-- JSON Editor -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <div class="flex flex-wrap items-center justify-between gap-3 mb-3">
          <div>
            <h2 class="text-sm font-semibold text-white flex items-center gap-2">
              <mat-icon class="text-cyan-400" aria-hidden="true" svgIcon="code"></mat-icon>
              <span>Editor do Ledger JSON v1.1 (RFC 8785 Determinístico)</span>
            </h2>
          </div>
          <div class="flex items-center gap-2">
            <button
              type="button"
              (click)="recalculateHash.emit()"
              class="px-3 py-1.5 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 text-xs font-medium border preflight-control-border flex items-center gap-1 cursor-pointer">
              <mat-icon class="text-xs" aria-hidden="true" svgIcon="calculate"></mat-icon>
              <span>Recalcular Hashes Canônicos</span>
            </button>
            <button
              type="button"
              (click)="formatJson.emit()"
              class="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs cursor-pointer">
              Formatar
            </button>
          </div>
        </div>

        <arkhe-form-field
          controlId="ledger-json-editor"
          label="Editor do Ledger JSON v1.1"
          [visuallyHiddenLabel]="true"
          [multiline]="true"
          [rows]="16"
          [value]="rawJsonString()"
          [errorMessage]="formattedJsonError() ?? ''"
          errorId="ledger-json-editor-error"
          controlClass="w-full bg-slate-950 rounded-xl p-4 font-mono text-xs text-cyan-200 leading-relaxed focus:border-cyan-500 selection:bg-cyan-500/30"
          (valueChange)="jsonChange.emit($event)" />
      </div>

      <!-- CLI Output Simulator -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <div class="flex items-center justify-between mb-3">
          <h3 class="text-sm font-semibold text-white flex items-center gap-2">
            <mat-icon class="text-slate-400" aria-hidden="true" svgIcon="terminal"></mat-icon>
            <span>Saída do Terminal CLI (Python arkhe_preflight_v{{ appVersion() }}.py)</span>
          </h3>
          <button
            type="button"
            (click)="copyCli.emit()"
            class="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs flex items-center gap-1 cursor-pointer">
            <mat-icon class="text-xs" aria-hidden="true" svgIcon="content_copy"></mat-icon>
            <span>Copiar Saída</span>
          </button>
        </div>
        <pre class="bg-black/80 rounded-xl p-4 font-mono text-xs text-slate-300 overflow-x-auto leading-relaxed border border-slate-800">{{ cliOutput() }}</pre>
      </div>
    </div>
  `,
})
export class EditorTabComponent {
  readonly rawJsonString = input.required<string>();
  readonly jsonError = input<string | null>(null);
  readonly appVersion = input.required<string>();
  readonly cliOutput = input.required<string>();

  readonly jsonChange = output<string>();
  readonly recalculateHash = output<void>();
  readonly formatJson = output<void>();
  readonly copyCli = output<void>();

  readonly formattedJsonError = computed(() => {
    const err = this.jsonError();
    return err ? `Erro de JSON: ${err}` : null;
  });
}
