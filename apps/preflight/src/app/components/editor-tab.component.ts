import {ChangeDetectionStrategy, Component, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';

@Component({
  selector: 'app-editor-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    <div class="space-y-6">
      <!-- JSON Editor -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <div class="flex flex-wrap items-center justify-between gap-3 mb-3">
          <div>
            <h2 class="text-sm font-semibold text-white flex items-center gap-2">
              <mat-icon class="text-cyan-400" svgIcon="code"></mat-icon>
              <span>Editor do Ledger JSON v1.1 (RFC 8785 Determinístico)</span>
            </h2>
          </div>
          <div class="flex items-center gap-2">
            <button
              type="button"
              (click)="recalculateHash.emit()"
              class="px-3 py-1.5 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 text-xs font-medium border border-cyan-500/30 flex items-center gap-1 cursor-pointer">
              <mat-icon class="text-xs" svgIcon="calculate"></mat-icon>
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

        <label for="ledger-json-editor" class="sr-only">Editor do Ledger JSON v1.1</label>
        <textarea
          id="ledger-json-editor"
          rows="16"
          [value]="rawJsonString()"
          [attr.aria-invalid]="jsonError() ? 'true' : null"
          [attr.aria-describedby]="jsonError() ? 'ledger-json-error' : null"
          (input)="onJsonInput($event)"
          class="w-full bg-slate-950 border preflight-input-border rounded-xl p-4 font-mono text-xs text-cyan-200 leading-relaxed focus:border-cyan-500 selection:bg-cyan-500/30"></textarea>

        @if (jsonError(); as err) {
          <p id="ledger-json-error" role="alert" class="mt-2 text-xs font-mono text-rose-300">
            Erro de JSON: {{ err }}
          </p>
        }
      </div>

      <!-- CLI Output Simulator -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <div class="flex items-center justify-between mb-3">
          <h3 class="text-sm font-semibold text-white flex items-center gap-2">
            <mat-icon class="text-slate-400" svgIcon="terminal"></mat-icon>
            <span>Saída do Terminal CLI (Python arkhe_preflight_v{{ appVersion() }}.py)</span>
          </h3>
          <button
            type="button"
            (click)="copyCli.emit()"
            class="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs flex items-center gap-1 cursor-pointer">
            <mat-icon class="text-xs" svgIcon="content_copy"></mat-icon>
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

  onJsonInput(event: Event): void {
    const target = event.target as HTMLTextAreaElement | null;
    this.jsonChange.emit(target?.value ?? '');
  }
}
