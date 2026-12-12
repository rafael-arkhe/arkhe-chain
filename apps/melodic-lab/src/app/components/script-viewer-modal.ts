import { ChangeDetectionStrategy, Component, inject, output, signal, afterNextRender } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { PipelineService } from '../services/pipeline.service';
import { AccessibleModalShell } from './accessible-modal-shell';

@Component({
  selector: 'app-script-viewer-modal',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [AccessibleModalShell, MatIconModule],
  template: `
    <app-accessible-modal-shell
      title="arkhe_melodic_pipeline.py"
      titleClass="text-base font-bold text-white font-mono"
      [subtitle]="'Pipeline Forense de Autoria e Similaridade Melódica • Caso Ativo: ' + activePreset().name"
      icon="code"
      maxWidthClass="max-w-5xl"
      closeLabel="Fechar visualizador de script"
      (closeModal)="closeModal.emit()"
    >
      <span
        modal-title-badge
        class="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/20"
      >
        v11 · Motor Forense
      </span>

      <button
        modal-header-actions
        type="button"
        (click)="copyCode()"
        class="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono transition"
      >
        <mat-icon class="text-sm" aria-hidden="true">{{ copied() ? 'check' : 'content_copy' }}</mat-icon>
        <span>{{ copied() ? 'Copiado' : 'Copiar Script' }}</span>
      </button>

      <!-- Function Jump Navigator -->
      <div class="shrink-0 px-4 py-2 border-b border-slate-800/80 bg-slate-950/40 flex items-center gap-2 overflow-x-auto text-[11px] font-mono text-slate-400">
        <span class="text-slate-500 shrink-0">ALGORITMOS-CHAVE:</span>
        <span class="px-2 py-0.5 rounded bg-slate-800/80 text-amber-300 shrink-0">extract_skyline()</span>
        <span class="px-2 py-0.5 rounded bg-slate-800/80 text-amber-300 shrink-0">intervals_from_pitches()</span>
        <span class="px-2 py-0.5 rounded bg-slate-800/80 text-amber-300 shrink-0">smith_waterman()</span>
        <span class="px-2 py-0.5 rounded bg-slate-800/80 text-purple-300 shrink-0">calibrate_threshold()</span>
        <span class="px-2 py-0.5 rounded bg-slate-800/80 text-emerald-300 shrink-0">fingerprint_acoustid()</span>
        <span class="px-2 py-0.5 rounded bg-slate-800/80 text-sky-300 shrink-0">clap_embed()</span>
      </div>

      <!-- Code Block -->
      <div class="p-4 flex-1 overflow-y-auto custom-scrollbar bg-slate-950 font-mono text-xs text-slate-300 select-all leading-relaxed whitespace-pre">
{{ pythonCode() }}
      </div>
    </app-accessible-modal-shell>
  `,
})
export class ScriptViewerModal {
  readonly pipeline = inject(PipelineService);
  readonly closeModal = output<void>();
  readonly copied = signal<boolean>(false);

  activePreset() {
    return (
      this.pipeline.presets().find((p) => p.id === this.pipeline.activePresetId()) ||
      this.pipeline.presets()[0]
    );
  }

  readonly pythonCode = signal('Carregando o código do servidor…');
  constructor() {
    afterNextRender(() => {
      void fetch('/api/script').then(async response => {
        if (!response.ok) throw new Error();
        this.pythonCode.set(await response.text());
      }).catch(() => this.pythonCode.set('Não foi possível carregar o script. Verifique o servidor e tente novamente.'));
    });
  }

  copyCode(): void {
    navigator.clipboard.writeText(this.pythonCode());
    this.copied.set(true);
    setTimeout(() => this.copied.set(false), 2000);
  }
}
