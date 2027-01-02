import { CUSTOM_ELEMENTS_SCHEMA, ChangeDetectionStrategy, Component, computed, inject, input, output, signal, afterNextRender } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { registerArkheElements } from '@arkhe/ui/elements';
import { PipelineService } from '../services/pipeline.service';
import { AccessibleSelect } from '../shared/accessible-form-controls';

@Component({
  selector: 'app-header',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, AccessibleSelect],
  schemas: [CUSTOM_ELEMENTS_SCHEMA],
  styles: `
    .melodic-sticky-header {
      position: static;
    }

    @media (min-height: 500px) and (min-width: 640px) {
      .melodic-sticky-header {
        position: sticky;
        top: 0;
      }
    }
  `,
  template: `
    <header class="melodic-sticky-header border-b border-slate-800 bg-slate-950/95 z-40">
      <div class="max-w-7xl mx-auto px-3 sm:px-6 lg:px-8 min-h-16 py-2 flex flex-wrap items-center justify-between gap-2">
        <!-- Logo and Title -->
        <div class="flex items-center space-x-3 min-w-0 max-w-full">
          <div class="h-10 w-10 shrink-0 rounded-xl bg-gradient-to-br from-amber-500 via-orange-600 to-rose-600 flex items-center justify-center shadow-lg shadow-amber-500/20 text-white">
            <mat-icon class="text-2xl" svgIcon="graphic_eq"></mat-icon>
          </div>
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-1.5 sm:gap-2">
              <span class="font-bold text-base sm:text-lg tracking-tight text-white flex items-center gap-1.5 font-mono">
                ARKHE<span class="text-amber-400 font-sans font-light">::MELODIC</span>
              </span>
              <span class="text-[10px] uppercase font-mono font-bold tracking-wider px-2 py-0.5 rounded-full bg-amber-500/10 text-amber-300 border border-amber-500/20">
                v11 · 2026
              </span>
              <span class="text-[10px] uppercase font-mono px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-300 border border-emerald-500/20 hidden md:inline-block">
                ANÁLISE DE NOTAS
              </span>
              <span class="text-[10px] font-mono px-2 py-0.5 rounded-full bg-sky-500/10 text-sky-300 border border-sky-500/20 hidden lg:inline-flex items-center gap-1" title="Configuração consultada no servidor">
                <span class="w-1.5 h-1.5 rounded-full bg-sky-400"></span>
                AcoustID: {{ credentials().acoustid }}
              </span>
              <span class="text-[10px] font-mono px-2 py-0.5 rounded-full bg-teal-500/10 text-teal-300 border border-teal-500/20 hidden lg:inline-flex items-center gap-1" title="Configuração consultada no servidor">
                <span class="w-1.5 h-1.5 rounded-full bg-teal-400"></span>
                ACRCloud: {{ credentials().acrcloud }}
              </span>
            </div>
            <p class="text-xs text-slate-400 hidden sm:block truncate">
              Laboratório de Musicologia Forense e Similaridade Melódica · {{ pipeline.isCustomSession() ? 'Comparação Personalizada' : activePreset().name }}
            </p>
          </div>
        </div>

        <!-- Case Quick Selector & Tabs -->
        <div class="flex flex-wrap items-center gap-2 max-w-full min-w-0">
          <!-- Preset Dropdown -->
          <app-accessible-select
            class="min-w-0 max-w-full"
            wrapperClass="min-w-0 max-w-full"
            extraClass="max-w-full"
            controlId="header-preset-select"
            label="Selecionar caso de referência"
            [labelSrOnly]="true"
            [value]="pipeline.activePresetId()"
            [options]="presetOptions()"
            (valueChange)="onPresetChange($event)"
          />

          <!-- Python Script Modal Toggle Button -->
          <button
            type="button"
            (click)="viewScript.emit()"
            class="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border melodic-control-border bg-slate-900/80 hover:bg-slate-800 text-slate-300 hover:text-white text-xs font-mono transition"
            title="Inspecionar código-fonte Python arkhe_melodic_pipeline.py"
          >
            <mat-icon class="text-sm text-amber-400" svgIcon="code"></mat-icon>
            <span class="hidden md:inline">arkhe_pipeline.py</span>
          </button>

          <!-- Report JSON Action -->
          <button
            type="button"
            (click)="viewReport.emit()"
            class="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border border-amber-400 bg-amber-500/10 hover:bg-amber-500/20 text-amber-300 text-xs font-medium transition"
          >
            <mat-icon class="text-sm" svgIcon="verified"></mat-icon>
            <span>Relatório e Hashes</span>
          </button>
        </div>
      </div>

      <!-- Epistemic Fail-Closed Top Bar (@arkhe/ui/elements) -->
      <div class="max-w-7xl mx-auto px-3 sm:px-6 lg:px-8 pb-2">
        <arkhe-agi-top-bar
          data-testid="melodic-agi-top-bar"
          tau="HOLD"
          freeze-gate="NOT_AUTHORIZED"
          bitllm-health="OFFLINE"
          [attr.p2p-connected]="p2pConnected() ? 'true' : 'false'"
          [attr.recovery-mode]="recoveryMode() ? 'true' : 'false'"
          node-mode="browser-outbound"
          runtime-status="melodic-lab:browser"
          spec-version="ARKHE::MELODIC v11 · Browser Node"
          label="Barra epistêmica AGI do Melodic Lab"
        ></arkhe-agi-top-bar>
      </div>
    </header>
  `,
})
export class Header {
  readonly credentials = signal({ acoustid: 'consultando', acrcloud: 'consultando' });
  constructor() {
    registerArkheElements();
    afterNextRender(() => {
      void fetch('/api/credentials/status').then(async response => {
        if (!response.ok) throw new Error();
        const value = await response.json();
        this.credentials.set({ acoustid: value.acoustid.configured ? 'configurado' : 'não configurado', acrcloud: value.acrcloud.configured ? 'configurado' : 'não configurado' });
      }).catch(() => this.credentials.set({ acoustid: 'indisponível', acrcloud: 'indisponível' }));
    });
  }
  readonly pipeline = inject(PipelineService);
  readonly p2pConnected = input<boolean>(false);
  readonly recoveryMode = input<boolean>(false);
  readonly viewScript = output<void>();
  readonly viewReport = output<void>();

  readonly presetOptions = computed(() =>
    this.pipeline.presetCatalog.map((preset) => ({
      value: preset.id,
      label: preset.name,
    })),
  );

  activePreset() {
    return (
      this.pipeline.presets().find((p) => p.id === this.pipeline.activePresetId()) ||
      this.pipeline.presets()[0]
    );
  }

  onPresetChange(val: string): void {
    void this.pipeline.selectPreset(val);
  }
}
