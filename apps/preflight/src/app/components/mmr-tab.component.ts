import {ChangeDetectionStrategy, Component, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {ArkheLedger} from '../models/arkhe.types';
import {MmrMountainResult, MmrSvgVisual} from '../models/tab-views.types';

@Component({
  selector: 'app-mmr-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    <div class="space-y-6">
      <!-- Interactive MMR Calculator -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <div class="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 class="text-base font-semibold text-white flex items-center gap-2">
              <mat-icon class="text-indigo-400" svgIcon="terrain"></mat-icon>
              <span>Explorador Visual e Simulador de Merkle Mountain Range (MMR)</span>
            </h2>
            <p class="text-xs text-slate-400 mt-1">
              Decomposição binária em picos perfeitos, cálculo de <code class="text-cyan-300">leafToMountain()</code> e dobramento de inclusão canônico.
            </p>
          </div>
          <!-- Input Sliders -->
          <div class="flex items-center gap-4 text-xs font-mono">
            <div>
              <label for="leaf-count-top" class="text-[11px] text-slate-400 block">Total de Folhas (count):</label>
              <input
                id="leaf-count-top"
                type="number"
                min="1"
                max="32"
                [value]="calcLeafCount()"
                (input)="onLeafCountInput($event)"
                class="w-20 bg-slate-950 border preflight-input-border rounded px-2 py-1 text-white text-center font-bold">
            </div>
            <div>
              <label for="leaf-index-top" class="text-[11px] text-slate-400 block">Índice Alvo (leaf):</label>
              <input
                id="leaf-index-top"
                type="number"
                min="0"
                [max]="calcLeafCount() - 1"
                [value]="calcLeafIndex()"
                (input)="onLeafIndexInput($event)"
                class="w-20 bg-slate-950 border preflight-input-border rounded px-2 py-1 text-cyan-400 text-center font-bold">
            </div>
          </div>
        </div>

        <!-- MMR Decomposition Result -->
        @if (calcMountainResult(); as res) {
          @if (res.valid) {
            <div class="grid grid-cols-2 sm:grid-cols-4 gap-3 mt-5 text-xs font-mono">
              <div class="bg-slate-950/60 p-3 rounded-xl border border-slate-800">
                <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Pico Responsável</span>
                <span class="text-lg font-bold text-indigo-400">Pico {{ res.peakIndex }}</span>
              </div>
              <div class="bg-slate-950/60 p-3 rounded-xl border border-slate-800">
                <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Altura do Pico (Height)</span>
                <span class="text-lg font-bold text-cyan-400">{{ res.height }} ({{ treeLeavesForHeight(res.height) }} folhas)</span>
              </div>
              <div class="bg-slate-950/60 p-3 rounded-xl border border-slate-800">
                <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Índice Local na Árvore</span>
                <span class="text-lg font-bold text-emerald-400">{{ res.localIdx }}</span>
              </div>
              <div class="bg-slate-950/60 p-3 rounded-xl border border-slate-800">
                <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Direções Esperadas</span>
                <span class="text-base font-bold text-amber-400">[{{ res.directions.join(', ') }}]</span>
              </div>
            </div>
          }
        }
      </div>

      <!-- SVG Visual Tree Representation -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <div class="flex items-center justify-between mb-3 text-xs">
          <span class="font-semibold text-white">Cordilheira de Árvores Binárias Perfeitas</span>
          <div class="flex items-center gap-3 text-[11px] font-mono text-slate-400">
            <span class="flex items-center gap-1"><span class="w-3 h-3 rounded-full bg-cyan-400"></span> Folha Alvo</span>
            <span class="flex items-center gap-1"><span class="w-3 h-3 rounded-full bg-indigo-500"></span> Pico (Peak)</span>
          </div>
        </div>

        <div class="overflow-x-auto bg-slate-950 rounded-xl p-4 border border-slate-800">
          <svg
            role="img"
            aria-labelledby="mmr-tree-svg-title"
            [attr.width]="mmrSvgVisual().width"
            [attr.height]="mmrSvgVisual().height"
            class="mx-auto block">
            <title id="mmr-tree-svg-title">Visualização da Merkle Mountain Range com {{ calcLeafCount() }} folhas e folha alvo {{ calcLeafIndex() }}</title>
            <!-- Render edges -->
            @for (edge of mmrSvgVisual().edges; track $index) {
              <line
                [attr.x1]="edge.x1"
                [attr.y1]="edge.y1"
                [attr.x2]="edge.x2"
                [attr.y2]="edge.y2"
                stroke="#334155"
                stroke-width="2" />
            }
            <!-- Render nodes -->
            @for (node of mmrSvgVisual().nodes; track node.id) {
              <g [attr.transform]="'translate(' + node.x + ',' + node.y + ')'">
                <circle
                  r="14"
                  [attr.fill]="node.isTargetLeaf ? '#06b6d4' : node.isPeak ? '#6366f1' : '#1e293b'"
                  [attr.stroke]="node.isTargetLeaf ? '#67e8f9' : node.isPeak ? '#a5b4fc' : '#475569'"
                  stroke-width="2" />
                <text
                  text-anchor="middle"
                  dy="4"
                  font-size="9"
                  font-family="monospace"
                  [attr.fill]="node.isTargetLeaf ? '#090d16' : '#f8fafc'"
                  font-weight="bold">
                  {{ node.label.slice(0, 5) }}
                </text>
              </g>
            }
          </svg>
        </div>
      </div>

      <!-- Path Fold Sequence from Current Ledger -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <h3 class="text-sm font-semibold text-white mb-3 flex items-center gap-2">
          <mat-icon class="text-cyan-400" svgIcon="account_tree"></mat-icon>
          <span>Caminho de Inclusão Criptográfico Registrado no Ledger</span>
        </h3>

        <div class="space-y-2">
          @for (step of currentLedger().anchor?.path || []; track $index) {
            <div class="bg-slate-950/60 p-3 rounded-xl border border-slate-800/80 flex items-center justify-between text-xs font-mono">
              <div class="flex items-center gap-3">
                <span class="w-6 h-6 rounded-full bg-slate-800 text-slate-300 flex items-center justify-center text-[10px] font-bold">
                  {{ $index + 1 }}
                </span>
                <div>
                  <span class="text-slate-400">Passo {{ $index }}: Dobramento com Direção</span>
                  <span
                    class="ml-2 font-bold px-2 py-0.5 rounded text-[10px]"
                    [class.bg-cyan-950]="step.direction === 'L'"
                    [class.text-cyan-300]="step.direction === 'L'"
                    [class.bg-amber-950]="step.direction === 'R'"
                    [class.text-amber-300]="step.direction === 'R'">
                    {{ step.direction === 'L' ? 'L (Esquerda)' : 'R (Direita)' }}
                  </span>
                </div>
              </div>
              <div class="text-slate-300 font-mono text-[11px]">
                Hash Irmão: <span class="text-cyan-400">{{ step.sibling_hash.slice(0, 24) }}…</span>
              </div>
            </div>
          }
        </div>
      </div>
    </div>
  `,
})
export class MmrTabComponent {
  readonly calcLeafCount = input.required<number>();
  readonly calcLeafIndex = input.required<number>();
  readonly calcMountainResult = input.required<MmrMountainResult>();
  readonly mmrSvgVisual = input.required<MmrSvgVisual>();
  readonly currentLedger = input.required<ArkheLedger>();

  readonly leafCountChange = output<string>();
  readonly leafIndexChange = output<string>();

  treeLeavesForHeight(height: number | undefined): number {
    return height !== undefined && height >= 0 ? 1 << height : 0;
  }

  onLeafCountInput(event: Event): void {
    const target = event.target as HTMLInputElement | null;
    this.leafCountChange.emit(target?.value ?? '');
  }

  onLeafIndexInput(event: Event): void {
    const target = event.target as HTMLInputElement | null;
    this.leafIndexChange.emit(target?.value ?? '');
  }
}
