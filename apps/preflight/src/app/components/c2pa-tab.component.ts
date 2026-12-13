import {ChangeDetectionStrategy, Component, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {C2PAManifestDetail} from '../models/arkhe.types';
import {C2paVerifiedStatus} from '../models/tab-views.types';

@Component({
  selector: 'app-c2pa-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    <div class="space-y-6">
      <!-- P0-1 Contract Highlight Banner -->
      <div class="bg-gradient-to-r from-indigo-950/40 to-slate-900 border border-indigo-500/30 rounded-2xl p-5">
        <div class="flex items-start gap-3">
          <div class="w-9 h-9 rounded-xl bg-indigo-500/20 text-indigo-400 flex items-center justify-center shrink-0">
            <mat-icon svgIcon="security"></mat-icon>
          </div>
          <div>
            <h2 class="text-sm font-bold text-white flex items-center gap-2">
              <span>Contrato P0-1 Arkhe Preflight v{{ appVersion() }} · Separação Declarado vs Verificado</span>
              <span class="text-[10px] font-mono bg-indigo-900/60 text-indigo-200 px-2 py-0.5 rounded">Core Contract</span>
            </h2>
            <p class="text-xs text-slate-300 mt-1 leading-relaxed">
              O ledger declara os hashes e identidades dos ativos, mas o motor preflight só valida o selo de segurança com base no resultado verificado emitido pelo leitor C2PA independente. Isso impede que um ledger malicioso "declare" falsamente um status válido de um assinante não confiável.
            </p>
          </div>
        </div>
      </div>

      <!-- C2PA Target A & B Cards -->
      <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
        <!-- C2PA Target A -->
        <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div class="flex items-center justify-between pb-3 border-b border-slate-800">
            <span class="font-bold text-sm text-cyan-400">Manifesto C2PA · Alvo A</span>
            <span
              class="text-xs font-mono px-2 py-0.5 rounded"
              [class.bg-emerald-950]="c2paAVerified().trust === 'trusted'"
              [class.text-emerald-300]="c2paAVerified().trust === 'trusted'"
              [class.bg-rose-950]="c2paAVerified().trust !== 'trusted'"
              [class.text-rose-300]="c2paAVerified().trust !== 'trusted'">
              {{ c2paAVerified().trust }}
            </span>
          </div>

          <!-- Checks -->
          <div class="space-y-2 text-xs">
            <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400">Integridade JUMBF (I10v)</span>
              <span
                class="font-mono font-bold uppercase"
                [class.text-emerald-400]="c2paAVerified().integrity === 'valid'"
                [class.text-amber-400]="c2paAVerified().integrity === 'structural_only' || c2paAVerified().integrity === 'scanning'"
                [class.text-rose-400]="c2paAVerified().integrity !== 'valid' && c2paAVerified().integrity !== 'structural_only' && c2paAVerified().integrity !== 'scanning'">
                {{ c2paAVerified().integrity }}
              </span>
            </div>
            <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400">Assinatura Digital X.509</span>
              <span
                class="font-mono font-bold uppercase"
                [class.text-emerald-400]="c2paAVerified().signature === 'valid'"
                [class.text-amber-400]="c2paAVerified().signature === 'not_checked_browser'"
                [class.text-rose-400]="c2paAVerified().signature !== 'valid' && c2paAVerified().signature !== 'not_checked_browser'">
                {{ c2paAVerified().signature }}
              </span>
            </div>
            <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400">Hard Binding SHA-256 (I3)</span>
              <span
                class="font-mono font-bold uppercase"
                [class.text-emerald-400]="c2paAVerified().hard_binding === 'match'"
                [class.text-amber-400]="c2paAVerified().hard_binding === 'not_checked'"
                [class.text-rose-400]="c2paAVerified().hard_binding !== 'match' && c2paAVerified().hard_binding !== 'not_checked'">
                {{ c2paAVerified().hard_binding }}
              </span>
            </div>
          </div>

          <!-- Certificate Box -->
          <div class="p-3 bg-slate-950 rounded-xl border border-slate-800 text-[11px] font-mono space-y-1">
            <span class="text-slate-500 block text-[10px]">Cadeia de Certificação X.509</span>
            @if (c2paAManifestDetail(); as detailA) {
              <div class="text-slate-300">Gerador: {{ detailA.claimGenerator }}</div>
              <div class="text-slate-300">Emissor: {{ detailA.certificate.issuer }}</div>
              <div class="text-slate-300">Sujeito: {{ detailA.certificate.subject }}</div>
              <div class="text-slate-400 truncate">S/N: {{ detailA.certificate.serialNumber }}</div>
            } @else if (audioASource() === 'local') {
              <div class="text-amber-300">Manifesto C2PA ausente ou apenas estrutural no áudio local.</div>
            } @else {
              <div class="text-slate-300">Emissor: DigiCert Global Root CA</div>
              <div class="text-slate-300">Sujeito: Arkhe Music Provenance Vault IT</div>
              <div class="text-slate-400 truncate">S/N: 4A:8B:12:F3:99:C2:55:01</div>
            }
          </div>

          <!-- Action buttons -->
          <div class="flex items-center gap-2 pt-2">
            <button
              type="button"
              [disabled]="audioASource() === 'local'"
              (click)="toggleIntegrity.emit('A')"
              class="flex-1 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed text-xs text-slate-200 cursor-pointer">
              Alternar Integridade
            </button>
            <button
              type="button"
              [disabled]="audioASource() === 'local'"
              (click)="toggleTrust.emit('A')"
              class="flex-1 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed text-xs text-slate-200 cursor-pointer">
              Alternar Confiança (I10c)
            </button>
          </div>
        </div>

        <!-- C2PA Target B -->
        <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div class="flex items-center justify-between pb-3 border-b border-slate-800">
            <span class="font-bold text-sm text-amber-400">Manifesto C2PA · Alvo B</span>
            <span
              class="text-xs font-mono px-2 py-0.5 rounded"
              [class.bg-emerald-950]="c2paBVerified().trust === 'trusted'"
              [class.text-emerald-300]="c2paBVerified().trust === 'trusted'"
              [class.bg-rose-950]="c2paBVerified().trust !== 'trusted'"
              [class.text-rose-300]="c2paBVerified().trust !== 'trusted'">
              {{ c2paBVerified().trust }}
            </span>
          </div>

          <!-- Checks -->
          <div class="space-y-2 text-xs">
            <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400">Integridade JUMBF (I10v)</span>
              <span
                class="font-mono font-bold uppercase"
                [class.text-emerald-400]="c2paBVerified().integrity === 'valid'"
                [class.text-amber-400]="c2paBVerified().integrity === 'structural_only' || c2paBVerified().integrity === 'scanning'"
                [class.text-rose-400]="c2paBVerified().integrity !== 'valid' && c2paBVerified().integrity !== 'structural_only' && c2paBVerified().integrity !== 'scanning'">
                {{ c2paBVerified().integrity }}
              </span>
            </div>
            <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400">Assinatura Digital X.509</span>
              <span
                class="font-mono font-bold uppercase"
                [class.text-emerald-400]="c2paBVerified().signature === 'valid'"
                [class.text-amber-400]="c2paBVerified().signature === 'not_checked_browser'"
                [class.text-rose-400]="c2paBVerified().signature !== 'valid' && c2paBVerified().signature !== 'not_checked_browser'">
                {{ c2paBVerified().signature }}
              </span>
            </div>
            <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400">Hard Binding SHA-256 (I3)</span>
              <span
                class="font-mono font-bold uppercase"
                [class.text-emerald-400]="c2paBVerified().hard_binding === 'match'"
                [class.text-amber-400]="c2paBVerified().hard_binding === 'not_checked'"
                [class.text-rose-400]="c2paBVerified().hard_binding !== 'match' && c2paBVerified().hard_binding !== 'not_checked'">
                {{ c2paBVerified().hard_binding }}
              </span>
            </div>
          </div>

          <!-- Certificate Box -->
          <div class="p-3 bg-slate-950 rounded-xl border border-slate-800 text-[11px] font-mono space-y-1">
            <span class="text-slate-500 block text-[10px]">Cadeia de Certificação X.509</span>
            @if (c2paBManifestDetail(); as detailB) {
              <div class="text-slate-300">Gerador: {{ detailB.claimGenerator }}</div>
              <div class="text-slate-300">Emissor: {{ detailB.certificate.issuer }}</div>
              <div class="text-slate-300">Sujeito: {{ detailB.certificate.subject }}</div>
              <div class="text-slate-400 truncate">S/N: {{ detailB.certificate.serialNumber }}</div>
            } @else if (audioBSource() === 'local') {
              <div class="text-amber-300">Manifesto C2PA ausente ou apenas estrutural no áudio local.</div>
            } @else {
              <div class="text-slate-300">Emissor: DigiCert Global Root CA</div>
              <div class="text-slate-300">Sujeito: Deutsche Grammophon Master CA DE</div>
              <div class="text-slate-400 truncate">S/N: 7C:1E:44:A2:81:99:00:BF</div>
            }
          </div>

          <!-- Action buttons -->
          <div class="flex items-center gap-2 pt-2">
            <button
              type="button"
              [disabled]="audioBSource() === 'local'"
              (click)="toggleIntegrity.emit('B')"
              class="flex-1 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed text-xs text-slate-200 cursor-pointer">
              Alternar Integridade
            </button>
            <button
              type="button"
              [disabled]="audioBSource() === 'local'"
              (click)="toggleTrust.emit('B')"
              class="flex-1 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed text-xs text-slate-200 cursor-pointer">
              Alternar Confiança (I10c)
            </button>
          </div>
        </div>
      </div>
    </div>
  `,
})
export class C2paTabComponent {
  readonly appVersion = input.required<string>();
  readonly c2paAVerified = input.required<C2paVerifiedStatus>();
  readonly c2paBVerified = input.required<C2paVerifiedStatus>();
  readonly audioASource = input<'demo' | 'local'>('demo');
  readonly audioBSource = input<'demo' | 'local'>('demo');
  readonly c2paAManifestDetail = input<C2PAManifestDetail | null>(null);
  readonly c2paBManifestDetail = input<C2PAManifestDetail | null>(null);

  readonly toggleIntegrity = output<'A' | 'B'>();
  readonly toggleTrust = output<'A' | 'B'>();
}
