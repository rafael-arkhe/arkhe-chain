import {ChangeDetectionStrategy, Component, inject, input, output, signal} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {C2PAAssertion} from '../models/arkhe.types';
import {C2paInspectState} from '../models/tab-views.types';
import {C2paInspectionStore} from '../services/c2pa-inspection.store';

@Component({
  selector: 'app-c2pa-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    <div class="space-y-4">
      <!-- P0-1 Contract Highlight Banner -->
      <div class="bg-gradient-to-r from-indigo-950/40 to-slate-900 border border-indigo-500/30 rounded-2xl p-4">
        <div class="flex items-start gap-3">
          <div class="w-9 h-9 rounded-xl bg-indigo-500/20 text-indigo-400 flex items-center justify-center shrink-0">
            <mat-icon aria-hidden="true" svgIcon="security"></mat-icon>
          </div>
          <div>
            <h2 class="text-sm font-bold text-white flex flex-wrap items-center gap-2">
              <span>Contrato P0-1 Arkhe Preflight v{{ appVersion() }} · Separação Declarado vs Verificado</span>
              <span class="text-[10px] font-mono bg-indigo-900/60 text-indigo-200 px-2 py-0.5 rounded">Core Contract</span>
            </h2>
            <p class="text-xs text-slate-300 mt-1 leading-relaxed">
              O ledger declara os hashes e identidades dos ativos, mas o motor preflight só valida o selo de segurança com base no resultado verificado emitido pelo leitor C2PA independente.
            </p>
          </div>
        </div>
      </div>

      <!-- 1. Compact Top Verifier Health Strip -->
      <section
        aria-label="Status do verificador C2PA local"
        data-testid="c2pa-verifier-health-strip"
        class="w-full rounded-xl px-4 py-3 border flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        [class.bg-[#151b2b]]="c2paStore.c2paBackendAvailable()"
        [class.border-slate-700/80]="c2paStore.c2paBackendAvailable()"
        [class.bg-amber-950/30]="!c2paStore.c2paBackendAvailable()"
        [class.border-amber-500/40]="!c2paStore.c2paBackendAvailable()">
        @if (c2paStore.c2paBackendAvailable()) {
          <div class="flex flex-wrap items-center gap-2.5 min-w-0">
            <mat-icon class="text-emerald-400 text-[18px] !w-[18px] !h-[18px] shrink-0" aria-hidden="true" svgIcon="check_circle"></mat-icon>
            <span class="text-xs text-slate-300">Verificador C2PA ativo:</span>
            <span
              data-testid="c2pa-verifier-badge"
              class="font-mono text-xs text-slate-100 bg-slate-800/90 px-2.5 py-0.5 rounded-md border border-slate-700">
              {{ c2paStore.c2paVerifierName() || 'encypher-c2pa' }}{{ c2paStore.c2paInstalledVersion() ? ' v' + c2paStore.c2paInstalledVersion() : '' }}
            </span>
          </div>
        } @else {
          <div class="flex items-start gap-2.5 min-w-0 flex-1">
            <mat-icon class="text-amber-400 text-[18px] !w-[18px] !h-[18px] shrink-0 mt-0.5" aria-hidden="true" svgIcon="warning"></mat-icon>
            <div class="min-w-0 space-y-1">
              <div class="flex flex-wrap items-center gap-2">
                <span data-testid="c2pa-verifier-unavailable-badge" class="text-xs font-semibold text-amber-200">
                  Verificador C2PA indisponível
                </span>
                @if (c2paStore.c2paBackendMessage()) {
                  <span class="text-xs text-slate-300">{{ c2paStore.c2paBackendMessage() }}</span>
                }
              </div>
              <p class="text-xs text-slate-300 leading-relaxed">
                {{ c2paStore.c2paBackendRemediation() || 'Instale o verificador canônico com pip install encypher-c2pa ou instale c2patool no PATH.' }}
              </p>
            </div>
          </div>
        }

        <button
          type="button"
          data-testid="c2pa-recheck-verifier-btn"
          [disabled]="c2paStore.isProbingStatus()"
          (click)="recheckVerifier()"
          class="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900/80 hover:bg-slate-800 text-slate-200 hover:text-white text-xs font-medium transition-colors flex items-center gap-1.5 shrink-0 cursor-pointer disabled:opacity-50">
          <mat-icon
            class="text-[16px] !w-[16px] !h-[16px]"
            [class.animate-spin]="c2paStore.isProbingStatus()"
            aria-hidden="true"
            svgIcon="refresh"></mat-icon>
          <span>Verificar novamente</span>
        </button>
      </section>

      <!-- 2. Asymmetric Two-Column Master-Detail Workspace (32% / 68%) -->
      <section class="flex flex-col lg:flex-row gap-4 items-stretch">
        <!-- Left Target Rail (32%) -->
        <aside aria-label="Alvos de inspeção C2PA" class="w-full lg:w-[32%] flex flex-col gap-3">
          <div class="flex items-center justify-between px-1">
            <h3 class="text-sm font-semibold text-slate-100">Alvos de Inspeção</h3>
            <span class="font-mono text-xs text-slate-400">2 alvos</span>
          </div>

          <!-- Target Card A -->
          <button
            type="button"
            data-testid="c2pa-target-card-A"
            [attr.aria-pressed]="c2paStore.activeInspectorTarget() === 'A'"
            (click)="selectTarget('A')"
            class="text-left w-full bg-[#151b2b] rounded-xl p-4 flex flex-col gap-3 transition-colors cursor-pointer"
            [class.border-2]="c2paStore.activeInspectorTarget() === 'A'"
            [class.border-cyan-400]="c2paStore.activeInspectorTarget() === 'A'"
            [class.border]="c2paStore.activeInspectorTarget() !== 'A'"
            [class.border-slate-800]="c2paStore.activeInspectorTarget() !== 'A'"
            [class.hover:border-slate-600]="c2paStore.activeInspectorTarget() !== 'A'">
            <div class="flex items-start justify-between gap-2">
              <div class="flex items-center gap-2 min-w-0">
                <span class="w-2 h-2 rounded-full bg-cyan-400 shrink-0"></span>
                <span class="text-sm font-semibold text-slate-100 truncate">
                  Alvo A · {{ c2paStore.audioAFileName() || 'vivaldi_master.wav' }}
                </span>
              </div>
            </div>

            <div class="flex items-center justify-between gap-2">
              <span
                data-testid="c2pa-target-source-A"
                class="text-xs text-slate-300">
                {{ c2paStore.audioASource() === 'local' ? 'Upload Local' : 'Cenário Demo' }}
              </span>
              <span
                data-testid="c2pa-target-status-A"
                class="px-2.5 py-0.5 rounded-full font-mono text-[11px] uppercase"
                [class]="targetStatusBadgeClass(c2paStore.c2paAInspectState(), c2paStore.c2paAVerified().trust)">
                {{ statusBadgeLabel(c2paStore.c2paAInspectState(), c2paStore.c2paAVerified().trust) }}
              </span>
            </div>

            <div class="pt-2 border-t border-slate-800/80 flex items-center gap-2 flex-wrap">
              <span
                class="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800/90 border border-slate-700/80 font-mono text-[11px]"
                [class]="quickPillColor(c2paStore.c2paAVerified().integrity === 'valid', c2paStore.c2paAVerified().integrity === 'scanning' || c2paStore.c2paAVerified().integrity === 'structural_only')">
                <mat-icon class="text-[14px] !w-[14px] !h-[14px]" aria-hidden="true" [svgIcon]="c2paStore.c2paAVerified().integrity === 'valid' ? 'check' : 'warning'"></mat-icon>
                <span>I10v</span>
              </span>
              <span
                class="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800/90 border border-slate-700/80 font-mono text-[11px]"
                [class]="quickPillColor(c2paStore.c2paAVerified().signature === 'valid', c2paStore.c2paAVerified().signature === 'not_checked_browser')">
                <mat-icon class="text-[14px] !w-[14px] !h-[14px]" aria-hidden="true" [svgIcon]="c2paStore.c2paAVerified().signature === 'valid' ? 'check' : 'warning'"></mat-icon>
                <span>X.509</span>
              </span>
              <span
                class="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800/90 border border-slate-700/80 font-mono text-[11px]"
                [class]="quickPillColor(c2paStore.c2paAVerified().hard_binding === 'match' || c2paStore.c2paAVerified().hard_binding === 'valid', c2paStore.c2paAVerified().hard_binding === 'not_checked')">
                <mat-icon class="text-[14px] !w-[14px] !h-[14px]" aria-hidden="true" [svgIcon]="c2paStore.c2paAVerified().hard_binding === 'match' || c2paStore.c2paAVerified().hard_binding === 'valid' ? 'check' : 'warning'"></mat-icon>
                <span>I3</span>
              </span>
            </div>
          </button>

          <!-- Target Card B -->
          <button
            type="button"
            data-testid="c2pa-target-card-B"
            [attr.aria-pressed]="c2paStore.activeInspectorTarget() === 'B'"
            (click)="selectTarget('B')"
            class="text-left w-full bg-[#151b2b] rounded-xl p-4 flex flex-col gap-3 transition-colors cursor-pointer"
            [class.border-2]="c2paStore.activeInspectorTarget() === 'B'"
            [class.border-amber-400]="c2paStore.activeInspectorTarget() === 'B'"
            [class.border]="c2paStore.activeInspectorTarget() !== 'B'"
            [class.border-slate-800]="c2paStore.activeInspectorTarget() !== 'B'"
            [class.hover:border-slate-600]="c2paStore.activeInspectorTarget() !== 'B'">
            <div class="flex items-start justify-between gap-2">
              <div class="flex items-center gap-2 min-w-0">
                <span class="w-2 h-2 rounded-full bg-amber-400 shrink-0"></span>
                <span class="text-sm font-semibold text-amber-300 truncate">
                  Alvo B · {{ c2paStore.audioBFileName() || 'recomposed_demo.wav' }}
                </span>
              </div>
            </div>

            <div class="flex items-center justify-between gap-2">
              <span
                data-testid="c2pa-target-source-B"
                class="text-xs text-slate-300">
                {{ c2paStore.audioBSource() === 'local' ? 'Upload Local' : 'Cenário Demo' }}
              </span>
              <span
                data-testid="c2pa-target-status-B"
                class="px-2.5 py-0.5 rounded-full font-mono text-[11px] uppercase"
                [class]="targetStatusBadgeClass(c2paStore.c2paBInspectState(), c2paStore.c2paBVerified().trust)">
                {{ statusBadgeLabel(c2paStore.c2paBInspectState(), c2paStore.c2paBVerified().trust) }}
              </span>
            </div>

            <div class="pt-2 border-t border-slate-800/80 flex items-center gap-2 flex-wrap">
              <span
                class="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800/90 border border-slate-700/80 font-mono text-[11px]"
                [class]="quickPillColor(c2paStore.c2paBVerified().integrity === 'valid', c2paStore.c2paBVerified().integrity === 'scanning' || c2paStore.c2paBVerified().integrity === 'structural_only')">
                <mat-icon class="text-[14px] !w-[14px] !h-[14px]" aria-hidden="true" [svgIcon]="c2paStore.c2paBVerified().integrity === 'valid' ? 'check' : 'warning'"></mat-icon>
                <span>I10v</span>
              </span>
              <span
                class="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800/90 border border-slate-700/80 font-mono text-[11px]"
                [class]="quickPillColor(c2paStore.c2paBVerified().signature === 'valid', c2paStore.c2paBVerified().signature === 'not_checked_browser')">
                <mat-icon class="text-[14px] !w-[14px] !h-[14px]" aria-hidden="true" [svgIcon]="c2paStore.c2paBVerified().signature === 'valid' ? 'check' : 'warning'"></mat-icon>
                <span>X.509</span>
              </span>
              <span
                class="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800/90 border border-slate-700/80 font-mono text-[11px]"
                [class]="quickPillColor(c2paStore.c2paBVerified().hard_binding === 'match' || c2paStore.c2paBVerified().hard_binding === 'valid', c2paStore.c2paBVerified().hard_binding === 'not_checked')">
                <mat-icon class="text-[14px] !w-[14px] !h-[14px]" aria-hidden="true" [svgIcon]="c2paStore.c2paBVerified().hard_binding === 'match' || c2paStore.c2paBVerified().hard_binding === 'valid' ? 'check' : 'warning'"></mat-icon>
                <span>I3</span>
              </span>
            </div>
          </button>
        </aside>

        <!-- Right Forensic Detail Panel (68%) -->
        <div
          data-testid="c2pa-detail-panel"
          class="w-full lg:w-[68%] bg-[#151b2b] border border-slate-800 rounded-xl p-5 flex flex-col justify-between gap-5">
          <div class="flex flex-col gap-5">
            <!-- Panel Header -->
            <div class="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-800">
              <div class="flex flex-col gap-1.5 min-w-0">
                <div class="flex flex-wrap items-center gap-2">
                  <span
                    class="px-2 py-0.5 rounded font-mono text-xs border"
                    [class.bg-cyan-500/15]="c2paStore.activeInspectorTarget() === 'A'"
                    [class.text-cyan-300]="c2paStore.activeInspectorTarget() === 'A'"
                    [class.border-cyan-500/30]="c2paStore.activeInspectorTarget() === 'A'"
                    [class.bg-amber-500/15]="c2paStore.activeInspectorTarget() === 'B'"
                    [class.text-amber-300]="c2paStore.activeInspectorTarget() === 'B'"
                    [class.border-amber-500/30]="c2paStore.activeInspectorTarget() === 'B'">
                    Inspetor C2PA · Alvo {{ c2paStore.activeInspectorTarget() }}
                  </span>
                  <span class="font-mono text-sm text-slate-100 truncate">
                    {{ c2paStore.activeFileName() || ('Alvo ' + c2paStore.activeInspectorTarget()) }}
                  </span>
                </div>
                <p class="text-xs text-slate-300">
                  Claim Generator:
                  <span data-testid="c2pa-claim-generator" class="font-mono text-slate-100">
                    {{ c2paStore.activeManifestDetail()?.claimGenerator || 'Não disponível' }}
                  </span>
                </p>
              </div>

              @if (c2paStore.canReinspectActive()) {
                <button
                  type="button"
                  data-testid="c2pa-reinspect-btn"
                  [disabled]="c2paStore.activeInspectState() === 'inspecting'"
                  (click)="reinspectActive()"
                  class="px-3.5 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-slate-100 hover:bg-slate-700 text-xs font-medium transition-colors flex items-center gap-1.5 cursor-pointer disabled:opacity-50">
                  <mat-icon class="text-[18px] !w-[18px] !h-[18px] text-cyan-400" aria-hidden="true" svgIcon="manage_search"></mat-icon>
                  <span>{{ c2paStore.activeInspectState() === 'inspecting' ? 'Inspecionando…' : 'Reinspecionar' }}</span>
                </button>
              }
            </div>

            <!-- a) Horizontal 3-item check strip -->
            <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div class="bg-slate-900/80 border border-slate-800 rounded-lg px-3.5 py-2.5 flex items-center justify-between gap-2">
                <span class="text-xs text-slate-300">Integridade JUMBF (I10v):</span>
                <span
                  data-testid="c2pa-check-integrity"
                  class="px-2 py-0.5 rounded-full font-mono text-[11px] uppercase"
                  [class]="checkPillClass(c2paStore.activeVerifiedStatus().integrity === 'valid', c2paStore.activeVerifiedStatus().integrity === 'structural_only' || c2paStore.activeVerifiedStatus().integrity === 'scanning')">
                  {{ c2paStore.activeVerifiedStatus().integrity }}
                </span>
              </div>
              <div class="bg-slate-900/80 border border-slate-800 rounded-lg px-3.5 py-2.5 flex items-center justify-between gap-2">
                <span class="text-xs text-slate-300">Assinatura X.509:</span>
                <span
                  data-testid="c2pa-check-signature"
                  class="px-2 py-0.5 rounded-full font-mono text-[11px] uppercase"
                  [class]="checkPillClass(c2paStore.activeVerifiedStatus().signature === 'valid', c2paStore.activeVerifiedStatus().signature === 'not_checked_browser')">
                  {{ c2paStore.activeVerifiedStatus().signature }}
                </span>
              </div>
              <div class="bg-slate-900/80 border border-slate-800 rounded-lg px-3.5 py-2.5 flex items-center justify-between gap-2">
                <span class="text-xs text-slate-300">Hard Binding SHA-256:</span>
                <span
                  data-testid="c2pa-check-hard-binding"
                  class="px-2 py-0.5 rounded-full font-mono text-[11px] uppercase"
                  [class]="checkPillClass(c2paStore.activeVerifiedStatus().hard_binding === 'match' || c2paStore.activeVerifiedStatus().hard_binding === 'valid', c2paStore.activeVerifiedStatus().hard_binding === 'not_checked')">
                  {{ c2paStore.activeVerifiedStatus().hard_binding }}
                </span>
              </div>
            </div>

            <!-- b) Cadeia de Certificação X.509 Table -->
            <div class="flex flex-col gap-2.5">
              <div class="flex items-center justify-between">
                <h3 class="text-sm font-semibold text-slate-100">Cadeia de Certificação X.509</h3>
                <span
                  data-testid="c2pa-active-trust-badge"
                  class="text-[11px] font-mono px-2 py-0.5 rounded uppercase"
                  [class]="checkPillClass(c2paStore.activeVerifiedStatus().trust === 'trusted', c2paStore.activeVerifiedStatus().trust === 'not_checked_cli_required')">
                  {{ c2paStore.activeVerifiedStatus().trust || 'untrusted' }}
                </span>
              </div>

              @if (c2paStore.activeManifestDetail(); as detail) {
                <div data-testid="c2pa-certificate-table" class="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
                  <table class="w-full text-left border-collapse">
                    <tbody class="divide-y divide-slate-800/80">
                      <tr>
                        <th scope="row" class="px-4 py-2.5 w-44 text-xs font-normal text-slate-300 bg-slate-950/40">Emissor</th>
                        <td data-testid="c2pa-cert-issuer" class="px-4 py-2.5 font-mono text-xs text-slate-100 break-words">
                          {{ detail.certificate.issuer || '—' }}
                        </td>
                      </tr>
                      <tr>
                        <th scope="row" class="px-4 py-2.5 text-xs font-normal text-slate-300 bg-slate-950/40">Sujeito</th>
                        <td data-testid="c2pa-cert-subject" class="px-4 py-2.5 font-mono text-xs text-slate-100 break-words">
                          {{ detail.certificate.subject || '—' }}
                        </td>
                      </tr>
                      <tr>
                        <th scope="row" class="px-4 py-2.5 text-xs font-normal text-slate-300 bg-slate-950/40">S/N</th>
                        <td data-testid="c2pa-cert-serial" class="px-4 py-2.5 font-mono text-xs text-slate-100 break-all">
                          {{ detail.certificate.serialNumber || '—' }}
                        </td>
                      </tr>
                      <tr>
                        <th scope="row" class="px-4 py-2.5 text-xs font-normal text-slate-300 bg-slate-950/40">Validade</th>
                        <td data-testid="c2pa-cert-validity" class="px-4 py-2.5 font-mono text-xs text-slate-100">
                          {{ detail.certificate.validFrom || '—' }} → {{ detail.certificate.validTo || '—' }}
                        </td>
                      </tr>
                      <tr>
                        <th scope="row" class="px-4 py-2.5 text-xs font-normal text-slate-300 bg-slate-950/40">Fingerprint SHA-256</th>
                        <td data-testid="c2pa-cert-fingerprint" class="px-4 py-2.5 font-mono text-xs text-cyan-300 break-all">
                          {{ detail.certificate.fingerprintSha256 || '—' }}
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              } @else {
                <div
                  data-testid="c2pa-certificate-empty"
                  class="bg-slate-900/60 border border-slate-800 rounded-lg p-4 text-xs text-slate-300">
                  @if (c2paStore.activeInspectState() === 'inspecting') {
                    Inspecionando cadeia de certificação X.509 no verificador local…
                  } @else if (c2paStore.activeInspectState() === 'unavailable') {
                    Nenhum certificado X.509 verificado. Instale um verificador C2PA local para inspecionar a cadeia criptográfica completa.
                  } @else {
                    Nenhum certificado X.509 encontrado neste manifesto C2PA.
                  }
                </div>
              }
            </div>

            <!-- c) Asserções C2PA Accordion List -->
            <div class="flex flex-col gap-2.5">
              <h3 class="text-sm font-semibold text-slate-100">
                Asserções C2PA ({{ c2paStore.activeManifestDetail()?.assertions?.length || 0 }})
              </h3>

              @if (c2paStore.activeManifestDetail()?.assertions; as assertions) {
                @if (assertions.length > 0) {
                  <div class="flex flex-col gap-2">
                    @for (assertion of assertions; track assertion.label + '-' + $index) {
                      <div class="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
                        <button
                          type="button"
                          [attr.data-testid]="'c2pa-assertion-toggle-' + $index"
                          [attr.aria-expanded]="isAssertionExpanded($index)"
                          (click)="toggleAssertion($index)"
                          class="w-full px-4 py-2.5 flex items-center justify-between text-left hover:bg-slate-800/80 transition-colors cursor-pointer">
                          <div class="flex items-center gap-2.5 min-w-0">
                            <mat-icon
                              class="text-[18px] !w-[18px] !h-[18px] shrink-0"
                              [class.text-cyan-400]="isAssertionExpanded($index)"
                              [class.text-slate-300]="!isAssertionExpanded($index)"
                              aria-hidden="true"
                              [svgIcon]="assertionIcon(assertion.label)"></mat-icon>
                            <span class="font-mono text-xs text-slate-100 truncate">{{ assertion.label }}</span>
                          </div>
                          <mat-icon
                            class="text-[18px] !w-[18px] !h-[18px] text-slate-300 transition-transform"
                            [class.rotate-180]="isAssertionExpanded($index)"
                            aria-hidden="true"
                            svgIcon="expand_more"></mat-icon>
                        </button>

                        @if (isAssertionExpanded($index)) {
                          <div
                            [attr.data-testid]="'c2pa-assertion-body-' + $index"
                            class="px-4 py-3 border-t border-slate-800 bg-slate-950/70">
                            <pre class="font-mono text-[11px] text-slate-200 whitespace-pre-wrap break-all overflow-x-auto">{{ formatAssertionData(assertion) }}</pre>
                          </div>
                        }
                      </div>
                    }
                  </div>
                } @else {
                  <div class="bg-slate-900/60 border border-slate-800 rounded-lg p-4 text-xs text-slate-300">
                    Nenhuma asserção C2PA declarada neste manifesto.
                  </div>
                }
              } @else {
                <div class="bg-slate-900/60 border border-slate-800 rounded-lg p-4 text-xs text-slate-300">
                  Nenhuma asserção C2PA carregada para este alvo.
                </div>
              }
            </div>
          </div>

          <!-- Footer: Demo-Only Simulation Controls vs Local Upload Lock -->
          @if (c2paStore.activeSource() === 'demo') {
            <div
              data-testid="c2pa-demo-controls"
              class="pt-4 border-t border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div class="flex items-center gap-2 text-xs text-slate-300">
                <span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono text-[11px] text-cyan-300">
                  Simulação Demo
                </span>
                <span>Alternar cenários de ataque para Alvo {{ c2paStore.activeInspectorTarget() }}:</span>
              </div>
              <div class="flex items-center gap-2">
                <button
                  type="button"
                  data-testid="c2pa-toggle-integrity-btn"
                  (click)="toggleIntegrity.emit(c2paStore.activeInspectorTarget())"
                  class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-100 cursor-pointer transition-colors">
                  Alternar Integridade
                </button>
                <button
                  type="button"
                  data-testid="c2pa-toggle-trust-btn"
                  (click)="toggleTrust.emit(c2paStore.activeInspectorTarget())"
                  class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-100 cursor-pointer transition-colors">
                  Alternar Confiança (I10c)
                </button>
              </div>
            </div>
          } @else {
            <div
              data-testid="c2pa-local-controls-locked"
              class="pt-3 border-t border-slate-800/80 flex items-center gap-2 text-slate-300">
              <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-slate-300" aria-hidden="true" svgIcon="lock"></mat-icon>
              <span class="text-xs">Controles de simulação ocultos e bloqueados para arquivos locais</span>
            </div>
          }
        </div>
      </section>
    </div>
  `,
})
export class C2paTabComponent {
  readonly c2paStore = inject(C2paInspectionStore);
  readonly appVersion = input.required<string>();

  readonly toggleIntegrity = output<'A' | 'B'>();
  readonly toggleTrust = output<'A' | 'B'>();

  readonly expandedAssertions = signal<ReadonlySet<number>>(new Set([0]));

  selectTarget(target: 'A' | 'B'): void {
    this.c2paStore.selectInspectorTarget(target);
    this.expandedAssertions.set(new Set([0]));
  }

  toggleAssertion(index: number): void {
    this.expandedAssertions.update(prev => {
      const next = new Set(prev);
      if (next.has(index)) {
        next.delete(index);
      } else {
        next.add(index);
      }
      return next;
    });
  }

  isAssertionExpanded(index: number): boolean {
    return this.expandedAssertions().has(index);
  }

  recheckVerifier(): void {
    void this.c2paStore.probeBackendStatus({forceRefresh: true});
  }

  reinspectActive(): void {
    void this.c2paStore.reinspectTarget(this.c2paStore.activeInspectorTarget());
  }

  assertionIcon(label: string): string {
    const lower = label.toLowerCase();
    if (lower.includes('hash')) return 'fingerprint';
    if (lower.includes('creativework') || lower.includes('schema')) return 'description';
    return 'data_object';
  }

  formatAssertionData(assertion: C2PAAssertion): string {
    try {
      return JSON.stringify(assertion.data, null, 2);
    } catch {
      return String(assertion.data);
    }
  }

  statusBadgeLabel(state: C2paInspectState, trust?: string): string {
    switch (state) {
      case 'verified':
        return 'VERIFICADO';
      case 'inspecting':
        return 'INSPECIONANDO…';
      case 'unavailable':
        return 'INDISPONÍVEL';
      case 'failed':
        return 'FALHA';
      case 'demo':
      default:
        return (trust || 'DEMO').toUpperCase();
    }
  }

  targetStatusBadgeClass(state: C2paInspectState, trust?: string): string {
    if (state === 'verified' || (state === 'demo' && trust === 'trusted')) {
      return 'bg-emerald-500/15 text-emerald-300';
    }
    if (state === 'inspecting' || state === 'unavailable' || trust === 'untrusted_self_signed') {
      return 'bg-amber-500/15 text-amber-300';
    }
    return 'bg-rose-500/15 text-rose-300';
  }

  quickPillColor(isOk: boolean, isWarn: boolean): string {
    if (isOk) return 'text-emerald-300';
    if (isWarn) return 'text-amber-300';
    return 'text-rose-300';
  }

  checkPillClass(isOk: boolean, isWarn: boolean): string {
    if (isOk) return 'bg-emerald-500/15 text-emerald-300';
    if (isWarn) return 'bg-amber-500/15 text-amber-300';
    return 'bg-rose-500/15 text-rose-300';
  }
}
