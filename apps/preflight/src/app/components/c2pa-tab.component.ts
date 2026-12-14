import {ChangeDetectionStrategy, Component, computed, inject, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {C2PACertificate, C2PAManifestDetail} from '../models/arkhe.types';
import {C2paInspectState, C2paVerifiedStatus} from '../models/tab-views.types';
import {C2paProvenanceStore} from '../services/c2pa-provenance.store';
import {C2paAlertBannerComponent} from './c2pa-alert-banner.component';

@Component({
  selector: 'app-c2pa-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, C2paAlertBannerComponent],
  template: `
    <div class="space-y-6">
      <!-- Shared Dismissible Error & Remediation Banners -->
      <app-c2pa-alert-banner />

      <!-- P0-1 Contract Highlight Banner + Local Verifier Chip -->
      <section class="rounded-2xl bg-gradient-to-r from-indigo-950/40 to-slate-900 border border-indigo-500/30 px-5 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div class="flex items-start gap-3 min-w-0">
          <div class="w-9 h-9 rounded-xl bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 flex items-center justify-center shrink-0">
            <mat-icon aria-hidden="true" svgIcon="policy"></mat-icon>
          </div>
          <div class="min-w-0">
            <h2 class="text-sm font-bold text-white flex flex-wrap items-center gap-2">
              <span>Contrato P0-1 Arkhe Preflight v{{ appVersion() }} · Separação Declarado vs Verificado</span>
              <span class="text-[10px] font-mono bg-indigo-900/60 text-indigo-200 px-2 py-0.5 rounded">Core Contract</span>
            </h2>
            <p class="text-xs text-slate-300 mt-1 leading-relaxed">
              Inspeção criptográfica independente de manifestos C2PA e assinaturas X.509 sem alteração de estado local. O motor valida o selo apenas com base no resultado emitido pelo verificador independente.
            </p>
          </div>
        </div>

        <div
          data-testid="c2pa-verifier-chip"
          class="flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-950/80 border shrink-0 self-start lg:self-center text-xs font-mono"
          [class.border-emerald-500/40]="backendAvailable()"
          [class.border-amber-500/45]="!backendAvailable()">
          <mat-icon
            class="text-[16px] !w-[16px] !h-[16px]"
            aria-hidden="true"
            [class.text-emerald-400]="backendAvailable()"
            [class.text-amber-400]="!backendAvailable()"
            [svgIcon]="backendAvailable() ? 'check_circle' : 'warning'"></mat-icon>
          @if (backendAvailable()) {
            <span class="text-slate-300">
              Verificador local:
              <span class="text-white font-semibold">
                {{ verifierName() }}{{ installedVersion() ? ' ' + installedVersion() : '' }}
              </span>
            </span>
          } @else {
            <span class="text-amber-200 font-medium">Verificador local indisponível</span>
          }
        </div>
      </section>

      <!-- C2PA Target A & B Cards -->
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <!-- C2PA Target A -->
        <article class="bg-slate-900/70 border border-slate-800 rounded-2xl flex flex-col overflow-hidden">
          <div class="h-1 w-full bg-cyan-500"></div>
          <div class="p-5 flex flex-col gap-4 flex-1">
            <!-- Header -->
            <div class="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div class="flex items-center gap-2 shrink-0">
                <mat-icon class="text-[20px] text-cyan-400" aria-hidden="true" svgIcon="audio_file"></mat-icon>
                <span class="font-bold text-sm text-cyan-400">Manifesto C2PA · Alvo A</span>
              </div>
              <div class="flex flex-wrap items-center gap-1.5">
                <span
                  data-testid="c2pa-source-badge-A"
                  class="text-[11px] font-mono px-2 py-0.5 rounded-full border flex items-center gap-1.5"
                  [class.bg-emerald-950/60]="sourceBadgeTone('A') === 'ok'"
                  [class.border-emerald-500/40]="sourceBadgeTone('A') === 'ok'"
                  [class.text-emerald-300]="sourceBadgeTone('A') === 'ok'"
                  [class.bg-amber-950/60]="sourceBadgeTone('A') === 'warn'"
                  [class.border-amber-500/40]="sourceBadgeTone('A') === 'warn'"
                  [class.text-amber-300]="sourceBadgeTone('A') === 'warn'"
                  [class.bg-rose-950/60]="sourceBadgeTone('A') === 'fail'"
                  [class.border-rose-500/40]="sourceBadgeTone('A') === 'fail'"
                  [class.text-rose-300]="sourceBadgeTone('A') === 'fail'"
                  [class.bg-slate-950/70]="sourceBadgeTone('A') === 'neutral'"
                  [class.border-slate-700]="sourceBadgeTone('A') === 'neutral'"
                  [class.text-slate-300]="sourceBadgeTone('A') === 'neutral'">
                  <span
                    class="w-1.5 h-1.5 rounded-full"
                    [class.bg-emerald-400]="sourceBadgeTone('A') === 'ok'"
                    [class.bg-amber-400]="sourceBadgeTone('A') === 'warn'"
                    [class.bg-rose-400]="sourceBadgeTone('A') === 'fail'"
                    [class.bg-slate-400]="sourceBadgeTone('A') === 'neutral'"></span>
                  <span>{{ sourceBadgeLabel('A') }}</span>
                </span>
                <span
                  data-testid="c2pa-trust-badge-A"
                  class="text-xs font-mono px-2 py-0.5 rounded"
                  [class.bg-emerald-950]="statusA().trust === 'trusted'"
                  [class.text-emerald-300]="statusA().trust === 'trusted'"
                  [class.bg-rose-950]="statusA().trust !== 'trusted'"
                  [class.text-rose-300]="statusA().trust !== 'trusted'">
                  {{ statusA().trust }}
                </span>
              </div>
            </div>

            <!-- Three Check Rows -->
            <div class="space-y-2 text-xs">
              <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                <span class="text-slate-400">Integridade JUMBF (I10v):</span>
                <span
                  class="font-mono font-bold uppercase"
                  [class.text-emerald-400]="statusA().integrity === 'valid'"
                  [class.text-amber-400]="statusA().integrity === 'structural_only' || statusA().integrity === 'scanning'"
                  [class.text-rose-400]="statusA().integrity !== 'valid' && statusA().integrity !== 'structural_only' && statusA().integrity !== 'scanning'">
                  {{ statusA().integrity }}
                </span>
              </div>
              <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                <span class="text-slate-400">Assinatura Digital X.509:</span>
                <span
                  class="font-mono font-bold uppercase"
                  [class.text-emerald-400]="statusA().signature === 'valid'"
                  [class.text-amber-400]="statusA().signature === 'not_checked_browser'"
                  [class.text-rose-400]="statusA().signature !== 'valid' && statusA().signature !== 'not_checked_browser'">
                  {{ statusA().signature }}
                </span>
              </div>
              <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                <span class="text-slate-400">Hard Binding SHA-256 (I3):</span>
                <span
                  class="font-mono font-bold uppercase"
                  [class.text-emerald-400]="statusA().hard_binding === 'match' || statusA().hard_binding === 'valid'"
                  [class.text-amber-400]="statusA().hard_binding === 'not_checked'"
                  [class.text-rose-400]="statusA().hard_binding !== 'match' && statusA().hard_binding !== 'valid' && statusA().hard_binding !== 'not_checked'">
                  {{ statusA().hard_binding }}
                </span>
              </div>
            </div>

            <!-- Dynamic X.509 Certificate Box -->
            <div
              data-testid="c2pa-cert-box-A"
              class="p-4 bg-slate-950 rounded-xl border border-slate-800 text-xs flex flex-col gap-2.5 flex-1 justify-center">
              <div class="flex items-center justify-between gap-2 text-[11px] font-semibold text-slate-300 uppercase tracking-wider">
                <div class="flex items-center gap-2">
                  @if (inspectStateA() === 'inspecting') {
                    <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-amber-400" aria-hidden="true" svgIcon="hourglass_top"></mat-icon>
                  } @else if (certA(); as _) {
                    <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-cyan-400" aria-hidden="true" svgIcon="verified_user"></mat-icon>
                  } @else {
                    <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-rose-400" aria-hidden="true" svgIcon="gpp_bad"></mat-icon>
                  }
                  <span>Cadeia de Certificação X.509</span>
                </div>
                @if (manifestA(); as detailA) {
                  <span class="text-[10px] font-mono normal-case text-cyan-300">{{ detailA.assertions.length }} asserção(ões)</span>
                }
              </div>

              @if (inspectStateA() === 'inspecting') {
                <div data-testid="c2pa-cert-inspecting-A" class="py-2 flex items-center gap-2 text-amber-200">
                  <mat-icon class="text-[18px] !w-[18px] !h-[18px] text-amber-400 shrink-0" aria-hidden="true" svgIcon="hourglass_top"></mat-icon>
                  <span>Inspecionando cadeia de certificação X.509 no verificador local…</span>
                </div>
              } @else if (certA(); as cert) {
                <div data-testid="c2pa-cert-summary-A" class="grid grid-cols-1 gap-1.5 text-[11px] font-mono">
                  <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
                    <span class="text-slate-400 shrink-0">Emissor:</span>
                    <span class="text-slate-200 sm:text-right break-all">{{ cert.issuer || 'Não informado' }}</span>
                  </div>
                  <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
                    <span class="text-slate-400 shrink-0">Sujeito:</span>
                    <span class="text-slate-200 sm:text-right break-all">{{ cert.subject || 'Não informado' }}</span>
                  </div>
                  @if (cert.serialNumber) {
                    <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
                      <span class="text-slate-400 shrink-0">S/N:</span>
                      <span class="text-slate-200 sm:text-right break-all">{{ cert.serialNumber }}</span>
                    </div>
                  }
                  @if (formatValidity(cert.validFrom, cert.validTo); as validity) {
                    <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
                      <span class="text-slate-400 shrink-0">Validade:</span>
                      <span class="text-slate-200 sm:text-right">{{ validity }}</span>
                    </div>
                  }
                  @if (cert.fingerprintSha256) {
                    <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
                      <span class="text-slate-400 shrink-0">Fingerprint SHA-256:</span>
                      <span class="text-slate-300 sm:text-right break-all">{{ cert.fingerprintSha256 }}</span>
                    </div>
                  }
                  @if (manifestA()?.claimGenerator; as generatorA) {
                    <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
                      <span class="text-slate-400 shrink-0">Gerador:</span>
                      <span class="text-slate-300 sm:text-right break-all">{{ generatorA }}</span>
                    </div>
                  }
                </div>
              } @else if (inspectStateA() === 'unavailable' || (audioASource() === 'local' && !backendAvailable())) {
                <div data-testid="c2pa-cert-unavailable-A" class="py-2 flex items-center gap-2 text-amber-200">
                  <mat-icon class="text-[18px] !w-[18px] !h-[18px] text-amber-400 shrink-0" aria-hidden="true" svgIcon="warning"></mat-icon>
                  <span>Nenhuma cadeia X.509 verificada: verificador C2PA local indisponível.</span>
                </div>
              } @else {
                <div data-testid="c2pa-cert-missing-A" class="py-2 flex items-center gap-2 text-slate-300">
                  <mat-icon class="text-[18px] !w-[18px] !h-[18px] text-slate-400 shrink-0" aria-hidden="true" svgIcon="error_outline"></mat-icon>
                  <span>Nenhum certificado X.509 encontrado neste arquivo de áudio.</span>
                </div>
              }
            </div>

            <!-- Action buttons -->
            <div class="mt-auto pt-2 flex flex-col gap-2">
              <button
                type="button"
                data-testid="c2pa-open-drawer-A"
                (click)="c2paStore.openInspector('A')"
                class="w-full py-2 px-3 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-xs font-semibold text-cyan-200 flex items-center justify-center gap-1.5 transition-colors cursor-pointer">
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="policy"></mat-icon>
                <span>Inspecionar Manifesto Completo</span>
              </button>
              <div class="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  data-testid="c2pa-toggle-integrity-A"
                  [disabled]="audioASource() === 'local'"
                  (click)="onToggleIntegrity('A')"
                  class="flex-1 min-w-[150px] py-2 px-3 rounded-xl text-xs font-medium border transition-colors"
                  [class.bg-slate-800]="audioASource() === 'demo'"
                  [class.hover:bg-slate-700]="audioASource() === 'demo'"
                  [class.border-slate-700]="audioASource() === 'demo'"
                  [class.text-slate-200]="audioASource() === 'demo'"
                  [class.cursor-pointer]="audioASource() === 'demo'"
                  [class.bg-slate-900]="audioASource() === 'local'"
                  [class.border-slate-800]="audioASource() === 'local'"
                  [class.text-slate-400]="audioASource() === 'local'"
                  [class.opacity-50]="audioASource() === 'local'"
                  [class.cursor-not-allowed]="audioASource() === 'local'">
                  Alternar Integridade
                </button>
                <button
                  type="button"
                  data-testid="c2pa-toggle-trust-A"
                  [disabled]="audioASource() === 'local'"
                  (click)="onToggleTrust('A')"
                  class="flex-1 min-w-[150px] py-2 px-3 rounded-xl text-xs font-medium border transition-colors"
                  [class.bg-slate-800]="audioASource() === 'demo'"
                  [class.hover:bg-slate-700]="audioASource() === 'demo'"
                  [class.border-slate-700]="audioASource() === 'demo'"
                  [class.text-slate-200]="audioASource() === 'demo'"
                  [class.cursor-pointer]="audioASource() === 'demo'"
                  [class.bg-slate-900]="audioASource() === 'local'"
                  [class.border-slate-800]="audioASource() === 'local'"
                  [class.text-slate-400]="audioASource() === 'local'"
                  [class.opacity-50]="audioASource() === 'local'"
                  [class.cursor-not-allowed]="audioASource() === 'local'">
                  Alternar Confiança (I10c)
                </button>
              </div>
              @if (audioASource() === 'local') {
                <p
                  data-testid="c2pa-local-lock-badge-A"
                  class="text-[11px] text-slate-400 flex items-center gap-1.5">
                  <mat-icon class="text-[14px] !w-[14px] !h-[14px] text-slate-400 shrink-0" aria-hidden="true" svgIcon="lock"></mat-icon>
                  <span>Alternância manual bloqueada para uploads locais · Apenas cenários de demonstração</span>
                </p>
              }
            </div>
          </div>
        </article>

        <!-- C2PA Target B -->
        <article class="bg-slate-900/70 border border-slate-800 rounded-2xl flex flex-col overflow-hidden">
          <div class="h-1 w-full bg-amber-400"></div>
          <div class="p-5 flex flex-col gap-4 flex-1">
            <!-- Header -->
            <div class="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div class="flex items-center gap-2 shrink-0">
                <mat-icon class="text-[20px] text-amber-400" aria-hidden="true" svgIcon="audio_file"></mat-icon>
                <span class="font-bold text-sm text-amber-400">Manifesto C2PA · Alvo B</span>
              </div>
              <div class="flex flex-wrap items-center gap-1.5">
                <span
                  data-testid="c2pa-source-badge-B"
                  class="text-[11px] font-mono px-2 py-0.5 rounded-full border flex items-center gap-1.5"
                  [class.bg-emerald-950/60]="sourceBadgeTone('B') === 'ok'"
                  [class.border-emerald-500/40]="sourceBadgeTone('B') === 'ok'"
                  [class.text-emerald-300]="sourceBadgeTone('B') === 'ok'"
                  [class.bg-amber-950/60]="sourceBadgeTone('B') === 'warn'"
                  [class.border-amber-500/40]="sourceBadgeTone('B') === 'warn'"
                  [class.text-amber-300]="sourceBadgeTone('B') === 'warn'"
                  [class.bg-rose-950/60]="sourceBadgeTone('B') === 'fail'"
                  [class.border-rose-500/40]="sourceBadgeTone('B') === 'fail'"
                  [class.text-rose-300]="sourceBadgeTone('B') === 'fail'"
                  [class.bg-slate-950/70]="sourceBadgeTone('B') === 'neutral'"
                  [class.border-slate-700]="sourceBadgeTone('B') === 'neutral'"
                  [class.text-slate-300]="sourceBadgeTone('B') === 'neutral'">
                  <span
                    class="w-1.5 h-1.5 rounded-full"
                    [class.bg-emerald-400]="sourceBadgeTone('B') === 'ok'"
                    [class.bg-amber-400]="sourceBadgeTone('B') === 'warn'"
                    [class.bg-rose-400]="sourceBadgeTone('B') === 'fail'"
                    [class.bg-slate-400]="sourceBadgeTone('B') === 'neutral'"></span>
                  <span>{{ sourceBadgeLabel('B') }}</span>
                </span>
                <span
                  data-testid="c2pa-trust-badge-B"
                  class="text-xs font-mono px-2 py-0.5 rounded"
                  [class.bg-emerald-950]="statusB().trust === 'trusted'"
                  [class.text-emerald-300]="statusB().trust === 'trusted'"
                  [class.bg-rose-950]="statusB().trust !== 'trusted'"
                  [class.text-rose-300]="statusB().trust !== 'trusted'">
                  {{ statusB().trust }}
                </span>
              </div>
            </div>

            <!-- Three Check Rows -->
            <div class="space-y-2 text-xs">
              <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                <span class="text-slate-400">Integridade JUMBF (I10v):</span>
                <span
                  class="font-mono font-bold uppercase"
                  [class.text-emerald-400]="statusB().integrity === 'valid'"
                  [class.text-amber-400]="statusB().integrity === 'structural_only' || statusB().integrity === 'scanning'"
                  [class.text-rose-400]="statusB().integrity !== 'valid' && statusB().integrity !== 'structural_only' && statusB().integrity !== 'scanning'">
                  {{ statusB().integrity }}
                </span>
              </div>
              <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                <span class="text-slate-400">Assinatura Digital X.509:</span>
                <span
                  class="font-mono font-bold uppercase"
                  [class.text-emerald-400]="statusB().signature === 'valid'"
                  [class.text-amber-400]="statusB().signature === 'not_checked_browser'"
                  [class.text-rose-400]="statusB().signature !== 'valid' && statusB().signature !== 'not_checked_browser'">
                  {{ statusB().signature }}
                </span>
              </div>
              <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                <span class="text-slate-400">Hard Binding SHA-256 (I3):</span>
                <span
                  class="font-mono font-bold uppercase"
                  [class.text-emerald-400]="statusB().hard_binding === 'match' || statusB().hard_binding === 'valid'"
                  [class.text-amber-400]="statusB().hard_binding === 'not_checked'"
                  [class.text-rose-400]="statusB().hard_binding !== 'match' && statusB().hard_binding !== 'valid' && statusB().hard_binding !== 'not_checked'">
                  {{ statusB().hard_binding }}
                </span>
              </div>
            </div>

            <!-- Dynamic X.509 Certificate Box -->
            <div
              data-testid="c2pa-cert-box-B"
              class="p-4 bg-slate-950 rounded-xl border border-slate-800 text-xs flex flex-col gap-2.5 flex-1 justify-center">
              <div class="flex items-center justify-between gap-2 text-[11px] font-semibold text-slate-300 uppercase tracking-wider">
                <div class="flex items-center gap-2">
                  @if (inspectStateB() === 'inspecting') {
                    <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-amber-400" aria-hidden="true" svgIcon="hourglass_top"></mat-icon>
                  } @else if (certB(); as _) {
                    <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-amber-400" aria-hidden="true" svgIcon="verified_user"></mat-icon>
                  } @else {
                    <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-rose-400" aria-hidden="true" svgIcon="gpp_bad"></mat-icon>
                  }
                  <span>Cadeia de Certificação X.509</span>
                </div>
                @if (manifestB(); as detailB) {
                  <span class="text-[10px] font-mono normal-case text-amber-300">{{ detailB.assertions.length }} asserção(ões)</span>
                }
              </div>

              @if (inspectStateB() === 'inspecting') {
                <div data-testid="c2pa-cert-inspecting-B" class="py-2 flex items-center gap-2 text-amber-200">
                  <mat-icon class="text-[18px] !w-[18px] !h-[18px] text-amber-400 shrink-0" aria-hidden="true" svgIcon="hourglass_top"></mat-icon>
                  <span>Inspecionando cadeia de certificação X.509 no verificador local…</span>
                </div>
              } @else if (certB(); as cert) {
                <div data-testid="c2pa-cert-summary-B" class="grid grid-cols-1 gap-1.5 text-[11px] font-mono">
                  <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
                    <span class="text-slate-400 shrink-0">Emissor:</span>
                    <span class="text-slate-200 sm:text-right break-all">{{ cert.issuer || 'Não informado' }}</span>
                  </div>
                  <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
                    <span class="text-slate-400 shrink-0">Sujeito:</span>
                    <span class="text-slate-200 sm:text-right break-all">{{ cert.subject || 'Não informado' }}</span>
                  </div>
                  @if (cert.serialNumber) {
                    <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
                      <span class="text-slate-400 shrink-0">S/N:</span>
                      <span class="text-slate-200 sm:text-right break-all">{{ cert.serialNumber }}</span>
                    </div>
                  }
                  @if (formatValidity(cert.validFrom, cert.validTo); as validity) {
                    <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
                      <span class="text-slate-400 shrink-0">Validade:</span>
                      <span class="text-slate-200 sm:text-right">{{ validity }}</span>
                    </div>
                  }
                  @if (cert.fingerprintSha256) {
                    <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
                      <span class="text-slate-400 shrink-0">Fingerprint SHA-256:</span>
                      <span class="text-slate-300 sm:text-right break-all">{{ cert.fingerprintSha256 }}</span>
                    </div>
                  }
                  @if (manifestB()?.claimGenerator; as generatorB) {
                    <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
                      <span class="text-slate-400 shrink-0">Gerador:</span>
                      <span class="text-slate-300 sm:text-right break-all">{{ generatorB }}</span>
                    </div>
                  }
                </div>
              } @else if (inspectStateB() === 'unavailable' || (audioBSource() === 'local' && !backendAvailable())) {
                <div data-testid="c2pa-cert-unavailable-B" class="py-2 flex items-center gap-2 text-amber-200">
                  <mat-icon class="text-[18px] !w-[18px] !h-[18px] text-amber-400 shrink-0" aria-hidden="true" svgIcon="warning"></mat-icon>
                  <span>Nenhuma cadeia X.509 verificada: verificador C2PA local indisponível.</span>
                </div>
              } @else {
                <div data-testid="c2pa-cert-missing-B" class="py-2 flex items-center gap-2 text-slate-300">
                  <mat-icon class="text-[18px] !w-[18px] !h-[18px] text-slate-400 shrink-0" aria-hidden="true" svgIcon="error_outline"></mat-icon>
                  <span>Nenhum certificado X.509 encontrado neste arquivo de áudio.</span>
                </div>
              }
            </div>

            <!-- Action buttons -->
            <div class="mt-auto pt-2 flex flex-col gap-2">
              <button
                type="button"
                data-testid="c2pa-open-drawer-B"
                (click)="c2paStore.openInspector('B')"
                class="w-full py-2 px-3 rounded-xl bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-xs font-semibold text-amber-200 flex items-center justify-center gap-1.5 transition-colors cursor-pointer">
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="policy"></mat-icon>
                <span>Inspecionar Manifesto Completo</span>
              </button>
              <div class="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  data-testid="c2pa-toggle-integrity-B"
                  [disabled]="audioBSource() === 'local'"
                  (click)="onToggleIntegrity('B')"
                  class="flex-1 min-w-[150px] py-2 px-3 rounded-xl text-xs font-medium border transition-colors"
                  [class.bg-slate-800]="audioBSource() === 'demo'"
                  [class.hover:bg-slate-700]="audioBSource() === 'demo'"
                  [class.border-slate-700]="audioBSource() === 'demo'"
                  [class.text-slate-200]="audioBSource() === 'demo'"
                  [class.cursor-pointer]="audioBSource() === 'demo'"
                  [class.bg-slate-900]="audioBSource() === 'local'"
                  [class.border-slate-800]="audioBSource() === 'local'"
                  [class.text-slate-400]="audioBSource() === 'local'"
                  [class.opacity-50]="audioBSource() === 'local'"
                  [class.cursor-not-allowed]="audioBSource() === 'local'">
                  Alternar Integridade
                </button>
                <button
                  type="button"
                  data-testid="c2pa-toggle-trust-B"
                  [disabled]="audioBSource() === 'local'"
                  (click)="onToggleTrust('B')"
                  class="flex-1 min-w-[150px] py-2 px-3 rounded-xl text-xs font-medium border transition-colors"
                  [class.bg-slate-800]="audioBSource() === 'demo'"
                  [class.hover:bg-slate-700]="audioBSource() === 'demo'"
                  [class.border-slate-700]="audioBSource() === 'demo'"
                  [class.text-slate-200]="audioBSource() === 'demo'"
                  [class.cursor-pointer]="audioBSource() === 'demo'"
                  [class.bg-slate-900]="audioBSource() === 'local'"
                  [class.border-slate-800]="audioBSource() === 'local'"
                  [class.text-slate-400]="audioBSource() === 'local'"
                  [class.opacity-50]="audioBSource() === 'local'"
                  [class.cursor-not-allowed]="audioBSource() === 'local'">
                  Alternar Confiança (I10c)
                </button>
              </div>
              @if (audioBSource() === 'local') {
                <p
                  data-testid="c2pa-local-lock-badge-B"
                  class="text-[11px] text-slate-400 flex items-center gap-1.5">
                  <mat-icon class="text-[14px] !w-[14px] !h-[14px] text-slate-400 shrink-0" aria-hidden="true" svgIcon="lock"></mat-icon>
                  <span>Alternância manual bloqueada para uploads locais · Apenas cenários de demonstração</span>
                </p>
              }
            </div>
          </div>
        </article>
      </div>
    </div>
  `,
})
export class C2paTabComponent {
  readonly c2paStore = inject(C2paProvenanceStore);

  readonly appVersion = input.required<string>();
  readonly c2paAVerified = input<C2paVerifiedStatus | null>(null);
  readonly c2paBVerified = input<C2paVerifiedStatus | null>(null);
  readonly audioASource = input<'demo' | 'local'>('demo');
  readonly audioBSource = input<'demo' | 'local'>('demo');
  readonly c2paAInspectState = input<C2paInspectState | null>(null);
  readonly c2paBInspectState = input<C2paInspectState | null>(null);
  readonly c2paAManifestDetail = input<C2PAManifestDetail | null>(null);
  readonly c2paBManifestDetail = input<C2PAManifestDetail | null>(null);
  readonly c2paBackendAvailable = input<boolean | null>(null);
  readonly c2paVerifierName = input<string | null>(null);
  readonly c2paInstalledVersion = input<string | null>(null);

  readonly toggleIntegrity = output<'A' | 'B'>();
  readonly toggleTrust = output<'A' | 'B'>();

  readonly statusA = computed<C2paVerifiedStatus>(
    () => this.c2paAVerified() ?? this.c2paStore.c2paAVerified(),
  );
  readonly statusB = computed<C2paVerifiedStatus>(
    () => this.c2paBVerified() ?? this.c2paStore.c2paBVerified(),
  );
  readonly manifestA = computed<C2PAManifestDetail | null>(
    () => this.c2paAManifestDetail() ?? this.c2paStore.c2paAManifestDetail(),
  );
  readonly manifestB = computed<C2PAManifestDetail | null>(
    () => this.c2paBManifestDetail() ?? this.c2paStore.c2paBManifestDetail(),
  );
  readonly inspectStateA = computed<C2paInspectState>(
    () => this.c2paAInspectState() ?? this.c2paStore.c2paAInspectState(),
  );
  readonly inspectStateB = computed<C2paInspectState>(
    () => this.c2paBInspectState() ?? this.c2paStore.c2paBInspectState(),
  );
  readonly backendAvailable = computed<boolean>(
    () => this.c2paBackendAvailable() ?? this.c2paStore.c2paBackendAvailable(),
  );
  readonly verifierName = computed<string>(
    () => this.c2paVerifierName() ?? this.c2paStore.c2paVerifierName(),
  );
  readonly installedVersion = computed<string | null>(
    () => this.c2paInstalledVersion() ?? this.c2paStore.c2paInstalledVersion(),
  );

  readonly certA = computed<C2PACertificate | null>(() =>
    this.extractCertificate(this.manifestA()),
  );

  readonly certB = computed<C2PACertificate | null>(() =>
    this.extractCertificate(this.manifestB()),
  );

  onToggleIntegrity(target: 'A' | 'B'): void {
    const source = target === 'A' ? this.audioASource() : this.audioBSource();
    if (source === 'local') return;
    this.toggleIntegrity.emit(target);
  }

  onToggleTrust(target: 'A' | 'B'): void {
    const source = target === 'A' ? this.audioASource() : this.audioBSource();
    if (source === 'local') return;
    this.toggleTrust.emit(target);
  }

  sourceBadgeLabel(target: 'A' | 'B'): string {
    const source = target === 'A' ? this.audioASource() : this.audioBSource();
    const state = target === 'A' ? this.inspectStateA() : this.inspectStateB();
    const status = target === 'A' ? this.statusA() : this.statusB();
    if (source === 'demo') {
      return 'Cenário Demo';
    }
    if (state === 'inspecting') return 'Upload Local · Inspecionando…';
    if (state === 'verified') return 'Upload Local · Verificado';
    if (state === 'unavailable') return 'Upload Local · Indisponível';
    if (status.integrity === 'missing_manifest' || status.integrity === 'missing') {
      return 'Upload Local · Sem manifesto';
    }
    if (state === 'failed') return 'Upload Local · Falha';
    return 'Upload Local';
  }

  sourceBadgeTone(target: 'A' | 'B'): 'ok' | 'warn' | 'fail' | 'neutral' {
    const source = target === 'A' ? this.audioASource() : this.audioBSource();
    const state = target === 'A' ? this.inspectStateA() : this.inspectStateB();
    if (source === 'demo') return 'neutral';
    if (state === 'verified') return 'ok';
    if (state === 'inspecting' || state === 'unavailable') return 'warn';
    if (state === 'failed') return 'fail';
    return 'warn';
  }

  formatValidity(validFrom?: string, validTo?: string): string | null {
    const start = this.formatDateShort(validFrom);
    const end = this.formatDateShort(validTo);
    if (start && end) return `${start} a ${end}`;
    if (start) return `A partir de ${start}`;
    if (end) return `Até ${end}`;
    return null;
  }

  private formatDateShort(raw?: string): string | null {
    if (!raw || !raw.trim()) return null;
    const trimmed = raw.trim();
    const isoMatch = /^(\d{4}-\d{2}-\d{2})/.exec(trimmed);
    return isoMatch ? isoMatch[1] : trimmed;
  }

  private extractCertificate(detail: C2PAManifestDetail | null): C2PACertificate | null {
    const cert = detail?.certificate;
    if (!cert) return null;
    const hasValue = Boolean(
      cert.issuer?.trim() ||
        cert.subject?.trim() ||
        cert.serialNumber?.trim() ||
        cert.validFrom?.trim() ||
        cert.validTo?.trim() ||
        cert.fingerprintSha256?.trim(),
    );
    return hasValue ? cert : null;
  }
}
