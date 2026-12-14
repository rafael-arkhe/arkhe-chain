import {ChangeDetectionStrategy, Component, computed, input, linkedSignal, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {ArkheStatusRegionComponent} from '@arkhe/preflight-a11y';
import {C2PACertificate, C2PAManifestDetail} from '../models/arkhe.types';
import {C2paInspectState, C2paVerifiedStatus} from '../models/tab-views.types';

@Component({
  selector: 'app-c2pa-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, ArkheStatusRegionComponent],
  template: `
    <div class="space-y-6">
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
          [class.border-emerald-500/40]="c2paBackendAvailable()"
          [class.border-amber-500/45]="!c2paBackendAvailable()">
          <mat-icon
            class="text-[16px] !w-[16px] !h-[16px]"
            aria-hidden="true"
            [class.text-emerald-400]="c2paBackendAvailable()"
            [class.text-amber-400]="!c2paBackendAvailable()"
            [svgIcon]="c2paBackendAvailable() ? 'check_circle' : 'warning'"></mat-icon>
          @if (c2paBackendAvailable()) {
            <span class="text-slate-300">
              Verificador local:
              <span class="text-white font-semibold">
                {{ c2paVerifierName() }}{{ c2paInstalledVersion() ? ' ' + c2paInstalledVersion() : '' }}
              </span>
            </span>
          } @else {
            <span class="text-amber-200 font-medium">Verificador local indisponível</span>
          }
        </div>
      </section>

      <!-- Dismissible Upload / C2PA Inspection Error Alert -->
      <arkhe-status-region
        politeness="assertive"
        ariaLabel="Erros de inspeção C2PA"
        [announcement]="dropzoneError() ?? ''"
        regionClass="space-y-3">
        @if (dropzoneError(); as err) {
          <section
            aria-label="Erro de inspeção C2PA"
            data-testid="c2pa-dropzone-error-banner"
            class="rounded-2xl border border-rose-500/50 bg-rose-950/50 backdrop-blur-md px-5 py-3.5 flex items-start justify-between gap-4">
            <div class="flex items-start gap-3 min-w-0 flex-1">
              <mat-icon class="text-[20px] text-rose-400 mt-0.5 shrink-0" aria-hidden="true" svgIcon="error"></mat-icon>
              <div class="min-w-0">
                <p class="text-xs font-semibold text-rose-200">Falha na Inspeção C2PA</p>
                <p class="text-xs text-rose-100/90 mt-0.5 break-words">{{ err }}</p>
              </div>
            </div>
            <button
              type="button"
              data-testid="c2pa-dismiss-dropzone-error-btn"
              aria-label="Dispensar erro de inspeção C2PA"
              (click)="dismissDropzoneError.emit()"
              class="w-8 h-8 rounded-lg flex items-center justify-center text-rose-200 hover:text-white hover:bg-rose-900/60 transition-colors shrink-0 cursor-pointer">
              <mat-icon class="text-base" aria-hidden="true" svgIcon="close"></mat-icon>
            </button>
          </section>
        }
      </arkhe-status-region>

      <!-- Dismissible HTTP 503 C2PA Verifier Remediation Banner -->
      <arkhe-status-region
        politeness="polite"
        ariaLabel="Remediação do verificador C2PA local"
        [announcement]="backendRemediationAnnouncement() ?? ''"
        regionClass="space-y-3">
        @if (!c2paBackendAvailable() && !remediationDismissed() && (c2paBackendMessage() || c2paBackendRemediation())) {
          <section
            aria-label="Remediação do verificador C2PA local"
            data-testid="c2pa-remediation-banner"
            class="rounded-2xl border border-amber-500/45 bg-amber-950/35 backdrop-blur-md px-5 py-3.5 flex items-start justify-between gap-4">
            <div class="flex items-start gap-3 min-w-0 flex-1">
              <mat-icon class="text-[20px] text-amber-400 mt-0.5 shrink-0" aria-hidden="true" svgIcon="warning"></mat-icon>
              <div class="space-y-1 min-w-0">
                <p class="text-xs font-semibold text-amber-200">
                  {{ c2paBackendMessage() || 'Verificador C2PA local indisponível.' }}
                </p>
                @if (c2paBackendRemediation(); as remediation) {
                  <p class="text-xs text-slate-200 leading-relaxed break-words">{{ remediation }}</p>
                }
              </div>
            </div>
            <button
              type="button"
              data-testid="c2pa-dismiss-remediation-btn"
              aria-label="Dispensar aviso de remediação C2PA"
              (click)="remediationDismissed.set(true)"
              class="w-8 h-8 rounded-lg flex items-center justify-center text-amber-200 hover:text-white hover:bg-amber-900/50 transition-colors shrink-0 cursor-pointer">
              <mat-icon class="text-base" aria-hidden="true" svgIcon="close"></mat-icon>
            </button>
          </section>
        }
      </arkhe-status-region>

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
                  [class.bg-emerald-950]="c2paAVerified().trust === 'trusted'"
                  [class.text-emerald-300]="c2paAVerified().trust === 'trusted'"
                  [class.bg-rose-950]="c2paAVerified().trust !== 'trusted'"
                  [class.text-rose-300]="c2paAVerified().trust !== 'trusted'">
                  {{ c2paAVerified().trust }}
                </span>
              </div>
            </div>

            <!-- Three Check Rows -->
            <div class="space-y-2 text-xs">
              <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                <span class="text-slate-400">Integridade JUMBF (I10v):</span>
                <span
                  class="font-mono font-bold uppercase"
                  [class.text-emerald-400]="c2paAVerified().integrity === 'valid'"
                  [class.text-amber-400]="c2paAVerified().integrity === 'structural_only' || c2paAVerified().integrity === 'scanning'"
                  [class.text-rose-400]="c2paAVerified().integrity !== 'valid' && c2paAVerified().integrity !== 'structural_only' && c2paAVerified().integrity !== 'scanning'">
                  {{ c2paAVerified().integrity }}
                </span>
              </div>
              <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                <span class="text-slate-400">Assinatura Digital X.509:</span>
                <span
                  class="font-mono font-bold uppercase"
                  [class.text-emerald-400]="c2paAVerified().signature === 'valid'"
                  [class.text-amber-400]="c2paAVerified().signature === 'not_checked_browser'"
                  [class.text-rose-400]="c2paAVerified().signature !== 'valid' && c2paAVerified().signature !== 'not_checked_browser'">
                  {{ c2paAVerified().signature }}
                </span>
              </div>
              <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                <span class="text-slate-400">Hard Binding SHA-256 (I3):</span>
                <span
                  class="font-mono font-bold uppercase"
                  [class.text-emerald-400]="c2paAVerified().hard_binding === 'match' || c2paAVerified().hard_binding === 'valid'"
                  [class.text-amber-400]="c2paAVerified().hard_binding === 'not_checked'"
                  [class.text-rose-400]="c2paAVerified().hard_binding !== 'match' && c2paAVerified().hard_binding !== 'valid' && c2paAVerified().hard_binding !== 'not_checked'">
                  {{ c2paAVerified().hard_binding }}
                </span>
              </div>
            </div>

            <!-- Dynamic X.509 Certificate Box -->
            <div
              data-testid="c2pa-cert-box-A"
              class="p-4 bg-slate-950 rounded-xl border border-slate-800 text-xs flex flex-col gap-2.5 flex-1 justify-center">
              <div class="flex items-center gap-2 text-[11px] font-semibold text-slate-300 uppercase tracking-wider">
                @if (c2paAInspectState() === 'inspecting') {
                  <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-amber-400" aria-hidden="true" svgIcon="hourglass_top"></mat-icon>
                } @else if (certA(); as _) {
                  <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-cyan-400" aria-hidden="true" svgIcon="verified_user"></mat-icon>
                } @else {
                  <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-rose-400" aria-hidden="true" svgIcon="gpp_bad"></mat-icon>
                }
                <span>Cadeia de Certificação X.509</span>
              </div>

              @if (c2paAInspectState() === 'inspecting') {
                <div data-testid="c2pa-cert-inspecting-A" class="py-2 flex items-center gap-2 text-amber-200">
                  <mat-icon class="text-[18px] !w-[18px] !h-[18px] text-amber-400 shrink-0" aria-hidden="true" svgIcon="hourglass_top"></mat-icon>
                  <span>Inspecionando cadeia de certificação X.509 no verificador local…</span>
                </div>
              } @else if (certA(); as cert) {
                <div class="grid grid-cols-1 gap-1.5 text-[11px] font-mono">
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
                </div>
              } @else if (c2paAInspectState() === 'unavailable' || (audioASource() === 'local' && !c2paBackendAvailable())) {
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
                  [class.bg-emerald-950]="c2paBVerified().trust === 'trusted'"
                  [class.text-emerald-300]="c2paBVerified().trust === 'trusted'"
                  [class.bg-rose-950]="c2paBVerified().trust !== 'trusted'"
                  [class.text-rose-300]="c2paBVerified().trust !== 'trusted'">
                  {{ c2paBVerified().trust }}
                </span>
              </div>
            </div>

            <!-- Three Check Rows -->
            <div class="space-y-2 text-xs">
              <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                <span class="text-slate-400">Integridade JUMBF (I10v):</span>
                <span
                  class="font-mono font-bold uppercase"
                  [class.text-emerald-400]="c2paBVerified().integrity === 'valid'"
                  [class.text-amber-400]="c2paBVerified().integrity === 'structural_only' || c2paBVerified().integrity === 'scanning'"
                  [class.text-rose-400]="c2paBVerified().integrity !== 'valid' && c2paBVerified().integrity !== 'structural_only' && c2paBVerified().integrity !== 'scanning'">
                  {{ c2paBVerified().integrity }}
                </span>
              </div>
              <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                <span class="text-slate-400">Assinatura Digital X.509:</span>
                <span
                  class="font-mono font-bold uppercase"
                  [class.text-emerald-400]="c2paBVerified().signature === 'valid'"
                  [class.text-amber-400]="c2paBVerified().signature === 'not_checked_browser'"
                  [class.text-rose-400]="c2paBVerified().signature !== 'valid' && c2paBVerified().signature !== 'not_checked_browser'">
                  {{ c2paBVerified().signature }}
                </span>
              </div>
              <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                <span class="text-slate-400">Hard Binding SHA-256 (I3):</span>
                <span
                  class="font-mono font-bold uppercase"
                  [class.text-emerald-400]="c2paBVerified().hard_binding === 'match' || c2paBVerified().hard_binding === 'valid'"
                  [class.text-amber-400]="c2paBVerified().hard_binding === 'not_checked'"
                  [class.text-rose-400]="c2paBVerified().hard_binding !== 'match' && c2paBVerified().hard_binding !== 'valid' && c2paBVerified().hard_binding !== 'not_checked'">
                  {{ c2paBVerified().hard_binding }}
                </span>
              </div>
            </div>

            <!-- Dynamic X.509 Certificate Box -->
            <div
              data-testid="c2pa-cert-box-B"
              class="p-4 bg-slate-950 rounded-xl border border-slate-800 text-xs flex flex-col gap-2.5 flex-1 justify-center">
              <div class="flex items-center gap-2 text-[11px] font-semibold text-slate-300 uppercase tracking-wider">
                @if (c2paBInspectState() === 'inspecting') {
                  <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-amber-400" aria-hidden="true" svgIcon="hourglass_top"></mat-icon>
                } @else if (certB(); as _) {
                  <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-amber-400" aria-hidden="true" svgIcon="verified_user"></mat-icon>
                } @else {
                  <mat-icon class="text-[16px] !w-[16px] !h-[16px] text-rose-400" aria-hidden="true" svgIcon="gpp_bad"></mat-icon>
                }
                <span>Cadeia de Certificação X.509</span>
              </div>

              @if (c2paBInspectState() === 'inspecting') {
                <div data-testid="c2pa-cert-inspecting-B" class="py-2 flex items-center gap-2 text-amber-200">
                  <mat-icon class="text-[18px] !w-[18px] !h-[18px] text-amber-400 shrink-0" aria-hidden="true" svgIcon="hourglass_top"></mat-icon>
                  <span>Inspecionando cadeia de certificação X.509 no verificador local…</span>
                </div>
              } @else if (certB(); as cert) {
                <div class="grid grid-cols-1 gap-1.5 text-[11px] font-mono">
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
                </div>
              } @else if (c2paBInspectState() === 'unavailable' || (audioBSource() === 'local' && !c2paBackendAvailable())) {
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
  readonly appVersion = input.required<string>();
  readonly c2paAVerified = input.required<C2paVerifiedStatus>();
  readonly c2paBVerified = input.required<C2paVerifiedStatus>();

  readonly audioASource = input<'demo' | 'local'>('demo');
  readonly audioBSource = input<'demo' | 'local'>('demo');
  readonly c2paAInspectState = input<C2paInspectState>('demo');
  readonly c2paBInspectState = input<C2paInspectState>('demo');
  readonly c2paAManifestDetail = input<C2PAManifestDetail | null>(null);
  readonly c2paBManifestDetail = input<C2PAManifestDetail | null>(null);
  readonly c2paBackendAvailable = input<boolean>(true);
  readonly c2paBackendMessage = input<string | null>(null);
  readonly c2paBackendRemediation = input<string | null>(null);
  readonly c2paVerifierName = input<string>('encypher-c2pa');
  readonly c2paInstalledVersion = input<string | null>(null);
  readonly dropzoneError = input<string | null>(null);

  readonly toggleIntegrity = output<'A' | 'B'>();
  readonly toggleTrust = output<'A' | 'B'>();
  readonly dismissDropzoneError = output<void>();

  readonly remediationDismissed = linkedSignal<string | null, boolean>({
    source: () =>
      this.c2paBackendAvailable()
        ? null
        : `${this.c2paBackendMessage() ?? ''}|${this.c2paBackendRemediation() ?? ''}`,
    computation: () => false,
  });

  readonly backendRemediationAnnouncement = computed(() => {
    if (this.c2paBackendAvailable()) return null;
    const parts = [this.c2paBackendMessage(), this.c2paBackendRemediation()].filter(Boolean);
    return parts.length > 0 ? parts.join(' ') : null;
  });

  readonly certA = computed<C2PACertificate | null>(() =>
    this.extractCertificate(this.c2paAManifestDetail()),
  );

  readonly certB = computed<C2PACertificate | null>(() =>
    this.extractCertificate(this.c2paBManifestDetail()),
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
    const state = target === 'A' ? this.c2paAInspectState() : this.c2paBInspectState();
    const status = target === 'A' ? this.c2paAVerified() : this.c2paBVerified();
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
    const state = target === 'A' ? this.c2paAInspectState() : this.c2paBInspectState();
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
