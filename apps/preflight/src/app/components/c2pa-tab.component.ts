import {ChangeDetectionStrategy, Component, ElementRef, computed, effect, inject, input, output, signal} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {ArkheScrollRegionDirective} from '@arkhe/preflight-a11y';
import {C2PAAssertion, C2PAManifestDetail} from '../models/arkhe.types';
import {C2paInspectState, C2paVerifiedStatus} from '../models/tab-views.types';
import {C2paInspectionStore} from '../services/c2pa-inspection.store';
import {C2paAlertBannerComponent} from './c2pa-alert-banner.component';

export type C2paTrustVisualTier = 'verified' | 'unverified' | 'compromised';

export function trustVisualTier(trust: string | null | undefined): C2paTrustVisualTier {
  const normalized = (trust ?? '').trim().toLowerCase();
  if (normalized === 'trusted') {
    return 'verified';
  }
  if (
    normalized === '' ||
    normalized === 'missing_manifest' ||
    normalized === 'missing' ||
    normalized === 'untrusted_self_signed' ||
    normalized === 'untrusted' ||
    normalized === 'not_checked_cli_required' ||
    normalized === 'not_checked'
  ) {
    return 'unverified';
  }
  return 'compromised';
}

export function trustBadgeLabel(trust: string | null | undefined): string {
  const normalized = (trust ?? '').trim().toLowerCase();
  switch (normalized) {
    case 'trusted':
      return 'Assinante confiável';
    case '':
    case 'missing_manifest':
    case 'missing':
      return 'Sem manifesto';
    case 'untrusted_self_signed':
      return 'Autoassinado não confiável';
    case 'untrusted':
      return 'Assinante não confiável';
    case 'not_checked_cli_required':
    case 'not_checked':
      return 'Não verificado (CLI)';
    case 'revoked':
      return 'Certificado revogado';
    case 'tampered':
      return 'Adulterado';
    case 'invalid':
      return 'Inválido';
    case 'failed':
      return 'Falha criptográfica';
    default:
      return 'Falha de confiança';
  }
}

@Component({
  selector: 'app-c2pa-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, ArkheScrollRegionDirective, C2paAlertBannerComponent],
  template: `
    <div class="space-y-4">
      <app-c2pa-alert-banner />
      <!-- P0-1 Contract Highlight Banner -->
      <div class="bg-gradient-to-r from-cyan-950/40 to-slate-900 border border-cyan-500/30 rounded-2xl p-5">
        <div class="flex items-start justify-between gap-4">
          <div class="flex items-start gap-3 min-w-0">
            <div class="w-9 h-9 rounded-xl bg-cyan-500/20 text-cyan-400 flex items-center justify-center shrink-0">
              <mat-icon svgIcon="security" aria-hidden="true"></mat-icon>
            </div>
            <div class="min-w-0">
              <h2 class="text-sm font-bold text-white flex flex-wrap items-center gap-2">
                <span>Contrato P0-1 Arkhe Preflight v{{ appVersion() }} · Separação Declarado vs Verificado</span>
                <span class="text-[10px] font-mono bg-cyan-900/60 text-cyan-200 px-2 py-0.5 rounded">Core Contract</span>
              </h2>
              <p class="text-xs text-slate-300 mt-1 leading-relaxed">
                O ledger declara os hashes e identidades dos ativos, mas o motor preflight só valida o selo de segurança com base no resultado verificado emitido pelo leitor C2PA independente. Isso impede que um ledger malicioso "declare" falsamente um status válido de um assinante não confiável.
              </p>
              <p
                data-testid="c2pa-epistemic-scope-notice"
                class="text-xs text-slate-200 mt-2.5 leading-relaxed rounded-xl bg-slate-950/70 border border-cyan-500/30 px-3 py-2">
                <span class="font-semibold text-cyan-200">Escopo epistêmico C2PA:</span>
                um manifesto C2PA comprova <strong class="text-white">origem criptográfica e integridade pós-assinatura, não veracidade factual</strong> do conteúdo. A ausência de manifesto indica apenas falta de evidência C2PA embutida, não adulteração comprovada.
              </p>
            </div>
          </div>
          <span class="hidden sm:inline-flex shrink-0 px-2.5 py-1 rounded-lg bg-cyan-900/40 border border-cyan-500/30 font-mono text-[11px] text-cyan-200">
            P0-1 · STRICT
          </span>
        </div>
      </div>

      <!-- C2PA Target A & B Cards -->
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
        @for (card of targetCards(); track card.target) {
          <section
            [attr.data-testid]="'c2pa-card-' + card.target"
            [attr.aria-labelledby]="'c2pa-card-heading-' + card.target"
            tabindex="-1"
            class="bg-slate-900/60 border rounded-2xl flex flex-col justify-between transition-colors focus:outline-none focus:ring-2 focus:ring-cyan-400/60"
            [class.border-cyan-500/50]="resolvedActiveTarget() === card.target"
            [class.border-slate-800]="resolvedActiveTarget() !== card.target">
            <div class="p-5 space-y-4">
              <!-- Card Header -->
              <div class="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
                <div class="flex items-center gap-2 min-w-0">
                  <mat-icon class="text-[20px] shrink-0" [class]="card.iconClass" aria-hidden="true" svgIcon="audio_file"></mat-icon>
                  <span [id]="'c2pa-card-heading-' + card.target" class="font-bold text-sm truncate" [class]="card.titleClass">
                    Manifesto C2PA · Alvo {{ card.target }}
                  </span>
                </div>
                <div class="flex items-center gap-2 shrink-0">
                  @if (card.inspectState !== 'demo') {
                    <span
                      [attr.data-testid]="'c2pa-inspect-state-' + card.target"
                      class="text-[10px] font-mono uppercase px-2 py-0.5 rounded border"
                      [class.bg-emerald-950/60]="card.inspectState === 'verified'"
                      [class.border-emerald-500/40]="card.inspectState === 'verified'"
                      [class.text-emerald-300]="card.inspectState === 'verified'"
                      [class.bg-amber-950/60]="card.inspectState === 'inspecting' || card.inspectState === 'unavailable'"
                      [class.border-amber-500/40]="card.inspectState === 'inspecting' || card.inspectState === 'unavailable'"
                      [class.text-amber-300]="card.inspectState === 'inspecting' || card.inspectState === 'unavailable'"
                      [class.bg-rose-950/60]="card.inspectState === 'failed'"
                      [class.border-rose-500/40]="card.inspectState === 'failed'"
                      [class.text-rose-300]="card.inspectState === 'failed'">
                      {{ inspectStateLabel(card.inspectState) }}
                    </span>
                  }
                  <span
                    [attr.data-testid]="'c2pa-trust-badge-' + card.target"
                    [attr.data-trust-tier]="trustVisualTier(card.verified.trust)"
                    class="text-xs font-mono px-2 py-0.5 rounded border"
                    [class.bg-emerald-950]="trustVisualTier(card.verified.trust) === 'verified'"
                    [class.border-emerald-700/60]="trustVisualTier(card.verified.trust) === 'verified'"
                    [class.text-emerald-300]="trustVisualTier(card.verified.trust) === 'verified'"
                    [class.bg-amber-950/70]="trustVisualTier(card.verified.trust) === 'unverified'"
                    [class.border-amber-600/50]="trustVisualTier(card.verified.trust) === 'unverified'"
                    [class.text-amber-300]="trustVisualTier(card.verified.trust) === 'unverified'"
                    [class.bg-rose-950]="trustVisualTier(card.verified.trust) === 'compromised'"
                    [class.border-rose-700/60]="trustVisualTier(card.verified.trust) === 'compromised'"
                    [class.text-rose-300]="trustVisualTier(card.verified.trust) === 'compromised'">
                    {{ trustBadgeLabel(card.verified.trust) }}
                  </span>
                </div>
              </div>

              <!-- Three Verification Status Rows -->
              <div class="space-y-2 text-xs">
                <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                  <span class="text-slate-300">Integridade JUMBF (I10v)</span>
                  <span
                    class="font-mono font-bold"
                    [class.text-emerald-400]="verificationRowTier(card.verified.integrity) === 'verified'"
                    [class.text-amber-400]="verificationRowTier(card.verified.integrity) === 'unverified'"
                    [class.text-rose-400]="verificationRowTier(card.verified.integrity) === 'compromised'">
                    {{ verificationRowLabel(card.verified.integrity) }}
                  </span>
                </div>
                <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                  <span class="text-slate-300">Assinatura Digital X.509</span>
                  <span
                    class="font-mono font-bold"
                    [class.text-emerald-400]="verificationRowTier(card.verified.signature) === 'verified'"
                    [class.text-amber-400]="verificationRowTier(card.verified.signature) === 'unverified'"
                    [class.text-rose-400]="verificationRowTier(card.verified.signature) === 'compromised'">
                    {{ verificationRowLabel(card.verified.signature) }}
                  </span>
                </div>
                <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
                  <span class="text-slate-300">Hard Binding SHA-256 (I3)</span>
                  <span
                    class="font-mono font-bold"
                    [class.text-emerald-400]="verificationRowTier(card.verified.hard_binding) === 'verified'"
                    [class.text-amber-400]="verificationRowTier(card.verified.hard_binding) === 'unverified'"
                    [class.text-rose-400]="verificationRowTier(card.verified.hard_binding) === 'compromised'">
                    {{ verificationRowLabel(card.verified.hard_binding) }}
                  </span>
                </div>
              </div>

              <!-- Dynamic Manifest Inspector Body -->
              @if (card.inspectState === 'inspecting' || card.verified.integrity === 'scanning') {
                <!-- Scanning State (structured loading contract) -->
                <div
                  [attr.data-testid]="'c2pa-state-scanning-' + card.target"
                  data-loading-state="loading"
                  aria-busy="true"
                  class="craft-loading-panel rounded-xl p-6 flex flex-col items-center justify-center text-center space-y-3 min-h-[240px]">
                  <div class="w-12 h-12 rounded-xl bg-amber-950 border border-amber-500 flex items-center justify-center text-amber-300">
                    <mat-icon class="text-2xl" aria-hidden="true" svgIcon="hourglass_top"></mat-icon>
                  </div>
                  <div class="space-y-1">
                    <p class="text-sm font-semibold text-white">Analisando manifesto C2PA…</p>
                    <p class="text-xs text-slate-300">
                      Verificando contêiner JUMBF, hard binding SHA-256 e cadeia X.509
                      @if (card.fileName) {
                        em <code class="font-mono text-amber-200">{{ card.fileName }}</code>
                      }
                      .
                    </p>
                  </div>
                  <div class="w-full max-w-xs space-y-2 pt-2" aria-hidden="true">
                    <span class="craft-skeleton w-full h-3"></span>
                    <span class="craft-skeleton w-3/4 h-3 mx-auto"></span>
                  </div>
                </div>
              } @else if (card.manifest; as manifest) {
                <!-- Parsed C2PA Manifest Detail -->
                <div [attr.data-testid]="'c2pa-manifest-detail-' + card.target" class="space-y-4">
                  <!-- X.509 Certificate & Claim Metadata -->
                  <div
                    [attr.data-testid]="'c2pa-cert-summary-' + card.target"
                    class="rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-3">
                    <div class="flex items-center justify-between gap-2">
                      <h3 class="text-[11px] font-semibold text-slate-300 uppercase tracking-wider flex items-center gap-1.5">
                        <mat-icon class="text-sm text-emerald-400" aria-hidden="true" svgIcon="lock"></mat-icon>
                        <span>Cadeia de Certificação X.509</span>
                      </h3>
                      <span
                        [attr.data-testid]="'c2pa-cert-status-' + card.target"
                        class="text-[10px] font-mono px-2 py-0.5 rounded border"
                        [class.bg-emerald-950/70]="trustVisualTier(manifest.certificate.status) === 'verified'"
                        [class.border-emerald-600/50]="trustVisualTier(manifest.certificate.status) === 'verified'"
                        [class.text-emerald-300]="trustVisualTier(manifest.certificate.status) === 'verified'"
                        [class.bg-amber-950/70]="trustVisualTier(manifest.certificate.status) === 'unverified'"
                        [class.border-amber-600/50]="trustVisualTier(manifest.certificate.status) === 'unverified'"
                        [class.text-amber-300]="trustVisualTier(manifest.certificate.status) === 'unverified'"
                        [class.bg-rose-950/70]="trustVisualTier(manifest.certificate.status) === 'compromised'"
                        [class.border-rose-600/50]="trustVisualTier(manifest.certificate.status) === 'compromised'"
                        [class.text-rose-300]="trustVisualTier(manifest.certificate.status) === 'compromised'">
                        {{ trustBadgeLabel(manifest.certificate.status) }}
                      </span>
                    </div>

                    <dl class="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-2.5 text-[11px]">
                      <div class="min-w-0">
                        <dt class="text-slate-400">Emissor</dt>
                        <dd class="font-mono text-slate-200 mt-0.5 break-words">{{ manifest.certificate.issuer }}</dd>
                      </div>
                      <div class="min-w-0">
                        <dt class="text-slate-400">Sujeito</dt>
                        <dd class="font-mono text-slate-200 mt-0.5 break-words">{{ manifest.certificate.subject }}</dd>
                      </div>
                      <div class="min-w-0">
                        <dt class="text-slate-400">Número de Série</dt>
                        <dd class="font-mono text-slate-200 mt-0.5 break-all">{{ manifest.certificate.serialNumber }}</dd>
                      </div>
                      <div class="min-w-0">
                        <dt class="text-slate-400">Validade</dt>
                        <dd class="font-mono text-slate-200 mt-0.5 break-words">
                          {{ manifest.certificate.validFrom }} → {{ manifest.certificate.validTo }}
                        </dd>
                      </div>
                      <div class="min-w-0 sm:col-span-2">
                        <dt class="text-slate-400">Fingerprint SHA-256</dt>
                        <dd class="font-mono text-cyan-300 mt-0.5 break-all">{{ manifest.certificate.fingerprintSha256 }}</dd>
                      </div>
                      <div class="min-w-0">
                        <dt class="text-slate-400">Gerador de Claim</dt>
                        <dd class="font-mono text-slate-200 mt-0.5 break-words">{{ manifest.claimGenerator }}</dd>
                      </div>
                      <div class="min-w-0">
                        <dt class="text-slate-400">Formato</dt>
                        <dd class="font-mono text-slate-200 mt-0.5 break-words">{{ manifest.format }}</dd>
                      </div>
                      <div class="min-w-0 sm:col-span-2">
                        <dt class="text-slate-400">Título do Manifesto</dt>
                        <dd class="font-mono text-slate-200 mt-0.5 break-words">{{ manifest.title }}</dd>
                      </div>
                      <div class="min-w-0 sm:col-span-2">
                        <dt class="text-slate-400">Hard Binding SHA-256</dt>
                        <dd class="font-mono text-slate-200 mt-0.5 break-all">{{ manifest.hardBindingSha256 }}</dd>
                      </div>
                    </dl>
                  </div>

                  <!-- Collapsible Assertions Accordion -->
                  <details
                    open
                    class="group/assertions rounded-xl bg-slate-950/80 border border-slate-800 overflow-hidden">
                    <summary
                      [attr.data-testid]="'c2pa-assertions-toggle-' + card.target"
                      class="w-full px-4 py-2.5 flex items-center justify-between text-left hover:bg-slate-900/80 focus:outline-none focus:ring-2 focus:ring-inset focus:ring-cyan-400 transition-colors cursor-pointer list-none">
                      <span class="text-xs font-semibold text-slate-200">
                        Asserções C2PA ({{ manifest.assertions.length }})
                      </span>
                      <mat-icon
                        class="text-base text-slate-300 transition-transform duration-150 group-open/assertions:rotate-180"
                        aria-hidden="true"
                        svgIcon="expand_more">
                      </mat-icon>
                    </summary>

                    <div
                      [attr.data-testid]="'c2pa-assertions-list-' + card.target"
                      class="border-t border-slate-800 divide-y divide-slate-800/80">
                      @if (manifest.assertions.length === 0) {
                        <div class="px-4 py-3 text-xs text-slate-400">
                          Nenhuma asserção declarada neste manifesto.
                        </div>
                      } @else {
                        @for (assertion of manifest.assertions; track assertion.label + '-' + $index) {
                          <details class="group">
                            <summary class="px-4 py-2.5 flex items-center justify-between gap-2 cursor-pointer hover:bg-slate-900/50 list-none">
                              <code class="text-xs font-mono text-cyan-300 break-all">{{ assertion.label }}</code>
                              <span class="text-[11px] text-slate-300 truncate max-w-[220px]">
                                {{ summarizeAssertion(assertion) }}
                              </span>
                            </summary>
                            <pre class="px-4 pb-3 pt-1 text-[11px] font-mono text-slate-300 bg-slate-950 overflow-x-auto">{{ formatAssertionData(assertion.data) }}</pre>
                          </details>
                        }
                      }
                    </div>
                  </details>
                </div>
              } @else if (card.inspectState === 'unavailable') {
                <!-- Backend Unavailable State -->
                <div
                  [attr.data-testid]="'c2pa-state-unavailable-' + card.target"
                  class="rounded-xl bg-amber-950/20 border border-amber-500/30 p-6 flex flex-col items-center justify-center text-center space-y-3 min-h-[240px]">
                  <div class="w-12 h-12 rounded-xl bg-amber-500/15 border border-amber-500/30 flex items-center justify-center text-amber-300">
                    <mat-icon class="text-2xl" aria-hidden="true" svgIcon="warning"></mat-icon>
                  </div>
                  <div class="space-y-1.5 max-w-md">
                    <p class="text-sm font-semibold text-white">Verificador C2PA local indisponível</p>
                    <p class="text-xs text-slate-300 leading-relaxed">
                      {{ resolvedBackendMessage() || 'O servidor não encontrou encypher-c2pa ou c2patool instalado no ambiente local.' }}
                    </p>
                    @if (resolvedBackendRemediation(); as rem) {
                      <p class="text-xs text-amber-200 font-mono bg-slate-950/70 border border-amber-500/30 rounded-lg p-2.5 text-left break-words">
                        {{ rem }}
                      </p>
                    }
                  </div>
                </div>
              } @else if (isFailedNonMissing(card.inspectState, card.verified)) {
                <!-- Failed Inspection State -->
                <div
                  [attr.data-testid]="'c2pa-state-failed-' + card.target"
                  class="rounded-xl bg-rose-950/20 border border-rose-500/30 p-6 flex flex-col items-center justify-center text-center space-y-3 min-h-[240px]">
                  <div class="w-12 h-12 rounded-xl bg-rose-500/15 border border-rose-500/30 flex items-center justify-center text-rose-300">
                    <mat-icon class="text-2xl" aria-hidden="true" svgIcon="error_outline"></mat-icon>
                  </div>
                  <div class="space-y-1.5 max-w-md">
                    <p class="text-sm font-semibold text-white">Falha na inspeção criptográfica C2PA</p>
                    <p class="text-xs text-slate-300 leading-relaxed">
                      Não foi possível extrair ou validar os detalhes do manifesto C2PA
                      @if (card.fileName) {
                        de <code class="font-mono text-rose-200">{{ card.fileName }}</code>
                      }
                      . Verifique o formato do arquivo e o limite de 25 MB.
                    </p>
                  </div>
                </div>
              } @else {
                <!-- Explicit Missing-Manifest State (Zero Hardcoded Certificates) -->
                <div
                  [attr.data-testid]="'c2pa-state-missing-' + card.target"
                  class="rounded-xl bg-slate-950/70 border border-amber-500/30 p-6 flex flex-col items-center justify-center text-center space-y-4 min-h-[240px]">
                  <div class="w-12 h-12 rounded-xl bg-amber-500/15 border border-amber-500/30 flex items-center justify-center text-amber-300">
                    <mat-icon class="text-2xl" aria-hidden="true" svgIcon="info"></mat-icon>
                  </div>
                  <div class="space-y-1.5 max-w-md">
                    <p class="text-sm font-semibold text-white">
                      Nenhum manifesto C2PA embutido encontrado
                      @if (card.fileName) {
                        em <code class="font-mono text-amber-200">{{ card.fileName }}</code>
                      }
                    </p>
                    <p class="text-xs text-slate-300 leading-relaxed">
                      O arquivo de áudio selecionado não possui contêiner JUMBF/C2PA nem cadeia de certificados X.509 associada. A ausência de manifesto representa apenas falta de evidência C2PA embutida; para estabelecer proveniência verificável, carregue um arquivo assinado com manifesto C2PA 2.4.
                    </p>
                  </div>
                  <div class="w-full max-w-sm rounded-lg bg-slate-950 border border-slate-800 p-3 text-left space-y-1.5 text-[11px] font-mono">
                    <div class="flex items-center justify-between gap-2">
                      <span class="text-slate-400">Box JUMBF:</span>
                      <span class="text-amber-300">ausente</span>
                    </div>
                    <div class="flex items-center justify-between gap-2">
                      <span class="text-slate-400">Cadeia X.509:</span>
                      <span class="text-amber-300">não disponível</span>
                    </div>
                    <div class="flex items-center justify-between gap-2">
                      <span class="text-slate-400">Estado P0-1:</span>
                      <span class="text-amber-300">Sem evidência C2PA</span>
                    </div>
                  </div>
                </div>
              }

              @if (card.detailExpanded) {
                <div
                  [id]="'c2pa-inline-detail-' + card.target"
                  [attr.data-testid]="'c2pa-inline-detail-' + card.target"
                  class="rounded-xl bg-slate-950 border border-slate-700/80 p-4 space-y-3">
                  <div class="flex items-center justify-between gap-2">
                    <h3 class="text-[11px] font-semibold text-cyan-300 uppercase tracking-wider">
                      Detalhes Completos do Manifesto · Alvo {{ card.target }}
                    </h3>
                    <span class="text-[10px] font-mono text-slate-400">
                      {{ card.manifest ? card.manifest.assertions.length + ' asserção(ões)' : 'sem manifesto embutido' }}
                    </span>
                  </div>

                  @if (card.manifest; as fullManifest) {
                    <div class="space-y-2">
                      <p class="text-[11px] font-semibold text-slate-300">Todas as Asserções</p>
                      @if (fullManifest.assertions.length === 0) {
                        <p class="text-xs text-slate-400">Nenhuma asserção declarada neste manifesto.</p>
                      } @else {
                        <div
                          [attr.data-testid]="'c2pa-inline-assertions-' + card.target"
                          class="space-y-2">
                          @for (assertion of fullManifest.assertions; track assertion.label + '-inline-' + $index) {
                            <div class="rounded-lg bg-slate-900/80 border border-slate-800 p-2.5 space-y-1">
                              <div class="flex items-center justify-between gap-2">
                                <code class="text-[11px] font-mono text-cyan-300 break-all">{{ assertion.label }}</code>
                                <span class="text-[10px] text-slate-400 truncate max-w-[200px]">
                                  {{ summarizeAssertion(assertion) }}
                                </span>
                              </div>
                              <pre class="text-[11px] font-mono text-slate-300 overflow-x-auto whitespace-pre-wrap break-words">{{ formatAssertionData(assertion.data) }}</pre>
                            </div>
                          }
                        </div>
                      }
                    </div>
                  }

                  <div class="space-y-1.5">
                    <p class="text-[11px] font-semibold text-slate-300">JSON do Manifesto</p>
                    <pre
                      [attr.data-testid]="'c2pa-manifest-json-' + card.target"
                      [arkheScrollRegion]="'JSON do manifesto C2PA do Alvo ' + card.target"
                      class="max-h-72 overflow-auto rounded-lg bg-slate-900/90 border border-slate-800 p-3 text-[11px] font-mono text-slate-200 whitespace-pre-wrap break-words">{{ formatManifestJson(card.target, card.manifest, card.verified, card.inspectState, card.fileName) }}</pre>
                  </div>
                </div>
              }
            </div>

            <!-- Action buttons -->
            <div class="px-5 py-4 border-t border-slate-800 flex flex-wrap items-center gap-2">
              <button
                type="button"
                [attr.data-testid]="'c2pa-toggle-detail-' + card.target"
                [attr.aria-expanded]="card.detailExpanded"
                [attr.aria-controls]="'c2pa-inline-detail-' + card.target"
                (click)="toggleTargetDetail(card.target)"
                class="w-full py-2 px-3 rounded-xl border text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                [class.bg-cyan-500/20]="card.target === 'A'"
                [class.hover:bg-cyan-500/30]="card.target === 'A'"
                [class.border-cyan-500]="card.target === 'A'"
                [class.text-cyan-200]="card.target === 'A'"
                [class.bg-amber-500/20]="card.target === 'B'"
                [class.hover:bg-amber-500/30]="card.target === 'B'"
                [class.border-amber-500]="card.target === 'B'"
                [class.text-amber-200]="card.target === 'B'">
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="policy"></mat-icon>
                <span>{{ card.detailExpanded ? 'Ocultar Manifesto Completo' : 'Inspecionar Manifesto Completo' }}</span>
                <mat-icon
                  class="text-base transition-transform duration-150"
                  [class.rotate-180]="card.detailExpanded"
                  aria-hidden="true"
                  svgIcon="expand_more"></mat-icon>
              </button>
              <button
                type="button"
                [attr.data-testid]="'c2pa-toggle-integrity-' + card.target"
                [disabled]="card.source === 'local'"
                (click)="onToggleIntegrity(card.target)"
                class="flex-1 py-2 rounded-xl border preflight-control-border bg-slate-800 hover:bg-slate-700 disabled:bg-slate-900 disabled:text-slate-400 disabled:border-slate-600 disabled:cursor-not-allowed text-xs text-slate-200 cursor-pointer transition-colors">
                Alternar Integridade
              </button>
              <button
                type="button"
                [attr.data-testid]="'c2pa-toggle-trust-' + card.target"
                [disabled]="card.source === 'local'"
                (click)="onToggleTrust(card.target)"
                class="flex-1 py-2 rounded-xl border preflight-control-border bg-slate-800 hover:bg-slate-700 disabled:bg-slate-900 disabled:text-slate-400 disabled:border-slate-600 disabled:cursor-not-allowed text-xs text-slate-200 cursor-pointer transition-colors">
                Alternar Confiança (I10c)
              </button>
            </div>
          </section>
        }
      </div>
    </div>
  `,
})
export class C2paTabComponent {
  readonly c2paStore = inject(C2paInspectionStore);
  private readonly hostRef = inject<ElementRef<HTMLElement>>(ElementRef);
  readonly appVersion = input.required<string>();
  readonly c2paAVerified = input<C2paVerifiedStatus | null>(null);
  readonly c2paBVerified = input<C2paVerifiedStatus | null>(null);
  readonly c2paAManifestDetail = input<C2PAManifestDetail | null | undefined>(undefined);
  readonly c2paBManifestDetail = input<C2PAManifestDetail | null | undefined>(undefined);
  readonly c2paAInspectState = input<C2paInspectState | null>(null);
  readonly c2paBInspectState = input<C2paInspectState | null>(null);
  readonly c2paBackendMessage = input<string | null | undefined>(undefined);
  readonly c2paBackendRemediation = input<string | null | undefined>(undefined);
  readonly audioASource = input<'demo' | 'local'>('demo');
  readonly audioBSource = input<'demo' | 'local'>('demo');
  readonly audioAName = input<string>('');
  readonly audioBName = input<string>('');
  readonly activeTarget = input<'A' | 'B' | null>(null);

  readonly toggleIntegrity = output<'A' | 'B'>();
  readonly toggleTrust = output<'A' | 'B'>();
  readonly dismissBackendNotice = output<void>();

  readonly expandedAssertions = signal<Set<number>>(new Set());
  readonly trustVisualTier = trustVisualTier;
  readonly trustBadgeLabel = trustBadgeLabel;

  readonly statusA = computed<C2paVerifiedStatus>(
    () => this.c2paAVerified() ?? this.c2paStore.c2paAVerified(),
  );
  readonly statusB = computed<C2paVerifiedStatus>(
    () => this.c2paBVerified() ?? this.c2paStore.c2paBVerified(),
  );
  readonly manifestA = computed<C2PAManifestDetail | null>(() => {
    const explicit = this.c2paAManifestDetail();
    return explicit !== undefined ? explicit : this.c2paStore.c2paAManifestDetail();
  });
  readonly manifestB = computed<C2PAManifestDetail | null>(() => {
    const explicit = this.c2paBManifestDetail();
    return explicit !== undefined ? explicit : this.c2paStore.c2paBManifestDetail();
  });
  readonly inspectStateA = computed<C2paInspectState>(
    () => this.c2paAInspectState() ?? this.c2paStore.c2paAInspectState(),
  );
  readonly inspectStateB = computed<C2paInspectState>(
    () => this.c2paBInspectState() ?? this.c2paStore.c2paBInspectState(),
  );
  readonly resolvedActiveTarget = computed<'A' | 'B'>(
    () => this.activeTarget() ?? this.c2paStore.activeInspectorTarget(),
  );
  readonly resolvedBackendMessage = computed<string | null>(() => {
    const explicit = this.c2paBackendMessage();
    return explicit !== undefined ? explicit : this.c2paStore.c2paBackendMessage();
  });
  readonly resolvedBackendRemediation = computed<string | null>(() => {
    const explicit = this.c2paBackendRemediation();
    return explicit !== undefined ? explicit : this.c2paStore.c2paBackendRemediation();
  });

  readonly targetCards = computed(() => [
    {
      target: 'A' as const,
      titleClass: 'text-cyan-400',
      iconClass: 'text-cyan-400',
      verified: this.statusA(),
      manifest: this.manifestA(),
      inspectState: this.inspectStateA(),
      source: this.audioASource(),
      fileName: this.audioAName(),
      detailExpanded: this.c2paStore.expandedTargetDetail() === 'A',
    },
    {
      target: 'B' as const,
      titleClass: 'text-amber-400',
      iconClass: 'text-amber-400',
      verified: this.statusB(),
      manifest: this.manifestB(),
      inspectState: this.inspectStateB(),
      source: this.audioBSource(),
      fileName: this.audioBName(),
      detailExpanded: this.c2paStore.expandedTargetDetail() === 'B',
    },
  ]);

  constructor() {
    effect(() => {
      const expanded = this.c2paStore.expandedTargetDetail();
      const pendingFocus = this.c2paStore.pendingExternalFocusTarget();
      if (!expanded) return;
      if (pendingFocus === expanded && typeof document !== 'undefined') {
        this.c2paStore.clearExternalFocusTarget();
        queueMicrotask(() => {
          const cardEl = this.hostRef.nativeElement.querySelector<HTMLElement>(
            `[data-testid="c2pa-card-${expanded}"]`,
          );
          cardEl?.focus({preventScroll: false});
        });
      }
    });
  }

  toggleTargetDetail(target: 'A' | 'B'): void {
    this.c2paStore.toggleTargetDetail(target);
  }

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

  inspectStateLabel(state: C2paInspectState): string {
    switch (state) {
      case 'inspecting':
        return 'analisando';
      case 'verified':
        return 'verificado';
      case 'unavailable':
        return 'indisponível';
      case 'failed':
        return 'falha';
      default:
        return 'demo';
    }
  }

  verificationRowTier(status: string | null | undefined): C2paTrustVisualTier {
    const normalized = (status ?? '').trim().toLowerCase();
    if (normalized === 'valid' || normalized === 'match') {
      return 'verified';
    }
    if (
      normalized === '' ||
      normalized === 'structural_only' ||
      normalized === 'scanning' ||
      normalized === 'not_checked_browser' ||
      normalized === 'not_checked' ||
      normalized === 'missing_manifest' ||
      normalized === 'missing'
    ) {
      return 'unverified';
    }
    return 'compromised';
  }

  verificationRowLabel(status: string | null | undefined): string {
    const normalized = (status ?? '').trim().toLowerCase();
    switch (normalized) {
      case 'valid':
        return 'Válido';
      case 'match':
        return 'Correspondente';
      case 'structural_only':
        return 'Apenas estrutural';
      case 'scanning':
        return 'Analisando';
      case 'not_checked_browser':
        return 'Não verificado (navegador)';
      case 'not_checked':
        return 'Não verificado';
      case '':
      case 'missing_manifest':
      case 'missing':
        return 'Sem manifesto';
      case 'invalid':
        return 'Inválido';
      case 'mismatch':
        return 'Divergente';
      case 'tampered':
        return 'Adulterado';
      case 'revoked':
        return 'Revogado';
      default:
        return 'Falha';
    }
  }

  isFailedNonMissing(state: C2paInspectState, verified: C2paVerifiedStatus): boolean {
    if (state !== 'failed') return false;
    return (
      verified.integrity !== 'missing' &&
      verified.integrity !== 'missing_manifest' &&
      verified.trust !== 'missing' &&
      verified.trust !== 'missing_manifest'
    );
  }

  summarizeAssertion(assertion: C2PAAssertion): string {
    const data = assertion.data ?? {};
    if (assertion.label === 'c2pa.actions' && Array.isArray(data['actions'])) {
      const names = (data['actions'] as {action?: string}[])
        .map(a => a?.action)
        .filter((a): a is string => typeof a === 'string' && a.length > 0);
      if (names.length > 0) return names.join(' · ');
    }
    if (typeof data['name'] === 'string' && data['name'].trim()) {
      return data['name'].trim();
    }
    if (typeof data['alg'] === 'string') {
      return data['alg'].toUpperCase();
    }
    const keys = Object.keys(data);
    return keys.length > 0 ? `${keys.length} campo(s)` : 'Detalhes';
  }

  formatAssertionData(data: Record<string, unknown>): string {
    try {
      return JSON.stringify(data, null, 2);
    } catch {
      return '{}';
    }
  }

  formatManifestJson(
    target: 'A' | 'B',
    manifest: C2PAManifestDetail | null,
    verified: C2paVerifiedStatus,
    inspectState: C2paInspectState,
    fileName: string,
  ): string {
    try {
      return JSON.stringify(
        manifest ?? {
          target,
          fileName: fileName || null,
          inspectState,
          verified,
          manifest: null,
        },
        null,
        2,
      );
    } catch {
      return '{}';
    }
  }
}
