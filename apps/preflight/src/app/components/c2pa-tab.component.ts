import {ChangeDetectionStrategy, Component, computed, inject, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {C2paVerifiedStatus} from '../models/tab-views.types';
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

      <!-- P0-1 Contract Highlight Banner -->
      <div class="bg-gradient-to-r from-indigo-950/40 to-slate-900 border border-indigo-500/30 rounded-2xl p-5">
        <div class="flex items-start gap-3">
          <div class="w-9 h-9 rounded-xl bg-indigo-500/20 text-indigo-400 flex items-center justify-center shrink-0">
            <mat-icon svgIcon="security"></mat-icon>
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

      <!-- C2PA Target A & B Cards -->
      <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
        <!-- C2PA Target A -->
        <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div class="flex items-center justify-between pb-3 border-b border-slate-800">
            <span class="font-bold text-sm text-cyan-400">Manifesto C2PA · Alvo A</span>
            <span
              class="text-xs font-mono px-2 py-0.5 rounded"
              [class.bg-emerald-950]="statusA().trust === 'trusted'"
              [class.text-emerald-300]="statusA().trust === 'trusted'"
              [class.bg-rose-950]="statusA().trust !== 'trusted'"
              [class.text-rose-300]="statusA().trust !== 'trusted'">
              {{ statusA().trust }}
            </span>
          } @else {
            <span class="text-amber-200 font-medium">Verificador local indisponível</span>
          }
        </div>
      </section>

          <!-- Checks -->
          <div class="space-y-2 text-xs">
            <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400">Integridade JUMBF (I10v)</span>
              <span
                class="font-mono font-bold uppercase"
                [class.text-emerald-400]="statusA().integrity === 'valid'"
                [class.text-amber-400]="statusA().integrity === 'structural_only' || statusA().integrity === 'scanning'"
                [class.text-rose-400]="statusA().integrity !== 'valid' && statusA().integrity !== 'structural_only' && statusA().integrity !== 'scanning'">
                {{ statusA().integrity }}
              </span>
            </div>
            <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400">Assinatura Digital X.509</span>
              <span
                class="font-mono font-bold uppercase"
                [class.text-emerald-400]="statusA().signature === 'valid'"
                [class.text-amber-400]="statusA().signature === 'not_checked_browser'"
                [class.text-rose-400]="statusA().signature !== 'valid' && statusA().signature !== 'not_checked_browser'">
                {{ statusA().signature }}
              </span>
            </div>
            <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400">Hard Binding SHA-256 (I3)</span>
              <span
                class="font-mono font-bold uppercase"
                [class.text-emerald-400]="statusA().hard_binding === 'match'"
                [class.text-amber-400]="statusA().hard_binding === 'not_checked'"
                [class.text-rose-400]="statusA().hard_binding !== 'match' && statusA().hard_binding !== 'not_checked'">
                {{ statusA().hard_binding }}
              </span>
            </div>
          </div>

          <!-- Store-backed X.509 Certificate Summary -->
          @if (manifestA(); as detailA) {
            <div
              data-testid="c2pa-cert-summary-A"
              class="p-3 bg-slate-950 rounded-xl border border-slate-800 text-[11px] font-mono space-y-1">
              <div class="flex items-center justify-between gap-2">
                <span class="text-slate-400 text-[10px]">Cadeia de Certificação X.509</span>
                <span class="text-[10px] text-cyan-300">{{ detailA.assertions.length }} asserção(ões)</span>
              </div>
              <div class="text-slate-300 truncate">Emissor: {{ detailA.certificate.issuer }}</div>
              <div class="text-slate-300 truncate">Sujeito: {{ detailA.certificate.subject }}</div>
              <div class="text-slate-400 truncate">S/N: {{ detailA.certificate.serialNumber }}</div>
              <div class="text-slate-400 truncate">Gerador: {{ detailA.claimGenerator }}</div>
            </div>
          } @else {
            <div
              data-testid="c2pa-cert-missing-A"
              class="p-3 bg-rose-950/30 rounded-xl border border-rose-500/30 text-xs space-y-1">
              <div class="flex items-center gap-1.5 font-semibold text-rose-300">
                <mat-icon class="text-[15px]" aria-hidden="true" svgIcon="error_outline"></mat-icon>
                <span>Manifesto C2PA Ausente</span>
              </div>
              <p class="text-[11px] text-slate-300">
                Nenhum certificado X.509 ou manifesto C2PA analisado disponível para o Alvo A.
              </p>
            </div>
          }

          <!-- Action buttons -->
          <div class="flex flex-wrap items-center gap-2 pt-2">
            <button
              type="button"
              data-testid="c2pa-open-drawer-A"
              (click)="c2paStore.openInspector('A')"
              class="w-full py-2 px-3 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-xs font-semibold text-cyan-200 flex items-center justify-center gap-1.5 transition-colors cursor-pointer">
              <mat-icon class="text-sm" aria-hidden="true" svgIcon="policy"></mat-icon>
              <span>Inspecionar Manifesto Completo</span>
            </button>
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

        <!-- C2PA Target B -->
        <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div class="flex items-center justify-between pb-3 border-b border-slate-800">
            <span class="font-bold text-sm text-amber-400">Manifesto C2PA · Alvo B</span>
            <span
              class="text-xs font-mono px-2 py-0.5 rounded"
              [class.bg-emerald-950]="statusB().trust === 'trusted'"
              [class.text-emerald-300]="statusB().trust === 'trusted'"
              [class.bg-rose-950]="statusB().trust !== 'trusted'"
              [class.text-rose-300]="statusB().trust !== 'trusted'">
              {{ statusB().trust }}
            </span>
          </div>

          <!-- Checks -->
          <div class="space-y-2 text-xs">
            <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400">Integridade JUMBF (I10v)</span>
              <span
                class="font-mono font-bold uppercase"
                [class.text-emerald-400]="statusB().integrity === 'valid'"
                [class.text-amber-400]="statusB().integrity === 'structural_only' || statusB().integrity === 'scanning'"
                [class.text-rose-400]="statusB().integrity !== 'valid' && statusB().integrity !== 'structural_only' && statusB().integrity !== 'scanning'">
                {{ statusB().integrity }}
              </span>
            </div>
            <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400">Assinatura Digital X.509</span>
              <span
                class="font-mono font-bold uppercase"
                [class.text-emerald-400]="statusB().signature === 'valid'"
                [class.text-amber-400]="statusB().signature === 'not_checked_browser'"
                [class.text-rose-400]="statusB().signature !== 'valid' && statusB().signature !== 'not_checked_browser'">
                {{ statusB().signature }}
              </span>
            </div>
            <div class="flex items-center justify-between bg-slate-950/60 p-2.5 rounded-xl border border-slate-800/80">
              <span class="text-slate-400">Hard Binding SHA-256 (I3)</span>
              <span
                class="font-mono font-bold uppercase"
                [class.text-emerald-400]="statusB().hard_binding === 'match'"
                [class.text-amber-400]="statusB().hard_binding === 'not_checked'"
                [class.text-rose-400]="statusB().hard_binding !== 'match' && statusB().hard_binding !== 'not_checked'">
                {{ statusB().hard_binding }}
              </span>
            </div>
          </div>
        </article>

          <!-- Store-backed X.509 Certificate Summary -->
          @if (manifestB(); as detailB) {
            <div
              data-testid="c2pa-cert-summary-B"
              class="p-3 bg-slate-950 rounded-xl border border-slate-800 text-[11px] font-mono space-y-1">
              <div class="flex items-center justify-between gap-2">
                <span class="text-slate-400 text-[10px]">Cadeia de Certificação X.509</span>
                <span class="text-[10px] text-amber-300">{{ detailB.assertions.length }} asserção(ões)</span>
              </div>
              <div class="text-slate-300 truncate">Emissor: {{ detailB.certificate.issuer }}</div>
              <div class="text-slate-300 truncate">Sujeito: {{ detailB.certificate.subject }}</div>
              <div class="text-slate-400 truncate">S/N: {{ detailB.certificate.serialNumber }}</div>
              <div class="text-slate-400 truncate">Gerador: {{ detailB.claimGenerator }}</div>
            </div>
          } @else {
            <div
              data-testid="c2pa-cert-missing-B"
              class="p-3 bg-rose-950/30 rounded-xl border border-rose-500/30 text-xs space-y-1">
              <div class="flex items-center gap-1.5 font-semibold text-rose-300">
                <mat-icon class="text-[15px]" aria-hidden="true" svgIcon="error_outline"></mat-icon>
                <span>Manifesto C2PA Ausente</span>
              </div>
              <p class="text-[11px] text-slate-300">
                Nenhum certificado X.509 ou manifesto C2PA analisado disponível para o Alvo B.
              </p>
            </div>
          }

          <!-- Action buttons -->
          <div class="flex flex-wrap items-center gap-2 pt-2">
            <button
              type="button"
              data-testid="c2pa-open-drawer-B"
              (click)="c2paStore.openInspector('B')"
              class="w-full py-2 px-3 rounded-xl bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-xs font-semibold text-amber-200 flex items-center justify-center gap-1.5 transition-colors cursor-pointer">
              <mat-icon class="text-sm" aria-hidden="true" svgIcon="policy"></mat-icon>
              <span>Inspecionar Manifesto Completo</span>
            </button>
            <button
              type="button"
              (click)="toggleIntegrity.emit('B')"
              class="flex-1 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer">
              Alternar Integridade
            </button>
            <button
              type="button"
              (click)="toggleTrust.emit('B')"
              class="flex-1 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer">
              Alternar Confiança (I10c)
            </button>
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

  readonly statusA = computed<C2paVerifiedStatus>(
    () => this.c2paAVerified() ?? this.c2paStore.c2paAVerified(),
  );
  readonly statusB = computed<C2paVerifiedStatus>(
    () => this.c2paBVerified() ?? this.c2paStore.c2paBVerified(),
  );
  readonly manifestA = this.c2paStore.c2paAManifestDetail;
  readonly manifestB = this.c2paStore.c2paBManifestDetail;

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
