import {A11yModule} from '@angular/cdk/a11y';
import {DOCUMENT, isPlatformBrowser} from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  OnDestroy,
  PLATFORM_ID,
  computed,
  inject,
} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {C2PAAssertion} from '../models/arkhe.types';
import {C2paProvenanceStore} from '../services/c2pa-provenance.store';

let nextDrawerTitleId = 0;

@Component({
  selector: 'app-c2pa-manifest-drawer',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [A11yModule, MatIconModule],
  host: {
    '(document:keydown.escape)': 'onEscapeKey($event)',
  },
  template: `
    <div
      class="fixed inset-0 z-50 flex justify-end"
      data-testid="c2pa-manifest-drawer-backdrop">
      <button
        type="button"
        tabindex="-1"
        aria-label="Fechar inspetor de manifesto C2PA"
        (click)="close()"
        class="fixed inset-0 bg-black/65 backdrop-blur-xs cursor-default"></button>
      <aside
        role="dialog"
        aria-modal="true"
        [attr.aria-labelledby]="titleId"
        tabindex="-1"
        cdkTrapFocus
        [cdkTrapFocusAutoCapture]="true"
        data-testid="c2pa-manifest-drawer"
        class="relative z-10 w-full max-w-lg h-full bg-[#151b2b] border-l border-slate-700/80 shadow-2xl flex flex-col overflow-hidden text-[#dde2f8]">
        <!-- Drawer Header -->
        <div class="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-3 bg-[#191f2f]/80 shrink-0">
          <div class="flex items-center gap-2.5 min-w-0">
            <mat-icon
              class="text-[20px] text-cyan-400 shrink-0"
              aria-hidden="true"
              svgIcon="security"></mat-icon>
            <h2 [id]="titleId" class="text-sm font-semibold text-white truncate">
              Inspetor de Manifesto C2PA · Alvo {{ store.activeInspectorTarget() }}
            </h2>
          </div>

          <div class="flex items-center gap-2 shrink-0">
            <!-- A/B Target Switcher Pills -->
            <div
              class="flex items-center p-0.5 rounded-lg bg-slate-950 border border-slate-700/80"
              role="group"
              aria-label="Alternar alvo inspecionado">
              <button
                type="button"
                data-testid="drawer-target-pill-A"
                [attr.aria-pressed]="store.activeInspectorTarget() === 'A'"
                (click)="store.selectInspectorTarget('A')"
                class="px-2.5 py-0.5 rounded text-xs font-mono font-semibold transition-colors cursor-pointer"
                [class]="store.activeInspectorTarget() === 'A'
                  ? 'bg-cyan-500 text-slate-950'
                  : 'text-slate-300 hover:text-white'">
                A
              </button>
              <button
                type="button"
                data-testid="drawer-target-pill-B"
                [attr.aria-pressed]="store.activeInspectorTarget() === 'B'"
                (click)="store.selectInspectorTarget('B')"
                class="px-2.5 py-0.5 rounded text-xs font-mono font-semibold transition-colors cursor-pointer"
                [class]="store.activeInspectorTarget() === 'B'
                  ? 'bg-cyan-500 text-slate-950'
                  : 'text-slate-300 hover:text-white'">
                B
              </button>
            </div>

            <button
              type="button"
              data-testid="c2pa-drawer-close-btn"
              aria-label="Fechar inspetor de manifesto C2PA"
              (click)="close()"
              class="p-1.5 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer">
              <mat-icon class="text-[18px]" aria-hidden="true" svgIcon="close"></mat-icon>
            </button>
          </div>
        </div>

        <!-- Drawer Scrollable Content -->
        <div class="p-5 flex-1 overflow-y-auto space-y-4">
          @if (store.activeInspectorState() === 'inspecting') {
            <div
              data-testid="c2pa-drawer-inspecting"
              class="rounded-xl bg-slate-900/70 border border-cyan-500/30 p-4 flex items-center gap-3 text-xs text-cyan-200">
              <mat-icon class="text-cyan-400 animate-spin" aria-hidden="true" svgIcon="sync"></mat-icon>
              <span>Inspecionando manifesto C2PA e cadeia de certificação X.509…</span>
            </div>
          }

          @if (manifest(); as detail) {
            <!-- Verification Summary Row -->
            <div class="rounded-xl bg-[#191f2f] border border-slate-700/70 p-4 space-y-2.5">
              <div class="flex items-start justify-between gap-3">
                <div class="min-w-0 space-y-0.5">
                  <span class="text-[11px] text-slate-400 block">Claim Generator</span>
                  <span
                    data-testid="drawer-claim-generator"
                    class="text-xs font-mono text-white break-words block">
                    {{ detail.claimGenerator }}
                  </span>
                </div>
                <span
                  data-testid="drawer-trust-badge"
                  class="px-2.5 py-1 rounded text-xs font-mono font-semibold shrink-0 border"
                  [class]="trustBadgeClass()">
                  {{ displayedTrustStatus() }}
                </span>
              </div>
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-2 border-t border-slate-800/80 text-xs">
                <div class="min-w-0">
                  <span class="text-[11px] text-slate-400 block">Título do Manifesto</span>
                  <span class="text-slate-200 font-medium break-words">{{ detail.title }}</span>
                </div>
                <div class="min-w-0">
                  <span class="text-[11px] text-slate-400 block">Formato</span>
                  <span class="text-slate-200 font-mono break-all">{{ detail.format }}</span>
                </div>
              </div>
            </div>

            <!-- Cadeia de Certificação X.509 Card -->
            <section
              aria-label="Cadeia de Certificação X.509"
              data-testid="drawer-x509-card"
              class="rounded-xl bg-[#191f2f] border border-slate-700/70 overflow-hidden">
              <div class="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between bg-slate-900/60">
                <span class="text-xs font-semibold text-white">Cadeia de Certificação X.509</span>
                <mat-icon
                  data-testid="drawer-x509-status-icon"
                  class="text-[16px]"
                  [class.text-emerald-400]="isCryptographicallyTrusted()"
                  [class.text-amber-400]="!isCryptographicallyTrusted() && displayedTrustStatus() !== 'revoked'"
                  [class.text-rose-400]="!isCryptographicallyTrusted() && displayedTrustStatus() === 'revoked'"
                  aria-hidden="true"
                  [svgIcon]="isCryptographicallyTrusted() ? 'verified' : 'warning'"></mat-icon>
              </div>
              <dl class="divide-y divide-slate-800/70 text-xs">
                <div class="px-4 py-2.5 flex items-start justify-between gap-3">
                  <dt class="text-slate-400 shrink-0">Emissor</dt>
                  <dd data-testid="drawer-cert-issuer" class="font-mono text-slate-100 text-right break-all">
                    {{ detail.certificate.issuer }}
                  </dd>
                </div>
                <div class="px-4 py-2.5 flex items-start justify-between gap-3">
                  <dt class="text-slate-400 shrink-0">Sujeito</dt>
                  <dd data-testid="drawer-cert-subject" class="font-mono text-slate-100 text-right break-all">
                    {{ detail.certificate.subject }}
                  </dd>
                </div>
                <div class="px-4 py-2.5 flex items-start justify-between gap-3">
                  <dt class="text-slate-400 shrink-0">Número de Série</dt>
                  <dd data-testid="drawer-cert-serial" class="font-mono text-slate-100 text-right break-all">
                    {{ detail.certificate.serialNumber }}
                  </dd>
                </div>
                <div class="px-4 py-2.5 flex items-start justify-between gap-3">
                  <dt class="text-slate-400 shrink-0">Validade</dt>
                  <dd data-testid="drawer-cert-validity" class="font-mono text-slate-100 text-right">
                    {{ detail.certificate.validFrom }} → {{ detail.certificate.validTo }}
                  </dd>
                </div>
                <div class="px-4 py-2.5 space-y-1">
                  <dt class="text-slate-400">Fingerprint SHA-256</dt>
                  <dd data-testid="drawer-cert-fingerprint" class="font-mono text-cyan-300 break-all">
                    {{ detail.certificate.fingerprintSha256 }}
                  </dd>
                </div>
              </dl>
            </section>

            <!-- Hard Binding SHA-256 Card -->
            <section
              aria-label="Hard Binding SHA-256"
              class="rounded-xl bg-[#191f2f] border border-slate-700/70 p-4 space-y-1.5">
              <div class="flex items-center justify-between gap-2">
                <span class="text-xs font-semibold text-white">Hard Binding SHA-256</span>
                <span
                  class="inline-flex items-center gap-1 text-xs font-mono"
                  [class.text-emerald-400]="status().hard_binding === 'match'"
                  [class.text-amber-400]="status().hard_binding === 'not_checked'"
                  [class.text-rose-400]="status().hard_binding !== 'match' && status().hard_binding !== 'not_checked'">
                  <mat-icon
                    class="text-[14px]"
                    aria-hidden="true"
                    [svgIcon]="status().hard_binding === 'match' ? 'check_circle' : 'warning'"></mat-icon>
                  <span>{{ status().hard_binding === 'match' ? 'Íntegro' : status().hard_binding }}</span>
                </span>
              </div>
              <p
                data-testid="drawer-hard-binding-hash"
                class="text-xs font-mono text-slate-300 break-all">
                {{ detail.hardBindingSha256 }}
              </p>
            </section>

            <!-- Asserções C2PA Section -->
            <section aria-label="Asserções C2PA" class="space-y-2.5">
              <div class="flex items-center justify-between">
                <h3 class="text-xs font-semibold text-slate-300">Asserções C2PA</h3>
                <span class="text-[11px] font-mono text-slate-400">
                  {{ detail.assertions.length }} asserção(ões)
                </span>
              </div>

              @if (detail.assertions.length === 0) {
                <div class="rounded-xl bg-[#191f2f] border border-slate-800 p-3.5 text-xs text-slate-400">
                  Nenhuma asserção estruturada presente neste manifesto.
                </div>
              } @else {
                @for (assertion of detail.assertions; track assertion.label + '-' + $index) {
                  <div
                    data-testid="drawer-assertion-item"
                    class="rounded-xl bg-[#191f2f] border border-slate-700/70 p-3.5 space-y-1.5">
                    <div class="flex items-center justify-between gap-2">
                      <span class="text-xs font-mono font-semibold text-cyan-300 break-all">
                        {{ assertion.label }}
                      </span>
                    </div>
                    <pre class="text-[11px] font-mono text-slate-200 whitespace-pre-wrap break-all bg-slate-950/70 rounded-lg p-2.5 border border-slate-800/80">{{ formatAssertionData(assertion) }}</pre>
                  </div>
                }
              }
            </section>
          } @else {
            <!-- Explicit Missing-Manifest State (Zero Hardcoded Certificates) -->
            <section
              data-testid="drawer-missing-manifest"
              class="rounded-xl bg-rose-950/30 border border-rose-500/40 p-5 space-y-4">
              <div class="flex items-start gap-3">
                <mat-icon class="text-rose-400 text-[22px] shrink-0" aria-hidden="true" svgIcon="error_outline"></mat-icon>
                <div class="space-y-1">
                  <h3 class="text-sm font-semibold text-rose-200">Manifesto C2PA Ausente</h3>
                  <p class="text-xs text-slate-200 leading-relaxed">
                    Nenhum manifesto C2PA assinado ou cadeia de certificação X.509 foi encontrado para o Alvo {{ store.activeInspectorTarget() }}.
                  </p>
                </div>
              </div>

              <dl class="space-y-2 text-xs">
                <div class="flex items-center justify-between bg-slate-950/60 px-3 py-2 rounded-lg border border-slate-800">
                  <dt class="text-slate-400">Integridade JUMBF</dt>
                  <dd class="font-mono font-semibold uppercase text-rose-300">{{ status().integrity }}</dd>
                </div>
                <div class="flex items-center justify-between bg-slate-950/60 px-3 py-2 rounded-lg border border-slate-800">
                  <dt class="text-slate-400">Assinatura X.509</dt>
                  <dd class="font-mono font-semibold uppercase text-rose-300">{{ status().signature }}</dd>
                </div>
                <div class="flex items-center justify-between bg-slate-950/60 px-3 py-2 rounded-lg border border-slate-800">
                  <dt class="text-slate-400">Hard Binding SHA-256</dt>
                  <dd class="font-mono font-semibold uppercase text-rose-300">{{ status().hard_binding }}</dd>
                </div>
                <div class="flex items-center justify-between bg-slate-950/60 px-3 py-2 rounded-lg border border-slate-800">
                  <dt class="text-slate-400">Confiança</dt>
                  <dd class="font-mono font-semibold uppercase text-rose-300">{{ status().trust }}</dd>
                </div>
              </dl>
            </section>
          }
        </div>
      </aside>
    </div>
  `,
})
export class C2paManifestDrawerComponent implements OnDestroy {
  private readonly document = inject(DOCUMENT);
  private readonly platformId = inject(PLATFORM_ID);
  private readonly previouslyFocusedElement: HTMLElement | null;

  readonly store = inject(C2paProvenanceStore);
  readonly titleId = `c2pa-manifest-drawer-title-${++nextDrawerTitleId}`;

  readonly status = this.store.activeInspectorStatus;
  readonly manifest = this.store.activeInspectorManifest;

  readonly isCryptographicallyTrusted = computed(() => {
    const st = this.status();
    const certStatus = this.manifest()?.certificate.status;
    return (
      st.source !== 'browser_jumbf_scan' &&
      st.signature === 'valid' &&
      st.trust === 'trusted' &&
      certStatus === 'trusted'
    );
  });

  readonly displayedTrustStatus = computed(() => {
    const st = this.status();
    if (st.source === 'browser_jumbf_scan') {
      return st.trust || 'not_checked_cli_required';
    }
    if (this.isCryptographicallyTrusted()) {
      return 'trusted';
    }
    const certStatus = this.manifest()?.certificate.status;
    if (certStatus === 'revoked') {
      return 'revoked';
    }
    if (certStatus === 'trusted') {
      return st.trust && st.trust !== 'trusted' ? st.trust : 'untrusted_self_signed';
    }
    return certStatus ?? st.trust ?? 'untrusted_self_signed';
  });

  readonly trustBadgeClass = computed(() => {
    if (this.isCryptographicallyTrusted()) {
      return 'bg-emerald-950/80 border-emerald-500/40 text-emerald-300';
    }
    if (this.displayedTrustStatus() === 'revoked') {
      return 'bg-rose-950/80 border-rose-500/40 text-rose-300';
    }
    return 'bg-amber-950/80 border-amber-500/40 text-amber-300';
  });

  constructor() {
    this.previouslyFocusedElement = isPlatformBrowser(this.platformId)
      ? (this.document.activeElement as HTMLElement | null)
      : null;
  }

  onEscapeKey(event: Event): void {
    event.preventDefault();
    this.close();
  }

  close(): void {
    this.store.closeInspector();
  }

  formatAssertionData(assertion: C2PAAssertion): string {
    return JSON.stringify(assertion.data, null, 2);
  }

  ngOnDestroy(): void {
    if (
      isPlatformBrowser(this.platformId) &&
      this.previouslyFocusedElement &&
      this.previouslyFocusedElement.isConnected &&
      typeof this.previouslyFocusedElement.focus === 'function'
    ) {
      this.previouslyFocusedElement.focus();
    }
  }
}
