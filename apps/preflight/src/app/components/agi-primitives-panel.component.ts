import {
  CUSTOM_ELEMENTS_SCHEMA,
  ChangeDetectionStrategy,
  Component,
  computed,
  input,
  output,
  signal,
} from '@angular/core';
import {
  type ArkheAgiActionGateId,
  type ArkheAgiBitllmHealth,
  type ArkheAgiCopyDetail,
  type ArkheAgiFreezeGateStatus,
  type ArkheAgiModalKind,
  type ArkheAgiNodeMode,
  type ArkheAgiOperationalProfile,
  type ArkheAgiPqcStatus,
  type ArkheAgiSubmitDetail,
  type ArkheAgiTauState,
  registerArkheElements,
} from '@arkhe/ui/elements';
import {
  ArkheLedger,
  EpistemicTauSnapshot,
  PreflightVerificationReport,
} from '../models/arkhe.types';

/**
 * Wrapper fino em Angular 21 Signals para as primitivas fail-closed AGI
 * exportadas por `@arkhe/ui/elements` (`arkhe-agi-top-bar`,
 * `arkhe-agi-evidence-inspector` e `arkhe-agi-fail-closed-modal`).
 *
 * Toda a validação fail-closed reside exclusivamente nos Custom Elements.
 */
@Component({
  selector: 'app-agi-primitives-panel',
  changeDetection: ChangeDetectionStrategy.OnPush,
  schemas: [CUSTOM_ELEMENTS_SCHEMA],
  template: `
    <section
      data-testid="preflight-agi-primitives-panel"
      aria-label="Primitivas AGI fail-closed (@arkhe/ui/elements)"
      class="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 class="text-sm font-semibold text-white">
            Primitivas AGI Fail-Closed (@arkhe/ui/elements)
          </h3>
          <p class="text-xs text-slate-300">
            Estado epistêmico e controles normativos mediados diretamente pelos Custom Elements canônicos.
          </p>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="agi-open-dispatch-modal-btn"
            (click)="openModal('agi-dispatch-action')"
            class="px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border preflight-control-border text-slate-100 text-xs font-medium transition-colors cursor-pointer">
            Despachar Ação AGI
          </button>
          <button
            type="button"
            data-testid="agi-open-containment-modal-btn"
            (click)="openModal('agi-containment-control')"
            class="px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border preflight-control-border text-slate-100 text-xs font-medium transition-colors cursor-pointer">
            Controle de Contenção
          </button>
          <button
            type="button"
            data-testid="agi-open-promotion-modal-btn"
            (click)="openModal('agi-model-promotion')"
            class="px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border preflight-control-border text-slate-100 text-xs font-medium transition-colors cursor-pointer">
            Promoção ModelRegistry
          </button>
        </div>
      </div>

      <arkhe-agi-top-bar
        data-testid="preflight-agi-top-bar"
        [attr.tau]="agiTauState()"
        [attr.freeze-gate]="freezeGate()"
        [attr.bitllm-health]="bitllmHealth()"
        [attr.operational-profile]="effectiveOperationalProfile()"
        [attr.p2p-connected]="p2pConnected() ? 'true' : 'false'"
        [attr.recovery-mode]="recoveryMode() ? 'true' : 'false'"
        [attr.node-mode]="nodeMode()"></arkhe-agi-top-bar>

      <arkhe-agi-evidence-inspector
        data-testid="preflight-agi-evidence-inspector"
        [attr.payload-json]="evidencePayloadJson()"
        [attr.jcs-sha256]="jcsDigest()"
        [attr.pqc-status]="pqcStatus()"
        (arkhe-copy)="onEvidenceCopied($event)"></arkhe-agi-evidence-inspector>

      <arkhe-agi-fail-closed-modal
        data-testid="preflight-agi-fail-closed-modal"
        [attr.modal-kind]="activeModalKind() ?? 'agi-dispatch-action'"
        [attr.open]="activeModalKind() ? 'true' : null"
        [attr.tau]="agiTauState()"
        [attr.freeze-gate]="freezeGate()"
        [attr.gates-passed]="gatesPassedAttr()"
        [attr.o06-passed]="o06Passed()"
        [attr.o06-total]="o06Total()"
        [attr.current-digest]="effectiveCurrentDigest()"
        [attr.candidate-digest]="candidateDigest()"
        [attr.confirm-step]="confirmStep()"
        (arkhe-submit)="onModalSubmit($event)"
        (arkhe-close)="closeModal()"></arkhe-agi-fail-closed-modal>
    </section>
  `,
})
export class AgiPrimitivesPanelComponent {
  readonly epistemicTau = input.required<EpistemicTauSnapshot>();
  readonly verificationReport = input<PreflightVerificationReport | null>(null);
  readonly currentLedger = input.required<ArkheLedger>();
  readonly freezeGate = input<ArkheAgiFreezeGateStatus>('NOT_AUTHORIZED');
  readonly bitllmHealth = input<ArkheAgiBitllmHealth>('OFFLINE');
  readonly operationalProfile = input<ArkheAgiOperationalProfile | null>(null);
  readonly p2pConnected = input<boolean>(false);
  readonly recoveryMode = input<boolean>(false);
  readonly nodeMode = input<ArkheAgiNodeMode>('browser-outbound');
  readonly pqcStatus = input<ArkheAgiPqcStatus>('HOLD');
  readonly gatesPassed = input<readonly ArkheAgiActionGateId[]>([]);
  readonly o06Passed = input<number>(0);
  readonly o06Total = input<number>(48);
  readonly currentDigest = input<string>('');
  readonly candidateDigest = input<string>('');
  readonly confirmStep = input<'1' | '2'>('1');

  readonly activeModalKind = signal<ArkheAgiModalKind | null>(null);

  readonly agiActionSubmitted = output<ArkheAgiSubmitDetail>();
  readonly evidenceCopied = output<ArkheAgiCopyDetail>();

  readonly gatesPassedAttr = computed<string>(() => this.gatesPassed().join(','));

  readonly effectiveCurrentDigest = computed<string>(
    () => this.currentDigest().trim() || this.jcsDigest(),
  );

  readonly agiTauState = computed<ArkheAgiTauState>(() => {
    const state = this.epistemicTau().state;
    if (state === 'VERIFICADO') return 'VERIFIED';
    if (state === 'NAO_DEMONSTRADO') return 'MISSING';
    return 'HOLD';
  });

  readonly effectiveOperationalProfile = computed<ArkheAgiOperationalProfile | null>(() => {
    const requested = this.operationalProfile();
    if (requested === null) return null;
    if (this.recoveryMode() || requested === 'RECOVERY') return 'RECOVERY';
    if (this.agiTauState() !== 'VERIFIED') return 'DEGRADED';
    return requested;
  });

  readonly jcsDigest = computed<string>(() => {
    const raw = (this.currentLedger().target_a.sha256 ?? '').trim();
    if (!raw) return '';
    return raw.startsWith('sha256:') ? raw : `sha256:${raw}`;
  });

  readonly evidencePayloadJson = computed<string>(() => {
    const tau = this.epistemicTau();
    const rep = this.verificationReport();
    const ledger = this.currentLedger();
    return JSON.stringify({
      schema: 'arkhe.preflight.agi-evidence.v1',
      tau: this.agiTauState(),
      canonical_tau: tau.descriptor.canonicalTauLabel,
      overall_status: rep?.overallStatus ?? 'PENDING',
      mode: rep?.mode ?? null,
      target_a_sha256: ledger.target_a.sha256,
      target_b_sha256: ledger.target_b.sha256,
      freeze_gate: this.freezeGate(),
    });
  });

  constructor() {
    registerArkheElements();
  }

  openModal(kind: ArkheAgiModalKind): void {
    this.activeModalKind.set(kind);
  }

  closeModal(): void {
    this.activeModalKind.set(null);
  }

  onModalSubmit(event: Event): void {
    const detail = (event as CustomEvent<ArkheAgiSubmitDetail>).detail;
    if (detail) {
      this.agiActionSubmitted.emit(detail);
    }
  }

  onEvidenceCopied(event: Event): void {
    const detail = (event as CustomEvent<ArkheAgiCopyDetail>).detail;
    if (detail) {
      this.evidenceCopied.emit(detail);
    }
  }
}
