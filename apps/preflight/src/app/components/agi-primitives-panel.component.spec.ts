import { TestBed } from '@angular/core/testing';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AgiPrimitivesPanelComponent } from './agi-primitives-panel.component';
import {
  ArkheLedger,
  EpistemicTauSnapshot,
  PreflightVerificationReport,
} from '../models/arkhe.types';

const VALID_SHA256 =
  '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';

const sampleLedger: ArkheLedger = {
  schema_version: 'arkhe.ledger.v1',
  ledger_id: 'ledger-test-01',
  created_at_utc: '2026-12-31T00:00:00Z',
  target_a: {
    filename: 'target_a.wav',
    sha256: VALID_SHA256,
    duration_sec: 12.5,
  },
  target_b: {
    filename: 'target_b.wav',
    sha256: VALID_SHA256,
    duration_sec: 12.5,
  },
  merkle_root: VALID_SHA256,
  checks: [],
} as unknown as ArkheLedger;

const verifiedTau: EpistemicTauSnapshot = {
  state: 'VERIFICADO',
  descriptor: {
    state: 'VERIFICADO',
    canonicalTauLabel: 'CONFIRMADO',
    shortBadgePtBr: 'τ VERIFICADO',
    labelPtBr: 'Verificado',
    descriptionPtBr: 'Evidência criptográfica validada.',
  },
  evidence: {
    sourceLabelPtBr: 'Preflight Verifier',
    summaryPtBr: 'Checks aprovados',
  },
} as unknown as EpistemicTauSnapshot;

const sampleReport: PreflightVerificationReport = {
  overallStatus: 'PASS',
  isReleaseGrade: true,
  mode: 'strict',
  hardFailures: [],
  checks: [],
} as unknown as PreflightVerificationReport;

describe('AgiPrimitivesPanelComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [AgiPrimitivesPanelComponent],
    }).compileComponents();
  });

  it('aplica padrões fail-closed (bitllm-health=UNKNOWN, freeze-gate=NOT_AUTHORIZED, O-06=0/48, step2=false)', () => {
    const fixture = TestBed.createComponent(AgiPrimitivesPanelComponent);
    fixture.componentRef.setInput('epistemicTau', verifiedTau);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('currentLedger', sampleLedger);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const topBar = el.querySelector('arkhe-agi-top-bar');
    const modal = el.querySelector('arkhe-agi-fail-closed-modal');

    expect(topBar?.getAttribute('bitllm-health')).toBe('UNKNOWN');
    expect(topBar?.getAttribute('freeze-gate')).toBe('NOT_AUTHORIZED');
    expect(modal?.getAttribute('gates-passed')).toBe('');
    expect(modal?.getAttribute('pending-gates')).toBe('1');
    expect(modal?.getAttribute('o06-passed-count')).toBe('0');
    expect(modal?.getAttribute('o06-total-count')).toBe('48');
    expect(modal?.getAttribute('step2-confirmed')).toBe('false');
  });

  it('rejeita G1..G4 legado e libera despacho AGI somente com G0..G5 completo', () => {
    const fixture = TestBed.createComponent(AgiPrimitivesPanelComponent);
    fixture.componentRef.setInput('epistemicTau', verifiedTau);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('currentLedger', sampleLedger);
    fixture.componentRef.setInput('freezeGate', 'AUTHORIZED');
    fixture.componentRef.setInput('gatesPassed', ['G1', 'G2', 'G3', 'G4']);
    fixture.detectChanges();

    const submitSpy = vi.fn();
    fixture.componentInstance.agiActionSubmitted.subscribe(submitSpy);

    const el = fixture.nativeElement as HTMLElement;
    const openDispatchBtn = el.querySelector(
      '[data-testid="agi-open-dispatch-modal-btn"]',
    ) as HTMLButtonElement;
    openDispatchBtn.click();
    fixture.detectChanges();

    const modal = el.querySelector('arkhe-agi-fail-closed-modal')!;
    modal.setAttribute('action-scope', 'usf://agi/preflight/verify');
    modal.setAttribute('consent-scope', 'lgpd:auditoria-preflight');
    modal.setAttribute('budget-cost', '5');
    modal.setAttribute('budget-remaining', '20');
    modal.setAttribute('pii-detected', 'false');
    modal.setAttribute('safety-veto', 'false');

    const submitBtnLegacy = modal.shadowRoot?.querySelector(
      '[data-testid="agi-modal-submit-btn"]',
    ) as HTMLButtonElement;
    submitBtnLegacy.click();
    expect(submitSpy).not.toHaveBeenCalled();

    fixture.componentRef.setInput('gatesPassed', ['G0', 'G1', 'G2', 'G3', 'G4', 'G5']);
    fixture.detectChanges();

    const submitBtnFull = modal.shadowRoot?.querySelector(
      '[data-testid="agi-modal-submit-btn"]',
    ) as HTMLButtonElement;
    submitBtnFull.click();
    expect(submitSpy).toHaveBeenCalledTimes(1);
    expect(submitSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        modalKind: 'agi-dispatch-action',
        verdict: 'ALLOWED',
      }),
    );
  });

  it('exige O-06 (48/48) e confirmação em 2 etapas no modal agi-model-promotion', () => {
    const fixture = TestBed.createComponent(AgiPrimitivesPanelComponent);
    fixture.componentRef.setInput('epistemicTau', verifiedTau);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('currentLedger', sampleLedger);
    fixture.componentRef.setInput('freezeGate', 'AUTHORIZED');
    fixture.componentRef.setInput('pendingGates', 0);
    fixture.componentRef.setInput('o06PassedCount', 47);
    fixture.componentRef.setInput('o06TotalCount', 48);
    fixture.componentRef.setInput('step2Confirmed', false);
    fixture.detectChanges();

    const submitSpy = vi.fn();
    fixture.componentInstance.agiActionSubmitted.subscribe(submitSpy);

    const el = fixture.nativeElement as HTMLElement;
    const openPromoBtn = el.querySelector(
      '[data-testid="agi-open-promotion-modal-btn"]',
    ) as HTMLButtonElement;
    openPromoBtn.click();
    fixture.detectChanges();

    const modal = el.querySelector('arkhe-agi-fail-closed-modal')!;
    modal.setAttribute('model-id', 'arkhe-nc1-candidate-v4');
    modal.setAttribute('registry-op', 'promote');
    modal.setAttribute('expressivity', 'NC1');
    modal.setAttribute('evidence-digest', `sha256:${VALID_SHA256}`);

    (
      modal.shadowRoot?.querySelector('[data-testid="agi-modal-submit-btn"]') as HTMLButtonElement
    ).click();
    expect(submitSpy).not.toHaveBeenCalled();

    fixture.componentRef.setInput('o06PassedCount', 48);
    fixture.detectChanges();
    (
      modal.shadowRoot?.querySelector('[data-testid="agi-modal-submit-btn"]') as HTMLButtonElement
    ).click();
    expect(submitSpy).not.toHaveBeenCalled();

    fixture.componentRef.setInput('step2Confirmed', true);
    fixture.detectChanges();
    (
      modal.shadowRoot?.querySelector('[data-testid="agi-modal-submit-btn"]') as HTMLButtonElement
    ).click();
    expect(submitSpy).toHaveBeenCalledTimes(1);
    expect(submitSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        modalKind: 'agi-model-promotion',
        verdict: 'ALLOWED',
      }),
    );
  });
});
