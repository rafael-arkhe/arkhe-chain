import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import {
  ARKHE_AGI_OPERATIONAL_PROFILES,
  type ArkheAgiFailClosedModalElement,
  type ArkheAgiOperationalProfile,
  type ArkheAgiTopBarElement,
  deriveArkheAgiOperationalProfile,
} from '@arkhe/ui/elements';
import { AgiPrimitivesPanelComponent } from './agi-primitives-panel.component';
import { buildSampleScenarios } from '../services/sample-ledgers';
import { deriveEpistemicTauSnapshot } from '../services/preflight-verifier-core';

const VALID_SHA_B = 'f0e1d2c3b4a5968778695a4b3c2d1e0ffedcba9876543210fedcba9876543210';

const SAMPLE_TAU_VERIFIED = deriveEpistemicTauSnapshot({
  report: {
    timestamp: '2027-01-02T00:00:00Z',
    mode: 'release',
    isReleaseGrade: true,
    overallStatus: 'PASS',
    checks: [{ id: 'I01', result: 'PASS', severity: 'hard' }],
    hardFailures: [],
    releaseIssues: [],
    executionTimeMs: 4.2,
  },
});

const SAMPLE_LEDGER = buildSampleScenarios()[0].ledger;

describe('AgiPrimitivesPanelComponent', () => {
  it('usa bitllmHealth="OFFLINE" por default fail-closed e propaga atributos G0..G5 e O-06 ao modal', () => {
    const fixture = TestBed.createComponent(AgiPrimitivesPanelComponent);
    fixture.componentRef.setInput('epistemicTau', SAMPLE_TAU_VERIFIED);
    fixture.componentRef.setInput('currentLedger', SAMPLE_LEDGER);
    fixture.detectChanges();

    expect(fixture.componentInstance.bitllmHealth()).toBe('OFFLINE');

    const el = fixture.nativeElement as HTMLElement;
    const topBar = el.querySelector('arkhe-agi-top-bar');
    const modal = el.querySelector(
      'arkhe-agi-fail-closed-modal',
    ) as ArkheAgiFailClosedModalElement | null;

    expect(topBar?.getAttribute('bitllm-health')).toBe('OFFLINE');
    expect(modal?.getAttribute('gates-passed')).toBe('');
    expect(modal?.getAttribute('o06-passed')).toBe('0');
    expect(modal?.getAttribute('o06-total')).toBe('48');
    expect(modal?.getAttribute('confirm-step')).toBe('1');
    expect(modal?.getAttribute('current-digest')).toContain('sha256:');

    // Propaga G0..G5 e O-06 completos via Angular Signals
    fixture.componentRef.setInput('freezeGate', 'AUTHORIZED');
    fixture.componentRef.setInput('gatesPassed', ['G0', 'G1', 'G2', 'G3', 'G4', 'G5']);
    fixture.componentRef.setInput('o06Passed', 48);
    fixture.componentRef.setInput('o06Total', 48);
    fixture.componentRef.setInput('candidateDigest', `sha256:${VALID_SHA_B}`);
    fixture.componentRef.setInput('confirmStep', '2');
    fixture.detectChanges();

    expect(modal?.getAttribute('gates-passed')).toBe('G0,G1,G2,G3,G4,G5');
    expect(modal?.getAttribute('o06-passed')).toBe('48');
    expect(modal?.getAttribute('o06-total')).toBe('48');
    expect(modal?.getAttribute('candidate-digest')).toBe(`sha256:${VALID_SHA_B}`);
    expect(modal?.getAttribute('confirm-step')).toBe('2');
  });

  it('mantém bloqueio fail-closed no modal quando G0/G5 estão pendentes ou O-06 < 48/48', () => {
    const fixture = TestBed.createComponent(AgiPrimitivesPanelComponent);
    fixture.componentRef.setInput('epistemicTau', SAMPLE_TAU_VERIFIED);
    fixture.componentRef.setInput('currentLedger', SAMPLE_LEDGER);
    fixture.componentRef.setInput('freezeGate', 'AUTHORIZED');
    fixture.componentRef.setInput('gatesPassed', ['G1', 'G2', 'G3', 'G4']);
    fixture.detectChanges();

    const submitSpy = vi.fn();
    fixture.componentInstance.agiActionSubmitted.subscribe(submitSpy);

    const el = fixture.nativeElement as HTMLElement;
    const modal = el.querySelector(
      'arkhe-agi-fail-closed-modal',
    ) as ArkheAgiFailClosedModalElement;

    fixture.componentInstance.openModal('agi-dispatch-action');
    fixture.detectChanges();

    modal.setAttribute('action-scope', 'usf://agi/preflight/verify');
    modal.setAttribute('consent-scope', 'lgpd:auditoria-preflight');
    modal.setAttribute('budget-cost', '5');
    modal.setAttribute('budget-remaining', '20');
    modal.setAttribute('pii-detected', 'false');
    modal.setAttribute('safety-veto', 'false');

    // G0 e G5 pendentes -> bloqueio fail-closed
    expect(modal.attemptSubmit().allowed).toBe(false);
    expect(submitSpy).not.toHaveBeenCalled();

    // Completa G0..G5 -> libera submissão
    fixture.componentRef.setInput('gatesPassed', ['G0', 'G1', 'G2', 'G3', 'G4', 'G5']);
    fixture.detectChanges();
    expect(modal.attemptSubmit().allowed).toBe(true);
    expect(submitSpy).toHaveBeenCalledTimes(1);
  });

  it('exige O-06 (48/48) e confirmação em 2 etapas no modal agi-model-promotion', () => {
    const fixture = TestBed.createComponent(AgiPrimitivesPanelComponent);
    fixture.componentRef.setInput('epistemicTau', SAMPLE_TAU_VERIFIED);
    fixture.componentRef.setInput('currentLedger', SAMPLE_LEDGER);
    fixture.componentRef.setInput('freezeGate', 'AUTHORIZED');
    fixture.componentRef.setInput('o06Passed', 47);
    fixture.componentRef.setInput('o06Total', 48);
    fixture.componentRef.setInput('candidateDigest', `sha256:${VALID_SHA_B}`);
    fixture.componentRef.setInput('confirmStep', '1');
    fixture.detectChanges();

    const submitSpy = vi.fn();
    fixture.componentInstance.agiActionSubmitted.subscribe(submitSpy);

    const el = fixture.nativeElement as HTMLElement;
    const modal = el.querySelector(
      'arkhe-agi-fail-closed-modal',
    ) as ArkheAgiFailClosedModalElement;

    fixture.componentInstance.openModal('agi-model-promotion');
    fixture.detectChanges();

    modal.setAttribute('model-id', 'arkhe-nc1-candidate-v4');
    modal.setAttribute('registry-op', 'promote');
    modal.setAttribute('expressivity', 'NC1');
    modal.setAttribute('evidence-digest', `sha256:${VALID_SHA_B}`);
    modal.setAttribute('pending-gates', '0');

    // O-06 47/48 e etapa 1 -> bloqueio fail-closed
    expect(modal.attemptSubmit().allowed).toBe(false);
    expect(submitSpy).not.toHaveBeenCalled();

    // O-06 48/48 mas ainda na etapa 1 -> bloqueio fail-closed
    fixture.componentRef.setInput('o06Passed', 48);
    fixture.detectChanges();
    expect(modal.attemptSubmit().allowed).toBe(false);
    expect(submitSpy).not.toHaveBeenCalled();

    // O-06 48/48 + etapa 2 confirmada -> libera submissão
    fixture.componentRef.setInput('confirmStep', '2');
    fixture.detectChanges();
    expect(modal.attemptSubmit().allowed).toBe(true);
    expect(submitSpy).toHaveBeenCalledTimes(1);
    expect(submitSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        modalKind: 'agi-model-promotion',
        verdict: 'ALLOWED',
      }),
    );
  });

  it('propaga os 5 perfis operacionais, trava isAuthorityLocked em DEGRADED/RECOVERY e aplica default Browser Node · Somente Saída', () => {
    const fixture = TestBed.createComponent(AgiPrimitivesPanelComponent);
    fixture.componentRef.setInput('epistemicTau', SAMPLE_TAU_VERIFIED);
    fixture.componentRef.setInput('currentLedger', SAMPLE_LEDGER);
    fixture.componentRef.setInput('freezeGate', 'AUTHORIZED');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const topBar = el.querySelector('arkhe-agi-top-bar') as ArkheAgiTopBarElement;

    // Default fail-closed para nodeMode: browser-outbound ("Browser Node · Somente Saída")
    expect(fixture.componentInstance.nodeMode()).toBe('browser-outbound');
    expect(topBar.nodeMode).toBe('browser-outbound');
    expect(
      topBar.shadowRoot?.querySelector('[data-testid="agi-top-bar-node-mode"]')?.textContent,
    ).toBe('Browser Node · Somente Saída');

    const unlockedProfiles: readonly ArkheAgiOperationalProfile[] = [
      'LOCAL_ONLINE',
      'LOCAL_OFFLINE',
      'DISTRIBUTED_CONNECTED',
    ];
    for (const profile of unlockedProfiles) {
      fixture.componentRef.setInput('operationalProfile', profile);
      fixture.detectChanges();
      expect(topBar.getAttribute('operational-profile')).toBe(profile);
      expect(topBar.operationalProfile).toBe(profile);
      expect(topBar.isAuthorityLocked).toBe(false);
    }

    // DEGRADED e RECOVERY bloqueiam autoridade fail-closed
    for (const lockedProfile of ['DEGRADED', 'RECOVERY'] as const) {
      fixture.componentRef.setInput('operationalProfile', lockedProfile);
      fixture.detectChanges();
      expect(topBar.getAttribute('operational-profile')).toBe(lockedProfile);
      expect(topBar.operationalProfile).toBe(lockedProfile);
      expect(topBar.isAuthorityLocked).toBe(true);
    }

    // Quando tau != VERIFIED, degrada fail-closed para DEGRADED mesmo pedindo LOCAL_ONLINE
    const holdTau = deriveEpistemicTauSnapshot({ report: null });
    fixture.componentRef.setInput('epistemicTau', holdTau);
    fixture.componentRef.setInput('operationalProfile', 'LOCAL_ONLINE');
    fixture.detectChanges();
    expect(topBar.getAttribute('operational-profile')).toBe('DEGRADED');
    expect(topBar.operationalProfile).toBe('DEGRADED');
    expect(topBar.isAuthorityLocked).toBe(true);

    // Alternância explícita para native-daemon
    fixture.componentRef.setInput('nodeMode', 'native-daemon');
    fixture.detectChanges();
    expect(topBar.getAttribute('node-mode')).toBe('native-daemon');
    expect(topBar.nodeMode).toBe('native-daemon');
    expect(
      topBar.shadowRoot?.querySelector('[data-testid="agi-top-bar-node-mode"]')?.textContent,
    ).toBe('Native Full Node / Daemon');
  });

  it('deriva RECOVERY via recovery-mode="true" e DISTRIBUTED_CONNECTED via p2p-connected="true" e aciona <dialog>.showModal() no modal', () => {
    const originalShowModal = HTMLDialogElement.prototype.showModal;
    const originalClose = HTMLDialogElement.prototype.close;
    const showModalSpy = vi.fn(function (this: HTMLDialogElement) {
      this.setAttribute('open', '');
    });
    const closeSpy = vi.fn(function (this: HTMLDialogElement) {
      this.removeAttribute('open');
    });
    HTMLDialogElement.prototype.showModal = showModalSpy;
    HTMLDialogElement.prototype.close = closeSpy;

    try {
      const fixture = TestBed.createComponent(AgiPrimitivesPanelComponent);
      fixture.componentRef.setInput('epistemicTau', SAMPLE_TAU_VERIFIED);
      fixture.componentRef.setInput('currentLedger', SAMPLE_LEDGER);
      fixture.componentRef.setInput('freezeGate', 'AUTHORIZED');
      fixture.detectChanges();

      const el = fixture.nativeElement as HTMLElement;
      const topBar = el.querySelector('arkhe-agi-top-bar') as ArkheAgiTopBarElement;
      const modal = el.querySelector(
        'arkhe-agi-fail-closed-modal',
      ) as ArkheAgiFailClosedModalElement;

      // Default sem operationalProfile explícito e sem P2P/recovery -> LOCAL_OFFLINE
      expect(topBar.getAttribute('p2p-connected')).toBe('false');
      expect(topBar.getAttribute('recovery-mode')).toBe('false');
      expect(topBar.operationalProfile).toBe('LOCAL_OFFLINE');
      expect(topBar.isAuthorityLocked).toBe(false);

      // p2p-connected="true" com tau VERIFIED -> deriva DISTRIBUTED_CONNECTED
      fixture.componentRef.setInput('p2pConnected', true);
      fixture.detectChanges();
      expect(topBar.getAttribute('p2p-connected')).toBe('true');
      expect(topBar.operationalProfile).toBe('DISTRIBUTED_CONNECTED');
      expect(topBar.isAuthorityLocked).toBe(false);

      // recovery-mode="true" tem precedência máxima -> deriva RECOVERY e trava autoridade
      fixture.componentRef.setInput('recoveryMode', true);
      fixture.detectChanges();
      expect(topBar.getAttribute('recovery-mode')).toBe('true');
      expect(topBar.operationalProfile).toBe('RECOVERY');
      expect(topBar.isAuthorityLocked).toBe(true);

      // Abrir o modal fail-closed deve renderizar <dialog> nativo e invocar showModal()
      fixture.componentInstance.openModal('agi-dispatch-action');
      fixture.detectChanges();
      const dialog = modal.shadowRoot?.querySelector('dialog');
      expect(dialog).toBeTruthy();
      expect(showModalSpy).toHaveBeenCalledTimes(1);

      // Fechar o modal deve acionar close()
      fixture.componentInstance.closeModal();
      fixture.detectChanges();
      expect(closeSpy).toHaveBeenCalled();
    } finally {
      HTMLDialogElement.prototype.showModal = originalShowModal;
      HTMLDialogElement.prototype.close = originalClose;
    }
  });

  it('consome deriveArkheAgiOperationalProfile, ARKHE_AGI_OPERATIONAL_PROFILES e atributos p2p-connected/recovery-mode de @arkhe/ui/elements', () => {
    expect(ARKHE_AGI_OPERATIONAL_PROFILES).toEqual([
      'LOCAL_ONLINE',
      'LOCAL_OFFLINE',
      'DISTRIBUTED_CONNECTED',
      'DEGRADED',
      'RECOVERY',
    ]);

    expect(
      deriveArkheAgiOperationalProfile({
        tau: 'VERIFIED',
        freezeGate: 'AUTHORIZED',
        bitllmHealth: 'ONLINE',
        p2pConnected: true,
        recoveryMode: false,
      }),
    ).toBe('DISTRIBUTED_CONNECTED');

    expect(
      deriveArkheAgiOperationalProfile({
        tau: 'VERIFIED',
        freezeGate: 'AUTHORIZED',
        bitllmHealth: 'ONLINE',
        p2pConnected: true,
        recoveryMode: true,
      }),
    ).toBe('RECOVERY');

    const fixture = TestBed.createComponent(AgiPrimitivesPanelComponent);
    fixture.componentRef.setInput('epistemicTau', SAMPLE_TAU_VERIFIED);
    fixture.componentRef.setInput('currentLedger', SAMPLE_LEDGER);
    fixture.componentRef.setInput('freezeGate', 'AUTHORIZED');
    fixture.componentRef.setInput('bitllmHealth', 'ONLINE');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const topBar = el.querySelector('arkhe-agi-top-bar') as ArkheAgiTopBarElement;
    topBar.removeAttribute('operational-profile');

    topBar.setAttribute('p2p-connected', 'true');
    expect(topBar.operationalProfile).toBe('DISTRIBUTED_CONNECTED');
    expect(topBar.isAuthorityLocked).toBe(false);

    topBar.setAttribute('recovery-mode', 'true');
    expect(topBar.operationalProfile).toBe('RECOVERY');
    expect(topBar.isAuthorityLocked).toBe(true);
  });
});
