import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {SOLANA_CLUSTERS} from '../models/solana.types';
import {buildSampleScenarios} from '../services/sample-ledgers';
import {SolanaTabComponent} from './solana-tab.component';

describe('SolanaTabComponent', () => {
  const scenario = buildSampleScenarios()[0];
  let announceSpy: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    announceSpy = vi.fn().mockResolvedValue(undefined);
    await TestBed.configureTestingModule({
      imports: [SolanaTabComponent],
      providers: [
        providePreflightIcons(),
        {provide: LiveAnnouncer, useValue: {announce: announceSpy}},
      ],
    }).compileComponents();
  });

  it('renders cluster selector, wallet actions, and transaction inspector controls', () => {
    const fixture = TestBed.createComponent(SolanaTabComponent);
    fixture.componentRef.setInput('rpcLatencyMs', 42);
    fixture.componentRef.setInput('availableClusters', Object.values(SOLANA_CLUSTERS));
    fixture.componentRef.setInput('solanaCluster', 'devnet');
    fixture.componentRef.setInput('solanaWallet', {
      connected: true,
      connecting: false,
      publicKey: '9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin',
      balanceLamports: 1_000_000_000,
      balanceSol: 1,
      providerType: 'ephemeral',
      walletName: 'Carteira Efêmera',
      cluster: 'devnet',
      lastUpdated: null,
      error: null,
    });
    fixture.componentRef.setInput('anchorProgress', {
      active: false,
      step: 'idle',
      stepMessage: '',
      txSignature: null,
      commitmentBase58: null,
      memoPayload: null,
      slot: null,
      blockTime: null,
      error: null,
    });
    fixture.componentRef.setInput('currentLedger', scenario.ledger);
    fixture.componentRef.setInput('inspectSearchSignature', '');
    fixture.componentRef.setInput('isInspectingTx', false);
    fixture.componentRef.setInput('inspectedTx', null);
    fixture.detectChanges();

    const clusterSpy = vi.fn();
    const anchorSpy = vi.fn();
    const sigSpy = vi.fn();
    const inspectSpy = vi.fn();
    const copySpy = vi.fn();
    fixture.componentInstance.switchCluster.subscribe(clusterSpy);
    fixture.componentInstance.anchorToSolana.subscribe(anchorSpy);
    fixture.componentInstance.inspectSearchSignatureChange.subscribe(sigSpy);
    fixture.componentInstance.inspectTransaction.subscribe(inspectSpy);
    fixture.componentInstance.copyPublicKey.subscribe(copySpy);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('42 ms');

    const sigInput = el.querySelector('#solana-tx-signature-input') as HTMLInputElement;
    expect(sigInput).toBeTruthy();
    expect(sigInput.closest('arkhe-form-field')).toBeTruthy();
    expect(sigInput.classList.contains('arkhe-form-control')).toBe(true);
    sigInput.value = '5abc123';
    sigInput.dispatchEvent(new Event('input'));
    expect(sigSpy).toHaveBeenCalledWith('5abc123');

    const buttons = Array.from(el.querySelectorAll('button'));
    const devnetBtn = buttons.find(b => b.textContent?.includes('Devnet'));
    const testnetBtn = buttons.find(b => b.textContent?.includes('Testnet'));
    expect(devnetBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(testnetBtn?.getAttribute('aria-pressed')).toBe('false');
    testnetBtn!.click();
    expect(clusterSpy).toHaveBeenCalledWith('testnet');
    const copyBtn = el.querySelector(
      'arkhe-icon-button button[aria-label="Copiar chave pública"]'
    ) as HTMLButtonElement;
    expect(copyBtn).toBeTruthy();
    expect(copyBtn.querySelector('mat-icon')?.getAttribute('aria-hidden')).toBe('true');
    copyBtn.click();
    expect(copySpy).toHaveBeenCalledWith('9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin');

    const anchorBtn = buttons.find(b => b.textContent?.includes('Ancorar Ledger na Solana Agora'));
    expect(anchorBtn?.classList.contains('arkhe-btn-success')).toBe(true);
    anchorBtn!.click();
    expect(anchorSpy).toHaveBeenCalledTimes(1);

    const inspectBtn = buttons.find(b => b.textContent?.includes('Inspecionar On-Chain'));
    expect(inspectBtn?.classList.contains('arkhe-btn-primary')).toBe(true);
    inspectBtn!.click();
    expect(inspectSpy).toHaveBeenCalledTimes(1);

    const statusRegions = Array.from(el.querySelectorAll('arkhe-status-region [role="status"]'));
    expect(statusRegions.length).toBeGreaterThanOrEqual(2);
    for (const region of statusRegions) {
      expect(region.getAttribute('aria-live')).toBe('polite');
    }

    // Trigger anchor progress and verify polite LiveAnnouncer announcement
    fixture.componentRef.setInput('anchorProgress', {
      active: false,
      step: 'completed',
      stepMessage: 'Ancoragem finalizada com sucesso.',
      txSignature: '5abc123',
      commitmentBase58: null,
      memoPayload: null,
      slot: 123,
      blockTime: 1700000000,
      error: null,
    });
    fixture.detectChanges();
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Ancoragem finalizada com sucesso.'),
      'polite'
    );
  });
});
