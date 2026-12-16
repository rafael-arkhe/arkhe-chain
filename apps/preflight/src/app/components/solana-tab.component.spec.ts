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

  it('renders Rule I4 FAIL with PENDENTE on I5-I7 when signatureValid is false, CONSULTANDO while fetching, and wallet error alert banner', () => {
    const fixture = TestBed.createComponent(SolanaTabComponent);
    fixture.componentRef.setInput('rpcLatencyMs', 42);
    fixture.componentRef.setInput('availableClusters', Object.values(SOLANA_CLUSTERS));
    fixture.componentRef.setInput('solanaCluster', 'devnet');
    fixture.componentRef.setInput('solanaWallet', {
      connected: true,
      connecting: false,
      publicKey: '9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin',
      balanceLamports: 0,
      balanceSol: 0,
      providerType: 'ephemeral',
      walletName: 'Carteira Efêmera Devnet',
      cluster: 'devnet',
      lastUpdated: null,
      error: 'Saldo indisponível no RPC Devnet.',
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
    fixture.componentRef.setInput('inspectSearchSignature', 'not-base58-0OIl');
    fixture.componentRef.setInput('isInspectingTx', false);
    fixture.componentRef.setInput('inspectedTx', {
      signature: 'not-base58-0OIl',
      signatureValid: false,
      signatureByteLength: null,
      signatureError: 'Caractere Base58 inválido: "0".',
      cluster: 'devnet',
      found: false,
      fetching: false,
      error: 'Caractere Base58 inválido: "0".',
      slot: null,
      blockTime: null,
      blockTimeIso: null,
      confirmationStatus: null,
      feeLamports: null,
      feeSol: null,
      err: null,
      extractedMemos: [],
      matchedArkheMemo: null,
      extractedCommitment: null,
      expectedCommitment: null,
      commitmentMatches: false,
      blockTimeCompliesWithGeneratedAt: false,
      driftSeconds: null,
      driftFormatted: '—',
      programLogs: [],
      rawResult: null,
    });
    fixture.detectChanges();

    const retrySpy = vi.fn();
    const dismissSpy = vi.fn();
    fixture.componentInstance.retryWalletBalance.subscribe(retrySpy);
    fixture.componentInstance.dismissWalletError.subscribe(dismissSpy);

    const el = fixture.nativeElement as HTMLElement;

    // Inline wallet error alert banner with retry and dismiss actions
    const walletBanner = el.querySelector('[data-testid="solana-wallet-error-banner"]');
    expect(walletBanner).toBeTruthy();
    expect(walletBanner?.getAttribute('role')).toBe('alert');
    expect(walletBanner?.textContent).toContain('Saldo indisponível no RPC Devnet.');

    (el.querySelector('[data-testid="solana-wallet-retry-btn"]') as HTMLButtonElement).click();
    (el.querySelector('[data-testid="solana-wallet-dismiss-error-btn"]') as HTMLButtonElement).click();
    expect(retrySpy).toHaveBeenCalledTimes(1);
    expect(dismissSpy).toHaveBeenCalledTimes(1);

    // Rule I4 renders FAIL and I5-I7 render PENDENTE (never FAIL) when signatureValid is false
    expect(el.querySelector('[data-testid="solana-rule-i4-badge"]')?.textContent?.trim()).toBe('FAIL');
    expect(el.querySelector('[data-testid="solana-rule-i4"]')?.textContent).toContain('Caractere Base58 inválido');
    expect(el.querySelector('[data-testid="solana-rule-i5-badge"]')?.textContent?.trim()).toBe('PENDENTE');
    expect(el.querySelector('[data-testid="solana-rule-i6-badge"]')?.textContent?.trim()).toBe('PENDENTE');
    expect(el.querySelector('[data-testid="solana-rule-i7-badge"]')?.textContent?.trim()).toBe('PENDENTE');
    expect(fixture.componentInstance.inspectionStatusAnnouncement()).toContain('I4 FAIL');

    // While fetching a valid signature, Rule I4 is PASS and I5-I7 render CONSULTANDO instead of FAIL
    fixture.componentRef.setInput('inspectedTx', {
      signature: 'qyNxwU2g7rN3dQFtu4GaPgztnyscXn5FQrxX5rb2VLcPZ23vgdNxXDpFA6m2dxNFZFUAXrLtH7oBphaY7YCBUkp',
      signatureValid: true,
      signatureByteLength: 64,
      signatureError: null,
      cluster: 'devnet',
      found: false,
      fetching: true,
      error: null,
      slot: null,
      blockTime: null,
      blockTimeIso: null,
      confirmationStatus: null,
      feeLamports: null,
      feeSol: null,
      err: null,
      extractedMemos: [],
      matchedArkheMemo: null,
      extractedCommitment: null,
      expectedCommitment: null,
      commitmentMatches: false,
      blockTimeCompliesWithGeneratedAt: false,
      driftSeconds: null,
      driftFormatted: '—',
      programLogs: [],
      rawResult: null,
    });
    fixture.detectChanges();

    expect(el.querySelector('[data-testid="solana-rule-i4-badge"]')?.textContent?.trim()).toBe('PASS');
    expect(el.querySelector('[data-testid="solana-rule-i5-badge"]')?.textContent?.trim()).toBe('CONSULTANDO');
    expect(el.querySelector('[data-testid="solana-rule-i6-badge"]')?.textContent?.trim()).toBe('CONSULTANDO');
    expect(el.querySelector('[data-testid="solana-rule-i7-badge"]')?.textContent?.trim()).toBe('CONSULTANDO');
    expect(el.querySelector('[data-testid="solana-rule-i5-badge"]')?.textContent).not.toContain('FAIL');
    expect(el.querySelector('[data-testid="solana-rule-i6-badge"]')?.textContent).not.toContain('FAIL');
    expect(el.querySelector('[data-testid="solana-rule-i7-badge"]')?.textContent).not.toContain('FAIL');
  });
});
