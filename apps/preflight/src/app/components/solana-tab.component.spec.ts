import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {SOLANA_CLUSTERS} from '../models/solana.types';
import {base58Decode} from '../services/crypto-utils';
import {buildSampleScenarios} from '../services/sample-ledgers';
import {SolanaInspectionStore} from '../services/solana-inspection.store';
import {SolanaWeb3Service} from '../services/solana-web3.service';
import {
  CANONICAL_EXAMPLE_SOLANA_SIGNATURE,
  SolanaTabComponent,
} from './solana-tab.component';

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

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('renders cluster selector, wallet actions, and transaction inspector controls', () => {
    const fixture = TestBed.createComponent(SolanaTabComponent);
    fixture.componentRef.setInput('rpcLatencyMs', 42);
    fixture.componentRef.setInput('availableClusters', Object.values(SOLANA_CLUSTERS));
    fixture.componentRef.setInput('solanaCluster', 'devnet');
    fixture.componentRef.setInput('solanaWallet', {
      connected: true,
      connecting: false,
      airdropping: false,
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
    expect(el.textContent).toContain('1.000.000.000 lamports');
    expect(el.textContent).not.toContain('1,000,000,000 lamports');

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
      'arkhe-icon-button button[aria-label="Copiar chave pública"]',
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
      'polite',
    );
  });

  it('renders store-driven rule badges, phase summary pill, valid canonical prefill, and wallet error alert strip', async () => {
    const store = TestBed.inject(SolanaInspectionStore);
    const solanaService = TestBed.inject(SolanaWeb3Service);
    const refreshSpy = vi.spyOn(solanaService, 'refreshBalance').mockResolvedValue(undefined);

    solanaService.walletState.update(s => ({
      ...s,
      connected: true,
      publicKey: '9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin',
      error: 'Saldo indisponível · RPC offline',
    }));

    const fixture = TestBed.createComponent(SolanaTabComponent);
    fixture.componentRef.setInput('currentLedger', scenario.ledger);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;

    // Canonical example signature must decode to exactly 64 bytes
    expect(base58Decode(CANONICAL_EXAMPLE_SOLANA_SIGNATURE).length).toBe(64);

    // Wallet error strip renders with role="alert" and retry/dismiss controls
    const walletAlert = el.querySelector('[data-testid="solana-wallet-error-strip"]');
    expect(walletAlert).toBeTruthy();
    expect(walletAlert?.getAttribute('role')).toBe('alert');
    expect(walletAlert?.textContent).toContain('Saldo indisponível · RPC offline');

    (el.querySelector('[data-testid="solana-wallet-retry-btn"]') as HTMLButtonElement).click();
    fixture.detectChanges();
    expect(refreshSpy).toHaveBeenCalledTimes(1);
    expect(el.querySelector('[data-testid="solana-wallet-error-strip"]')).toBeNull();

    // Invalid signature updates store-driven badges: I4 FAIL and I5–I7 PENDENTE
    await store.inspect('invalid-00Il-sig');
    fixture.detectChanges();

    expect(el.querySelector('[data-testid="solana-phase-summary"]')?.textContent).toContain(
      '1 falha de formato',
    );
    expect(el.querySelector('[data-testid="solana-rule-badge-I4"]')?.textContent?.trim()).toBe('FAIL');
    expect(el.querySelector('[data-testid="solana-rule-badge-I5"]')?.textContent?.trim()).toBe('PENDENTE');
    expect(el.querySelector('[data-testid="solana-rule-badge-I6"]')?.textContent?.trim()).toBe('PENDENTE');
    expect(el.querySelector('[data-testid="solana-rule-badge-I7"]')?.textContent?.trim()).toBe('PENDENTE');
  });

  it('enforces >= 3:1 border contrast on Devnet wallet and retry buttons', () => {
    const store = TestBed.inject(SolanaInspectionStore);
    const fixture = TestBed.createComponent(SolanaTabComponent);
    fixture.componentRef.setInput('solanaWallet', {
      connected: false,
      connecting: false,
      airdropping: false,
      publicKey: null,
      balanceLamports: 0,
      balanceSol: 0,
      providerType: 'ephemeral',
      walletName: 'Nenhuma Carteira',
      cluster: 'devnet',
      lastUpdated: null,
      error: null,
    });
    fixture.componentRef.setInput('currentLedger', scenario.ledger);

    store.phase.set('resolved');
    store.inspectedTx.set({
      signature: CANONICAL_EXAMPLE_SOLANA_SIGNATURE,
      cluster: 'devnet',
      signatureValid: true,
      signatureByteLength: 64,
      signatureError: null,
      found: false,
      fetching: false,
      error: 'Transação não encontrada no RPC selecionado.',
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
      driftFormatted: '–',
      programLogs: [],
      rawResult: null,
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const buttons = Array.from(el.querySelectorAll<HTMLButtonElement>('button'));

    const devnetBtn = buttons.find(btn => btn.textContent?.includes('Gerar Carteira Devnet'));
    expect(devnetBtn).toBeTruthy();
    expect(devnetBtn!.classList.contains('border-slate-700')).toBe(false);
    expect(
      devnetBtn!.classList.contains('preflight-control-border') ||
        devnetBtn!.classList.contains('arkhe-form-control'),
    ).toBe(true);

    const rpcBanner = el.querySelector<HTMLElement>('[data-testid="solana-rpc-error-banner"]');
    expect(rpcBanner).toBeTruthy();
    const retryBtn = Array.from(rpcBanner!.querySelectorAll<HTMLButtonElement>('button')).find(btn =>
      btn.textContent?.includes('Inspecionar Novamente'),
    );
    expect(retryBtn).toBeTruthy();
    expect(retryBtn!.classList.contains('border-slate-700')).toBe(false);
    expect(
      retryBtn!.classList.contains('preflight-control-border') ||
        retryBtn!.classList.contains('arkhe-form-control'),
    ).toBe(true);
  });

  it('SolanaTab displays readable error banner on non-JSON proxy response', async () => {
    const htmlGatewayResponse =
      '<!DOCTYPE html><html><head><title>Gateway</title></head><body><h1>Proxy indisponivel</h1></body></html>';
    const fetchSpy = vi
      .fn()
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce(
        new Response(htmlGatewayResponse, {
          status: 200,
          statusText: 'OK',
          headers: {'Content-Type': 'text/html; charset=utf-8'},
        }),
      );
    vi.stubGlobal('fetch', fetchSpy);

    const store = TestBed.inject(SolanaInspectionStore);
    const fixture = TestBed.createComponent(SolanaTabComponent);
    fixture.componentRef.setInput('currentLedger', scenario.ledger);
    fixture.detectChanges();

    await store.inspect(CANONICAL_EXAMPLE_SOLANA_SIGNATURE);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const rpcBanner = el.querySelector<HTMLElement>('[data-testid="solana-rpc-error-banner"]');
    expect(rpcBanner).toBeTruthy();
    expect(rpcBanner?.getAttribute('role')).toBe('alert');
    expect(rpcBanner?.textContent).toContain('HTTP 200');
    expect(rpcBanner?.textContent).toContain('resposta não-JSON');
    expect(rpcBanner?.textContent).toContain('resposta HTML inesperada do gateway');
    expect(rpcBanner?.textContent).not.toContain('SyntaxError');
    expect(rpcBanner?.textContent).not.toContain('Unexpected token');
    expect(rpcBanner?.textContent).not.toContain('<html>');
    expect(rpcBanner?.textContent).not.toContain('<h1>');
  });

  it('disables wallet buttons and shows progress label during airdropping, anchoring, and connecting', () => {
    const fixture = TestBed.createComponent(SolanaTabComponent);
    fixture.componentRef.setInput('currentLedger', scenario.ledger);

    const airdropSpy = vi.fn();
    const disconnectSpy = vi.fn();
    const connectSpy = vi.fn();
    const ephemeralSpy = vi.fn();
    fixture.componentInstance.requestAirdrop.subscribe(airdropSpy);
    fixture.componentInstance.disconnectWallet.subscribe(disconnectSpy);
    fixture.componentInstance.connectWallet.subscribe(connectSpy);
    fixture.componentInstance.generateEphemeralWallet.subscribe(ephemeralSpy);

    const baseWallet = {
      connected: true,
      connecting: false,
      airdropping: true,
      publicKey: '9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin',
      balanceLamports: 0,
      balanceSol: 0,
      providerType: 'ephemeral' as const,
      walletName: 'Carteira Efêmera Devnet',
      cluster: 'devnet' as const,
      lastUpdated: null,
      error: null,
    };
    const idleAnchor = {
      active: false,
      step: 'idle' as const,
      stepMessage: '',
      txSignature: null,
      commitmentBase58: null,
      memoPayload: null,
      slot: null,
      blockTime: null,
      error: null,
    };

    const el = fixture.nativeElement as HTMLElement;
    const findButton = (label: string) =>
      Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find(btn =>
        btn.textContent?.includes(label),
      );

    // 1. Connected + airdropping: true -> airdrop button disabled with "Solicitando airdrop…" label, disconnect disabled
    fixture.componentRef.setInput('solanaWallet', baseWallet);
    fixture.componentRef.setInput('anchorProgress', idleAnchor);
    fixture.detectChanges();

    const airdropBtn = findButton('Solicitando airdrop…');
    const disconnectBtn = findButton('Desconectar');

    expect(airdropBtn).toBeTruthy();
    expect(airdropBtn!.disabled).toBe(true);
    expect(disconnectBtn).toBeTruthy();
    expect(disconnectBtn!.disabled).toBe(true);

    airdropBtn!.click();
    disconnectBtn!.click();
    expect(airdropSpy).not.toHaveBeenCalled();
    expect(disconnectSpy).not.toHaveBeenCalled();

    // 2. Connected + anchoring active -> +1 SOL Airdrop disabled
    fixture.componentRef.setInput('solanaWallet', { ...baseWallet, airdropping: false });
    fixture.componentRef.setInput('anchorProgress', { ...idleAnchor, active: true, step: 'confirming' });
    fixture.detectChanges();

    const airdropBtnWhileAnchoring = findButton('+1 SOL Airdrop');
    expect(airdropBtnWhileAnchoring).toBeTruthy();
    expect(airdropBtnWhileAnchoring!.disabled).toBe(true);
    airdropBtnWhileAnchoring!.click();
    expect(airdropSpy).not.toHaveBeenCalled();

    // 3. Connected + idle -> +1 SOL Airdrop enabled
    fixture.componentRef.setInput('anchorProgress', idleAnchor);
    fixture.detectChanges();

    const airdropBtnIdle = findButton('+1 SOL Airdrop');
    expect(airdropBtnIdle).toBeTruthy();
    expect(airdropBtnIdle!.disabled).toBe(false);
    airdropBtnIdle!.click();
    expect(airdropSpy).toHaveBeenCalledTimes(1);

    // 4. Disconnected + connecting: true -> Conectar Phantom and Gerar Carteira Devnet disabled
    fixture.componentRef.setInput('solanaWallet', {
      ...baseWallet,
      connected: false,
      connecting: true,
      airdropping: false,
      publicKey: null,
      walletName: 'Nenhuma',
    });
    fixture.detectChanges();

    const phantomBtn = findButton('Conectar Phantom');
    const devnetBtn = findButton('Gerar Carteira Devnet');

    expect(phantomBtn).toBeTruthy();
    expect(phantomBtn!.disabled).toBe(true);
    expect(devnetBtn).toBeTruthy();
    expect(devnetBtn!.disabled).toBe(true);

    phantomBtn!.click();
    devnetBtn!.click();
    expect(connectSpy).not.toHaveBeenCalled();
    expect(ephemeralSpy).not.toHaveBeenCalled();

    // 5. Disconnected + idle -> both enabled
    fixture.componentRef.setInput('solanaWallet', {
      ...baseWallet,
      connected: false,
      connecting: false,
      airdropping: false,
      publicKey: null,
      walletName: 'Nenhuma',
    });
    fixture.detectChanges();

    expect(findButton('Conectar Phantom')!.disabled).toBe(false);
    expect(findButton('Gerar Carteira Devnet')!.disabled).toBe(false);
  });
});
