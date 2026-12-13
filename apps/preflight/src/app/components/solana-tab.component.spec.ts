import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {SOLANA_CLUSTERS} from '../models/solana.types';
import {buildSampleScenarios} from '../services/sample-ledgers';
import {SolanaTabComponent} from './solana-tab.component';

describe('SolanaTabComponent', () => {
  const scenario = buildSampleScenarios()[0];

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [SolanaTabComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();
  });

  it('renders cluster selector, wallet actions, and transaction inspector controls', () => {
    const fixture = TestBed.createComponent(SolanaTabComponent);
    fixture.componentRef.setInput('rpcLatencyMs', 42);
    fixture.componentRef.setInput('availableClusters', Object.values(SOLANA_CLUSTERS));
    fixture.componentRef.setInput('solanaCluster', 'devnet');
    fixture.componentRef.setInput('solanaWallet', {
      connected: false,
      connecting: false,
      publicKey: null,
      balanceLamports: 0,
      balanceSol: 0,
      providerType: 'ephemeral',
      walletName: 'Nenhuma Carteira',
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
    fixture.componentInstance.switchCluster.subscribe(clusterSpy);
    fixture.componentInstance.anchorToSolana.subscribe(anchorSpy);
    fixture.componentInstance.inspectSearchSignatureChange.subscribe(sigSpy);
    fixture.componentInstance.inspectTransaction.subscribe(inspectSpy);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('42 ms');

    const sigInput = el.querySelector('#solana-tx-signature-input') as HTMLInputElement;
    expect(sigInput).toBeTruthy();
    sigInput.value = '5abc123';
    sigInput.dispatchEvent(new Event('input'));
    expect(sigSpy).toHaveBeenCalledWith('5abc123');

    const buttons = Array.from(el.querySelectorAll('button'));
    buttons.find(b => b.textContent?.includes('Testnet'))!.click();
    expect(clusterSpy).toHaveBeenCalledWith('testnet');

    buttons.find(b => b.textContent?.includes('Ancorar Ledger na Solana Agora'))!.click();
    expect(anchorSpy).toHaveBeenCalledTimes(1);

    buttons.find(b => b.textContent?.includes('Inspecionar On-Chain'))!.click();
    expect(inspectSpy).toHaveBeenCalledTimes(1);

    expect(sigInput.className).toContain('border-slate-500');
    const devnetBtn = buttons.find(b => b.textContent?.includes('Devnet'));
    const testnetBtn = buttons.find(b => b.textContent?.includes('Testnet'));
    expect(devnetBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(testnetBtn?.getAttribute('aria-pressed')).toBe('false');

    const anchorBtn = buttons.find(b => b.textContent?.includes('Ancorar Ledger na Solana Agora'));
    expect(anchorBtn?.className).toContain('from-emerald-500');
    expect(anchorBtn?.className).toContain('to-teal-500');
    expect(anchorBtn?.className).toContain('text-slate-950');

    const inspectBtn = buttons.find(b => b.textContent?.includes('Inspecionar On-Chain'));
    expect(inspectBtn?.className).toContain('bg-cyan-500');
    expect(inspectBtn?.className).toContain('text-slate-950');

    expect(el.querySelectorAll('[role="status"][aria-live="polite"]').length).toBeGreaterThanOrEqual(2);
  });
});
