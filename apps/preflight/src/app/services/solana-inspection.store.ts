import {Injectable, computed, inject, signal} from '@angular/core';
import {
  SolanaInspectionPhase,
  SolanaRuleCheck,
  SolanaTxInspection,
} from '../models/solana.types';
import {SolanaWeb3Service} from './solana-web3.service';

@Injectable({
  providedIn: 'root',
})
export class SolanaInspectionStore {
  private readonly solanaService = inject(SolanaWeb3Service);

  readonly phase = signal<SolanaInspectionPhase>('idle');
  readonly searchSignature = signal<string>('');
  readonly inspectedTx = signal<SolanaTxInspection | null>(null);

  readonly selectedCluster = this.solanaService.selectedCluster;
  readonly walletState = this.solanaService.walletState;
  readonly walletError = computed<string | null>(() => this.walletState().error);
  readonly anchorProgress = this.solanaService.anchorProgress;
  readonly rpcLatencyMs = this.solanaService.rpcLatencyMs;

  readonly isInspecting = computed<boolean>(
    () => this.phase() === 'validating' || this.phase() === 'fetching',
  );

  readonly ruleChecks = computed<readonly SolanaRuleCheck[]>(() => []);
  readonly phaseSummary = computed<string>(() => 'Fase: Aguardando assinatura');

  setSearchSignature(signature: string): void {
    this.searchSignature.set(signature);
  }

  async inspect(
    signature: string,
    expectedCommitment?: string,
    generatedAtIso?: string,
  ): Promise<SolanaTxInspection> {
    return this.solanaService.inspectTransaction(signature, expectedCommitment, generatedAtIso);
  }

  async retryWalletBalance(): Promise<void> {
    await this.solanaService.refreshBalance();
  }

  dismissWalletError(): void {
    this.solanaService.walletState.update(state => ({...state, error: null}));
  }

  reset(): void {
    this.phase.set('idle');
    this.inspectedTx.set(null);
  }
}
