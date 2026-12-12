import {ChangeDetectionStrategy, Component, inject, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {
  OnChainAnchorProgress,
  SolanaCluster,
  SolanaClusterConfig,
  SolanaTxInspection,
  SolanaWalletState
} from '../../models/solana.types';
import {I18nService} from '../../services/i18n.service';

@Component({
  selector: 'app-solana-anchor-step',
  standalone: true,
  imports: [MatIconModule],
  templateUrl: './solana-anchor-step.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class SolanaAnchorStepComponent {
  readonly i18n = inject(I18nService);

  readonly selectedCluster = input.required<SolanaCluster>();
  readonly availableClusters = input.required<SolanaClusterConfig[]>();
  readonly rpcLatencyMs = input.required<number | null>();
  readonly wallet = input.required<SolanaWalletState>();
  readonly anchorProgress = input.required<OnChainAnchorProgress>();
  readonly inspectedTx = input.required<SolanaTxInspection | null>();
  readonly isInspecting = input.required<boolean>();
  readonly searchSignature = input.required<string>();
  readonly ledgerTxSignature = input<string | null>(null);
  readonly explorerUrl = input<string | null>(null);

  readonly clusterSelected = output<SolanaCluster>();
  readonly connectInjected = output<void>();
  readonly generateEphemeral = output<void>();
  readonly disconnectWallet = output<void>();
  readonly requestAirdrop = output<void>();
  readonly anchorRequested = output<void>();
  readonly searchSignatureChange = output<string>();
  readonly inspectRequested = output<string | undefined>();
  readonly continueToExport = output<void>();

  onSearchInput(event: Event): void {
    const el = event.target as HTMLInputElement;
    this.searchSignatureChange.emit(el.value);
  }
}
