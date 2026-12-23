import {ChangeDetectionStrategy, Component, computed, inject, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {
  ArkheFormFieldComponent,
  ArkheIconButtonComponent,
  ArkheStatusRegionComponent,
  ArkheToggleButtonDirective,
} from '@arkhe/preflight-a11y';
import {ArkheLedger} from '../models/arkhe.types';
import {
  OnChainAnchorProgress,
  SOLANA_CLUSTERS,
  SolanaCluster,
  SolanaClusterConfig,
  SolanaRuleStatus,
  SolanaWalletState,
} from '../models/solana.types';
import {SolanaInspectionStore} from '../services/solana-inspection.store';

export const CANONICAL_EXAMPLE_SOLANA_SIGNATURE =
  'PHhFhXvWgfVL1ViSRNLPSmJxGD3xQZ1gMfGpm2YtfNVERkG99W7ntoW2rWeZMG8iQtSvBgvfC2WnKUSALAk3f5F';

@Component({
  selector: 'app-solana-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [
    MatIconModule,
    ArkheFormFieldComponent,
    ArkheIconButtonComponent,
    ArkheStatusRegionComponent,
    ArkheToggleButtonDirective,
  ],
  template: `
    <div class="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
      <!-- Left Column: Cluster Switcher, Wallet Station, 1-Click Anchoring -->
      <div class="lg:col-span-5 flex flex-col gap-5">
        <!-- 1. Estúdio Web3 Cluster Switcher -->
        <section class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 flex flex-col gap-4">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2.5">
              <div class="w-9 h-9 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 flex items-center justify-center shrink-0">
                <mat-icon svgIcon="hub" aria-hidden="true"></mat-icon>
              </div>
              <div>
                <h2 class="text-sm font-bold text-white">Estúdio Web3</h2>
                <span class="text-[11px] text-slate-400">Ancoragem SPL Memo Solana</span>
              </div>
            </div>
            <div class="flex items-center gap-2 bg-slate-950/80 px-3 py-1.5 rounded-xl border border-slate-800 text-xs font-mono">
              <span
                class="w-2 h-2 rounded-full"
                [class.bg-emerald-400]="resolvedRpcLatencyMs() !== null"
                [class.bg-rose-400]="resolvedRpcLatencyMs() === null"></span>
              <span class="text-slate-400">Latência RPC:</span>
              <span class="text-slate-200 font-bold">{{ resolvedRpcLatencyMs() !== null ? resolvedRpcLatencyMs() + ' ms' : 'Offline' }}</span>
            </div>
          </div>

          <div class="flex flex-wrap items-center gap-1 bg-slate-950 p-1 rounded-xl border border-slate-800 text-xs">
            @for (c of availableClusters(); track c.id) {
              <button
                type="button"
                [arkheToggleButton]="resolvedCluster() === c.id"
                (click)="switchCluster.emit(c.id)"
                class="flex-1 min-w-[78px] px-2.5 py-1.5 rounded-lg text-xs font-mono transition-colors cursor-pointer"
                [class.bg-cyan-500]="resolvedCluster() === c.id"
                [class.text-slate-950]="resolvedCluster() === c.id"
                [class.font-bold]="resolvedCluster() === c.id"
                [class.text-slate-400]="resolvedCluster() !== c.id"
                [class.hover:text-slate-200]="resolvedCluster() !== c.id">
                {{ c.name.replace('Solana ', '') }}
              </button>
            }
          </div>
        </section>

        <!-- 2. Wallet Station Card -->
        <section class="bg-gradient-to-r from-slate-900/90 via-slate-900/60 to-slate-950 border border-slate-800 rounded-2xl overflow-hidden flex flex-col">
          <div class="p-5 space-y-4">
            <div class="flex items-center justify-between gap-3">
              <div class="flex items-center gap-3 min-w-0">
                <div class="w-9 h-9 rounded-xl bg-teal-500/10 border border-teal-500/20 text-teal-400 flex items-center justify-center shrink-0">
                  <mat-icon svgIcon="account_balance_wallet" aria-hidden="true"></mat-icon>
                </div>
                <div class="min-w-0">
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="text-sm font-bold text-white truncate">{{ resolvedWallet().walletName }}</span>
                    <span
                      class="text-[10px] font-mono px-2 py-0.5 rounded border"
                      [class.bg-emerald-950]="resolvedWallet().connected"
                      [class.text-emerald-300]="resolvedWallet().connected"
                      [class.border-emerald-800]="resolvedWallet().connected"
                      [class.bg-slate-800]="!resolvedWallet().connected"
                      [class.text-slate-400]="!resolvedWallet().connected"
                      [class.border-slate-700]="!resolvedWallet().connected">
                      {{ resolvedWallet().connected ? 'Conectada (' + resolvedWallet().providerType + ')' : 'Desconectada' }}
                    </span>
                  </div>
                </div>
              </div>
            </div>

            <div class="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-slate-950/80 border border-slate-800 text-xs font-mono">
              @if (resolvedWallet().publicKey) {
                <span class="text-slate-300 truncate">
                  Chave Pública: <strong class="text-teal-300">{{ resolvedWallet().publicKey?.slice(0, 8) }}…{{ resolvedWallet().publicKey?.slice(-8) }}</strong>
                </span>
                <arkhe-icon-button
                  ariaLabel="Copiar chave pública"
                  title="Copiar chave pública"
                  buttonClass="text-slate-400 hover:text-white rounded p-0.5"
                  (pressed)="copyPublicKey.emit(resolvedWallet().publicKey || '')">
                  <mat-icon class="text-xs" aria-hidden="true" svgIcon="content_copy"></mat-icon>
                </arkhe-icon-button>
              } @else {
                <span class="text-slate-400">Nenhuma carteira ativa</span>
              }
            </div>

            <div class="flex items-baseline justify-between pt-1">
              <span class="text-xs text-slate-400">Saldo disponível</span>
              <div class="text-right font-mono">
                <span class="text-lg font-bold text-emerald-400">{{ resolvedWallet().balanceSol.toFixed(4) }} SOL</span>
                <span class="text-[10px] text-[color:var(--arkhe-dark-text-muted)] block">({{ resolvedWallet().balanceLamports.toLocaleString('pt-BR') }} lamports)</span>
              </div>
            </div>

            <div class="grid grid-cols-2 gap-2.5 pt-1">
              @if (resolvedWallet().connected) {
                <button
                  type="button"
                  (click)="requestAirdrop.emit()"
                  [disabled]="resolvedWallet().airdropping || resolvedAnchorProgress().active"
                  class="flex items-center justify-center gap-1.5 px-3 py-2.5 rounded-xl bg-teal-600/20 hover:bg-teal-600/30 text-teal-200 border preflight-control-border text-xs font-semibold cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed">
                  <mat-icon class="text-sm" aria-hidden="true" [svgIcon]="resolvedWallet().airdropping ? 'hourglass_top' : 'savings'"></mat-icon>
                  <span>{{ resolvedWallet().airdropping ? 'Solicitando airdrop…' : '+1 SOL Airdrop' }}</span>
                </button>
                <button
                  type="button"
                  (click)="disconnectWallet.emit()"
                  [disabled]="resolvedWallet().airdropping"
                  class="px-3 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed">
                  Desconectar
                </button>
              } @else {
                <button
                  type="button"
                  (click)="connectWallet.emit()"
                  [disabled]="resolvedWallet().connecting"
                  class="flex items-center justify-center gap-1.5 px-3 py-2.5 rounded-xl bg-teal-700 hover:bg-teal-600 text-white text-xs font-bold shadow-md cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed">
                  <mat-icon class="text-sm" aria-hidden="true" svgIcon="account_balance_wallet"></mat-icon>
                  <span>Conectar Phantom</span>
                </button>
                <button
                  type="button"
                  (click)="generateEphemeralWallet.emit()"
                  [disabled]="resolvedWallet().connecting"
                  class="flex items-center justify-center gap-1.5 px-3 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border preflight-control-border cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed">
                  <mat-icon class="text-sm" aria-hidden="true" svgIcon="key"></mat-icon>
                  <span>Gerar Carteira Devnet</span>
                </button>
              }
            </div>

            <p class="text-[11px] text-slate-400 leading-relaxed">
              Para testar a ancoragem sem extensões, use a <strong class="text-slate-200">Carteira Efêmera Devnet</strong> integrada.
            </p>
          </div>

          <!-- Bottom Rose Wallet Error Strip -->
          @if (resolvedWallet().error; as walletErr) {
            <div
              role="alert"
              data-testid="solana-wallet-error-strip"
              class="px-4 py-2.5 bg-rose-950/70 border-t border-rose-500/40 flex items-center justify-between gap-2 text-xs">
              <div class="flex items-center gap-2 text-rose-200 min-w-0">
                <mat-icon class="text-rose-400 text-base shrink-0" aria-hidden="true" svgIcon="error_outline"></mat-icon>
                <span class="truncate">{{ walletErr }}</span>
              </div>
              <div class="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  data-testid="solana-wallet-retry-btn"
                  (click)="inspectionStore.retryWalletBalance()"
                  class="text-rose-200 hover:text-white font-mono text-[11px] underline cursor-pointer">
                  Recarregar
                </button>
                <button
                  type="button"
                  data-testid="solana-wallet-dismiss-btn"
                  aria-label="Dispensar erro da carteira"
                  (click)="inspectionStore.dismissWalletError()"
                  class="w-6 h-6 rounded-md flex items-center justify-center text-rose-200 hover:text-white hover:bg-rose-900/60 transition-colors cursor-pointer">
                  <mat-icon class="text-sm" aria-hidden="true" svgIcon="close"></mat-icon>
                </button>
              </div>
            </div>
          }
        </section>

        <!-- 3. 1-Click On-Chain Anchor Publisher -->
        <section class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div class="flex items-center justify-between gap-2">
            <h3 class="text-sm font-bold text-white flex items-center gap-2">
              <mat-icon class="text-cyan-400" aria-hidden="true" svgIcon="anchor"></mat-icon>
              <span>Ancoragem em 1 Clique</span>
            </h3>
            <span class="px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-950 text-emerald-300 border border-emerald-800/80">
              SPL Memo
            </span>
          </div>

          <p class="text-xs text-slate-400 leading-relaxed">
            Registra o compromisso criptográfico canônico derivado do áudio e MMR diretamente no cluster Solana selecionado.
          </p>

          <!-- Anchor Calculation Summary -->
          <div class="space-y-2 text-xs font-mono">
            <div class="bg-slate-950/70 p-3 rounded-xl border border-slate-800/80 flex items-center justify-between gap-2">
              <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px]">Content Hash</span>
              <span class="text-slate-200 font-bold truncate">{{ currentLedger().content_hash?.slice(0, 20) || '–' }}…</span>
            </div>
            <div class="bg-slate-950/70 p-3 rounded-xl border border-slate-800/80 flex items-center justify-between gap-2">
              <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px]">Raiz MMR</span>
              <span class="text-slate-200 font-bold truncate">{{ currentLedger().anchor?.mmr_root?.slice(0, 20) || '–' }}…</span>
            </div>
            <div class="bg-slate-950/70 p-3 rounded-xl border border-slate-800/80 flex items-center justify-between gap-2">
              <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px]">Compromisso Base58</span>
              <span class="text-emerald-400 font-bold truncate">{{ currentLedger().anchor?.anchor_commitment || '–' }}</span>
            </div>
          </div>

          <button
            type="button"
            (click)="anchorToSolana.emit()"
            [disabled]="resolvedAnchorProgress().active"
            class="arkhe-btn-success w-full flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl font-bold text-xs shadow-lg shadow-emerald-950/50 cursor-pointer disabled:opacity-50">
            <mat-icon class="text-base" aria-hidden="true" [svgIcon]="resolvedAnchorProgress().active ? 'hourglass_top' : 'rocket_launch'"></mat-icon>
            <span>{{ resolvedAnchorProgress().active ? 'Ancorando na Blockchain…' : 'Ancorar Ledger na Solana Agora' }}</span>
          </button>

          <!-- Progress Error Alert -->
          @if (resolvedAnchorProgress().step === 'error') {
            <div
              role="alert"
              class="p-4 rounded-xl border border-rose-500/40 bg-rose-950/30 text-xs space-y-3">
              <div class="flex items-start gap-3">
                <div class="w-8 h-8 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-400 flex items-center justify-center shrink-0">
                  <mat-icon svgIcon="gpp_bad" aria-hidden="true"></mat-icon>
                </div>
                <div class="space-y-1 min-w-0">
                  <div class="flex items-center gap-2">
                    <strong class="text-xs font-bold text-rose-300">Ancoragem não confirmada</strong>
                    <span class="text-[10px] font-mono uppercase font-bold px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                      FAIL-CLOSED
                    </span>
                  </div>
                  <p class="text-rose-100/90 font-mono break-words">
                    {{ resolvedAnchorProgress().error || resolvedAnchorProgress().stepMessage }}
                  </p>
                </div>
              </div>
              <div class="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-rose-500/20">
                @if (resolvedAnchorProgress().txSignature) {
                  <button
                    type="button"
                    (click)="onPrefill(resolvedAnchorProgress().txSignature || '')"
                    class="inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:text-cyan-200 underline font-bold cursor-pointer">
                    <span>Inspecionar Assinatura</span>
                  </button>
                }
                <button
                  type="button"
                  (click)="anchorToSolana.emit()"
                  [disabled]="resolvedAnchorProgress().active"
                  class="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs cursor-pointer disabled:opacity-50">
                  <mat-icon class="text-sm" aria-hidden="true" svgIcon="refresh"></mat-icon>
                  <span>Tentar Novamente</span>
                </button>
              </div>
            </div>
          }

          <arkhe-status-region
            ariaLabel="Progresso da ancoragem Solana"
            [announcement]="anchorStatusAnnouncement() ?? ''">
            @if (resolvedAnchorProgress().step !== 'idle' && resolvedAnchorProgress().step !== 'error') {
              <div
                class="p-3.5 rounded-xl border text-xs font-mono space-y-2"
                [class.bg-emerald-950/40]="resolvedAnchorProgress().step === 'completed'"
                [class.border-emerald-800]="resolvedAnchorProgress().step === 'completed'"
                [class.text-emerald-200]="resolvedAnchorProgress().step === 'completed'"
                [class.bg-cyan-950/40]="resolvedAnchorProgress().active"
                [class.border-cyan-800]="resolvedAnchorProgress().active"
                [class.text-cyan-200]="resolvedAnchorProgress().active">
                <div class="flex items-center justify-between gap-2">
                  <div class="flex items-center gap-2 min-w-0">
                    <mat-icon class="text-sm shrink-0" aria-hidden="true" [svgIcon]="resolvedAnchorProgress().step === 'completed' ? 'check_circle' : 'sync'"></mat-icon>
                    <strong class="font-bold truncate">{{ resolvedAnchorProgress().stepMessage }}</strong>
                  </div>
                  <span class="text-[10px] uppercase font-bold px-2 py-0.5 rounded bg-black/40 shrink-0">
                    {{ resolvedAnchorProgress().step }}
                  </span>
                </div>

                @if (resolvedAnchorProgress().txSignature) {
                  <div class="pt-2 border-t border-white/10 flex flex-wrap items-center justify-between gap-2">
                    <div class="truncate">
                      Assinatura: <strong class="text-white">{{ resolvedAnchorProgress().txSignature }}</strong>
                    </div>
                    <a
                      [href]="'https://explorer.solana.com/tx/' + resolvedAnchorProgress().txSignature + '?cluster=' + resolvedCluster()"
                      target="_blank"
                      rel="noopener noreferrer"
                      class="inline-flex items-center gap-1 text-[11px] text-emerald-400 hover:text-emerald-300 underline font-bold">
                      <span>Ver no Explorer</span>
                      <mat-icon class="text-xs" aria-hidden="true" svgIcon="open_in_new"></mat-icon>
                    </a>
                  </div>
                }
              </div>
            }
          </arkhe-status-region>
        </section>
      </div>

      <!-- Right Column: Deep On-Chain Transaction Inspector -->
      <div class="lg:col-span-7">
        <section class="bg-slate-900/60 border border-slate-800 rounded-2xl p-6 space-y-5">
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 class="text-base font-bold text-white flex items-center gap-2">
                <mat-icon class="text-cyan-400" aria-hidden="true" svgIcon="policy"></mat-icon>
                <span>Inspetor &amp; Validador On-Chain de Transação Solana</span>
              </h3>
              <p class="text-xs text-slate-400 mt-0.5">
                Verifica as 4 regras on-chain oficiais do Arkhe Preflight: I4 (Assinatura), I5 (Transação), I6 (Memo Binding) e I7 (Tempo).
              </p>
            </div>

            <!-- Quick Prefill Buttons -->
            <div class="flex items-center gap-2 text-xs">
              <span class="text-[color:var(--arkhe-dark-text-muted)] text-[11px]">Exemplos:</span>
              <button
                type="button"
                (click)="onPrefill(currentLedger().anchor?.tx_signature || '')"
                class="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-[11px] cursor-pointer">
                Transação Atual
              </button>
              <button
                type="button"
                data-testid="solana-prefill-canonical-btn"
                (click)="onPrefill(canonicalExampleSignature)"
                class="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 font-mono text-[11px] cursor-pointer">
                Válida Canônica
              </button>
            </div>
          </div>

          <!-- Signature Search Input -->
          <div class="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5">
            <div class="flex-1">
              <arkhe-form-field
                controlId="solana-tx-signature-input"
                label="Assinatura base58 da transação Solana"
                [visuallyHiddenLabel]="true"
                type="text"
                placeholder="Insira a assinatura base58 da transação Solana (64 bytes)..."
                [value]="inspectionStore.searchSignature()"
                controlClass="w-full bg-slate-950 rounded-xl pl-9 pr-3 py-2.5 text-xs text-slate-100 font-mono focus:border-cyan-500"
                (valueChange)="onSearchSignatureChange($event)"
                (enterPressed)="onInspect()">
                <mat-icon
                  arkheFieldPrefix
                  class="absolute left-3 top-2.5 text-[color:var(--arkhe-dark-text-muted)] text-sm pointer-events-none"
                  aria-hidden="true"
                  svgIcon="search"></mat-icon>
              </arkhe-form-field>
            </div>
            <button
              type="button"
              (click)="onInspect()"
              [disabled]="inspectionStore.isInspecting()"
              class="arkhe-btn-primary flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-xl font-bold text-xs cursor-pointer disabled:opacity-50 whitespace-nowrap">
              <mat-icon class="text-sm" aria-hidden="true" svgIcon="manage_search"></mat-icon>
              <span>{{ inspectionStore.isInspecting() ? 'Consultando…' : 'Inspecionar On-Chain' }}</span>
            </button>
          </div>

          <!-- Unified Phase Summary Header Pill -->
          <div class="flex items-center">
            <div
              data-testid="solana-phase-summary"
              [attr.data-loading-state]="inspectionStore.isInspecting() ? 'loading' : 'ready'"
              [attr.aria-busy]="inspectionStore.isInspecting() ? 'true' : null"
              class="craft-status-indicator px-3.5 py-1.5 rounded-full bg-slate-950 border border-slate-600 font-mono text-xs text-slate-200">
              <span
                class="w-2 h-2 rounded-full"
                [class.bg-slate-400]="inspectionStore.phase() === 'idle'"
                [class.bg-cyan-400]="inspectionStore.isInspecting()"
                [class.bg-rose-400]="hasRuleFailure()"
                [class.bg-emerald-400]="inspectionStore.phase() === 'resolved' && !hasRuleFailure()"></span>
              <span>{{ inspectionStore.phaseSummary() }}</span>
            </div>
          </div>

          <!-- Store-Driven Inspection Output -->
          <arkhe-status-region
            ariaLabel="Resultado da inspeção de transação Solana"
            [announcement]="inspectionStatusAnnouncement() ?? ''">
            <div class="space-y-4">
              @if (inspectionStore.inspectedTx(); as tx) {
                @if (!inspectionStore.isInspecting() && tx.signatureValid && (tx.error || !tx.found)) {
                  <div
                    role="alert"
                    data-testid="solana-rpc-error-banner"
                    class="p-4 rounded-xl border border-rose-500/40 bg-rose-950/30 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                    <div class="flex items-start gap-2.5 min-w-0">
                      <mat-icon class="text-rose-400 text-lg shrink-0" aria-hidden="true" svgIcon="error"></mat-icon>
                      <div class="min-w-0">
                        <div class="flex flex-wrap items-center gap-2">
                          <span class="font-bold text-rose-300">Transação não confirmada no RPC</span>
                          <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300">
                            Não Encontrada
                          </span>
                        </div>
                        <p class="text-rose-100/90 font-mono mt-1 break-words">
                          {{ tx.error || 'Transação não encontrada no RPC selecionado.' }}
                        </p>
                      </div>
                    </div>
                    <button
                      type="button"
                      (click)="onInspect(tx.signature)"
                      [disabled]="inspectionStore.isInspecting()"
                      class="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 border preflight-control-border text-slate-100 font-semibold text-xs shrink-0 cursor-pointer disabled:opacity-50">
                      <mat-icon class="text-sm text-cyan-400" aria-hidden="true" svgIcon="refresh"></mat-icon>
                      <span>Inspecionar Novamente</span>
                    </button>
                  </div>
                }
              }

              <!-- Four Stacked Full-Width Rule Diagnostic Rows (I4–I7) -->
              <div
                data-testid="solana-rule-checks"
                class="flex flex-col divide-y divide-slate-800 border border-slate-800 rounded-xl bg-slate-950/80 overflow-hidden">
                @for (rule of inspectionStore.ruleChecks(); track rule.id) {
                  <div
                    [attr.data-testid]="'solana-rule-' + rule.id"
                    class="p-4 flex flex-col gap-1.5">
                    <div class="flex items-center justify-between gap-3">
                      <span class="text-xs font-semibold text-slate-100">
                        Regra {{ rule.id }} · {{ rule.title }}
                      </span>
                      <span
                        [attr.data-testid]="'solana-rule-badge-' + rule.id"
                        class="px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold border"
                        [class.bg-emerald-950/80]="rule.status === 'PASS'"
                        [class.border-emerald-500/40]="rule.status === 'PASS'"
                        [class.text-emerald-300]="rule.status === 'PASS'"
                        [class.bg-rose-950/80]="rule.status === 'FAIL'"
                        [class.border-rose-500/40]="rule.status === 'FAIL'"
                        [class.text-rose-300]="rule.status === 'FAIL'"
                        [class.bg-slate-900]="rule.status === 'PENDING'"
                        [class.border-slate-700]="rule.status === 'PENDING'"
                        [class.text-slate-300]="rule.status === 'PENDING'">
                        {{ ruleStatusLabel(rule.status) }}
                      </span>
                    </div>
                    <p
                      class="text-xs font-mono break-words"
                      [class.text-rose-300]="rule.status === 'FAIL'"
                      [class.text-emerald-300]="rule.status === 'PASS'"
                      [class.text-slate-400]="rule.status === 'PENDING'">
                      {{ rule.detail }}
                    </p>
                  </div>
                }
              </div>

              <!-- Transaction Metadata Grid (only when resolved & found) -->
              @if (inspectionStore.inspectedTx(); as tx) {
                @if (tx.found) {
                  <div class="bg-slate-950/60 p-4 rounded-xl border border-slate-800 space-y-3 font-mono text-xs">
                    <div class="flex items-center justify-between pb-2 border-b border-slate-800">
                      <span class="font-bold text-slate-300">Detalhes Técnicos da Transação</span>
                      <a
                        [href]="'https://explorer.solana.com/tx/' + tx.signature + '?cluster=' + resolvedCluster()"
                        target="_blank"
                        rel="noopener noreferrer"
                        class="text-cyan-400 hover:text-cyan-300 flex items-center gap-1 text-[11px]">
                        <span>Abrir no Explorador Oficial</span>
                        <mat-icon class="text-xs" aria-hidden="true" svgIcon="open_in_new"></mat-icon>
                      </a>
                    </div>

                    <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
                      <div>
                        <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Slot do Bloco</span>
                        <span class="text-slate-200 font-bold">{{ tx.slot || '–' }}</span>
                      </div>
                      <div>
                        <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Data do Bloco (Block Time)</span>
                        <span class="text-slate-200 font-bold">{{ tx.blockTimeIso || '–' }}</span>
                      </div>
                      <div>
                        <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Taxa Paga pelos Validadores</span>
                        <span class="text-emerald-400 font-bold">{{ tx.feeSol !== null ? tx.feeSol.toFixed(6) + ' SOL' : '–' }}</span>
                      </div>
                    </div>

                    <!-- Extracted Memo Display -->
                    <div class="pt-2">
                      <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Memos Extraídos das Instruções SPL:</span>
                      @if (tx.extractedMemos.length > 0) {
                        <div class="space-y-1 mt-1">
                          @for (memo of tx.extractedMemos; track $index) {
                            <div class="p-2.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-200 break-all">
                              <code class="text-emerald-400 font-bold">{{ memo }}</code>
                            </div>
                          }
                        </div>
                      } @else {
                        <div class="text-[color:var(--arkhe-dark-text-muted)] italic mt-1">Nenhum memo encontrado na transação.</div>
                      }
                    </div>

                    <!-- Program Execution Logs -->
                    @if (tx.programLogs.length > 0) {
                      <div class="pt-2">
                        <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Logs de Execução da VM Solana (BPF):</span>
                        <div class="bg-black/60 p-2.5 rounded-lg border border-slate-800/80 text-[10px] text-slate-400 space-y-0.5 max-h-32 overflow-y-auto">
                          @for (log of tx.programLogs; track $index) {
                            <div>{{ log }}</div>
                          }
                        </div>
                      </div>
                    }
                  </div>
                }
              }
            </div>
          </arkhe-status-region>
        </section>
      </div>
    </div>
  `,
})
export class SolanaTabComponent {
  readonly inspectionStore = inject(SolanaInspectionStore);
  readonly canonicalExampleSignature = CANONICAL_EXAMPLE_SOLANA_SIGNATURE;

  readonly rpcLatencyMs = input<number | null | undefined>(undefined);
  readonly availableClusters = input<readonly SolanaClusterConfig[]>(Object.values(SOLANA_CLUSTERS));
  readonly solanaCluster = input<SolanaCluster | null>(null);
  readonly solanaWallet = input<SolanaWalletState | null>(null);
  readonly anchorProgress = input<OnChainAnchorProgress | null>(null);
  readonly currentLedger = input.required<ArkheLedger>();

  readonly switchCluster = output<SolanaCluster>();
  readonly copyPublicKey = output<string>();
  readonly requestAirdrop = output<void>();
  readonly disconnectWallet = output<void>();
  readonly connectWallet = output<void>();
  readonly generateEphemeralWallet = output<void>();
  readonly anchorToSolana = output<void>();
  readonly prefillInspector = output<string>();
  readonly inspectSearchSignatureChange = output<string>();
  readonly inspectTransaction = output<string | undefined>();

  readonly resolvedRpcLatencyMs = computed<number | null>(() => {
    const explicit = this.rpcLatencyMs();
    return explicit !== undefined ? explicit : this.inspectionStore.rpcLatencyMs();
  });

  readonly resolvedCluster = computed<SolanaCluster>(
    () => this.solanaCluster() ?? this.inspectionStore.selectedCluster(),
  );

  readonly resolvedWallet = computed<SolanaWalletState>(
    () => this.solanaWallet() ?? this.inspectionStore.walletState(),
  );

  readonly resolvedAnchorProgress = computed<OnChainAnchorProgress>(
    () => this.anchorProgress() ?? this.inspectionStore.anchorProgress(),
  );

  readonly hasRuleFailure = computed<boolean>(() =>
    this.inspectionStore.ruleChecks().some(rule => rule.status === 'FAIL'),
  );

  readonly anchorStatusAnnouncement = computed(() => {
    const progress = this.resolvedAnchorProgress();
    if (progress.step === 'idle' || progress.step === 'error') {
      return null;
    }
    return progress.stepMessage || `Etapa de ancoragem: ${progress.step}.`;
  });

  readonly inspectionStatusAnnouncement = computed(() => {
    const phase = this.inspectionStore.phase();
    if (phase === 'idle' || phase === 'validating' || phase === 'fetching') {
      return null;
    }
    const tx = this.inspectionStore.inspectedTx();
    if (!tx) {
      return null;
    }
    if (!tx.signatureValid) {
      return tx.signatureError || 'Assinatura Solana inválida na Regra I4.';
    }
    if (tx.error || !tx.found) {
      return tx.error || 'Transação não encontrada no RPC selecionado.';
    }
    const summary = this.inspectionStore
      .ruleChecks()
      .map(r => `${r.id} ${this.ruleStatusLabel(r.status)}`)
      .join(', ');
    return `Inspeção concluída: ${summary}.`;
  });

  ruleStatusLabel(status: SolanaRuleStatus): string {
    return status === 'PENDING' ? 'PENDENTE' : status;
  }

  onSearchSignatureChange(value: string): void {
    this.inspectionStore.setSearchSignature(value);
    this.inspectSearchSignatureChange.emit(value);
  }

  onPrefill(signature: string): void {
    this.inspectionStore.setSearchSignature(signature);
    this.prefillInspector.emit(signature);
  }

  onInspect(signature?: string): void {
    this.inspectTransaction.emit(signature);
  }
}
