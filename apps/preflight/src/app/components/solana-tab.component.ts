import {ChangeDetectionStrategy, Component, computed, input, output} from '@angular/core';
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
  SolanaCluster,
  SolanaClusterConfig,
  SolanaTxInspection,
  SolanaWalletState,
} from '../models/solana.types';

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
    <div class="space-y-6">
      <!-- Top Status & Cluster Bar -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div class="flex items-center gap-3">
          <div class="w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 flex items-center justify-center">
            <mat-icon svgIcon="hub"></mat-icon>
          </div>
          <div>
            <div class="flex items-center gap-2">
              <h2 class="text-base font-bold text-white">Estúdio Web3 · Ancoragem On-Chain Solana</h2>
              <span class="px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-950 text-emerald-300 border border-emerald-800/80">
                SPL Memo Protocol
              </span>
            </div>
            <p class="text-xs text-slate-400 mt-0.5">
              Validação e publicação de compromissos imutáveis no programa <code class="text-emerald-300">MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr</code>.
            </p>
          </div>
        </div>

        <!-- Cluster Selector & RPC Latency -->
        <div class="flex items-center gap-3">
          <div class="flex items-center gap-2 bg-slate-950/80 px-3 py-1.5 rounded-xl border border-slate-800 text-xs font-mono">
            <span class="w-2 h-2 rounded-full" [class.bg-emerald-400]="rpcLatencyMs() !== null" [class.bg-rose-400]="rpcLatencyMs() === null"></span>
            <span class="text-slate-400">Latência RPC:</span>
            <span class="text-slate-200 font-bold">{{ rpcLatencyMs() !== null ? rpcLatencyMs() + ' ms' : 'Offline' }}</span>
          </div>

          <div class="flex items-center gap-1 bg-slate-950 p-1 rounded-xl border border-slate-800 text-xs">
            @for (c of availableClusters(); track c.id) {
              <button
                type="button"
                [arkheToggleButton]="solanaCluster() === c.id"
                (click)="switchCluster.emit(c.id)"
                class="px-2.5 py-1 rounded-lg text-xs font-mono transition-colors cursor-pointer"
                [class.bg-emerald-500]="solanaCluster() === c.id"
                [class.text-slate-950]="solanaCluster() === c.id"
                [class.font-bold]="solanaCluster() === c.id"
                [class.text-slate-400]="solanaCluster() !== c.id"
                [class.hover:text-slate-200]="solanaCluster() !== c.id">
                {{ c.name.replace('Solana ', '') }}
              </button>
            }
          </div>
        </div>
      </div>

      <!-- Wallet Station Card -->
      <div class="bg-gradient-to-r from-slate-900/90 via-slate-900/60 to-slate-950 border border-slate-800 rounded-2xl p-5">
        <div class="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
          <div class="flex items-center gap-3">
            <div class="w-9 h-9 rounded-xl bg-purple-500/10 border border-purple-500/20 text-purple-400 flex items-center justify-center">
              <mat-icon svgIcon="account_balance_wallet"></mat-icon>
            </div>
            <div>
              <div class="flex items-center gap-2">
                <span class="text-sm font-bold text-white">{{ solanaWallet().walletName }}</span>
                <span
                  class="text-[10px] font-mono px-2 py-0.5 rounded border"
                  [class.bg-emerald-950]="solanaWallet().connected"
                  [class.text-emerald-300]="solanaWallet().connected"
                  [class.border-emerald-800]="solanaWallet().connected"
                  [class.bg-slate-800]="!solanaWallet().connected"
                  [class.text-slate-400]="!solanaWallet().connected"
                  [class.border-slate-700]="!solanaWallet().connected">
                  {{ solanaWallet().connected ? 'Conectada (' + solanaWallet().providerType + ')' : 'Desconectada' }}
                </span>
              </div>
              <div class="text-xs text-slate-400 mt-0.5 font-mono flex items-center gap-2">
                @if (solanaWallet().publicKey) {
                  <span>Chave Pública: <strong class="text-purple-300">{{ solanaWallet().publicKey?.slice(0, 8) }}…{{ solanaWallet().publicKey?.slice(-8) }}</strong></span>
                  <arkhe-icon-button
                    ariaLabel="Copiar chave pública"
                    title="Copiar chave pública"
                    buttonClass="text-slate-400 hover:text-white rounded p-0.5"
                    (pressed)="copyPublicKey.emit(solanaWallet().publicKey || '')">
                    <mat-icon class="text-xs" aria-hidden="true" svgIcon="content_copy"></mat-icon>
                  </arkhe-icon-button>
                } @else {
                  <span>Nenhuma carteira ativa</span>
                }
              </div>
            </div>
          </div>

          <!-- Balance & Actions -->
          <div class="flex items-center gap-3">
            <div class="bg-slate-950/80 px-4 py-2 rounded-xl border border-slate-800 text-right font-mono">
              <span class="text-[10px] text-slate-400 block uppercase tracking-wider">Saldo em Carteira</span>
              <span class="text-base font-bold text-emerald-400">{{ solanaWallet().balanceSol.toFixed(4) }} SOL</span>
              <span class="text-[10px] text-[color:var(--arkhe-dark-text-muted)] block">({{ solanaWallet().balanceLamports.toLocaleString() }} lamports)</span>
            </div>

            <div class="flex items-center gap-2">
              @if (solanaWallet().connected) {
                <button
                  type="button"
                  (click)="requestAirdrop.emit()"
                  class="flex items-center gap-1 px-3 py-2 rounded-xl bg-purple-600/20 hover:bg-purple-600/30 text-purple-300 border border-purple-500/30 text-xs font-semibold cursor-pointer">
                  <mat-icon class="text-sm" svgIcon="savings"></mat-icon>
                  <span>+1 SOL Airdrop</span>
                </button>
                <button
                  type="button"
                  (click)="disconnectWallet.emit()"
                  class="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium cursor-pointer">
                  Desconectar
                </button>
              } @else {
                <button
                  type="button"
                  (click)="connectWallet.emit()"
                  class="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-bold shadow-md cursor-pointer">
                  <mat-icon class="text-sm" svgIcon="account_balance_wallet"></mat-icon>
                  <span>Conectar Phantom / Solflare</span>
                </button>
                <button
                  type="button"
                  (click)="generateEphemeralWallet.emit()"
                  class="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 cursor-pointer">
                  <mat-icon class="text-sm" svgIcon="key"></mat-icon>
                  <span>Gerar Carteira Devnet</span>
                </button>
              }
            </div>
          </div>
        </div>

        <!-- Wallet Error Inline Alert Banner -->
        @if (solanaWallet().error; as walletError) {
          <div
            role="alert"
            data-testid="solana-wallet-error-banner"
            class="mt-4 rounded-xl border border-rose-500/40 bg-rose-950/40 px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div class="flex items-center gap-2.5 text-rose-200 min-w-0">
              <mat-icon class="text-rose-400 text-[18px] shrink-0" aria-hidden="true" svgIcon="error"></mat-icon>
              <span class="break-words">Erro na carteira: {{ walletError }}</span>
            </div>
            <div class="flex items-center gap-2 shrink-0">
              <button
                type="button"
                data-testid="solana-wallet-retry-btn"
                (click)="retryWalletBalance.emit()"
                class="px-3 py-1 rounded-lg bg-rose-900/60 hover:bg-rose-800/70 border border-rose-500/40 text-rose-100 font-semibold text-xs transition-colors cursor-pointer">
                Tentar Novamente
              </button>
              <button
                type="button"
                data-testid="solana-wallet-dismiss-error-btn"
                aria-label="Dispensar erro da carteira"
                (click)="dismissWalletError.emit()"
                class="p-1 rounded-lg text-rose-300 hover:text-white hover:bg-rose-900/50 transition-colors flex items-center cursor-pointer">
                <mat-icon class="text-base" aria-hidden="true" svgIcon="close"></mat-icon>
              </button>
            </div>
          </div>
        }

        <!-- Quick Explainer -->
        <div class="mt-3 flex items-center justify-between text-[11px] text-slate-400">
          <span>Para testar a ancoragem completa sem extensões, use a <strong>Carteira Efêmera Devnet</strong> integrada.</span>
          <span>Programa Memo SPL: <strong class="text-slate-300 font-mono">MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr</strong></span>
        </div>
      </div>

      <!-- 1-Click On-Chain Anchor Publisher -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 space-y-4">
        <div class="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 class="text-sm font-bold text-white flex items-center gap-2">
              <mat-icon class="text-cyan-400" svgIcon="send_and_archive"></mat-icon>
              <span>Publicação &amp; Ancoragem On-Chain em 1 Clique</span>
            </h3>
            <p class="text-xs text-slate-400 mt-1">
              Gera o compromisso criptográfico canônico derivado do áudio e MMR, e publica como memo imutável no consenso Solana.
            </p>
          </div>

          <button
            type="button"
            (click)="anchorToSolana.emit()"
            [disabled]="anchorProgress().active"
            class="arkhe-btn-success flex items-center gap-2 px-5 py-2.5 rounded-xl font-bold text-xs shadow-lg shadow-emerald-950/50 cursor-pointer disabled:opacity-50">
            <mat-icon class="text-base" aria-hidden="true" [svgIcon]="anchorProgress().active ? 'hourglass_top' : 'rocket_launch'"></mat-icon>
            <span>{{ anchorProgress().active ? 'Ancorando na Blockchain…' : 'Ancorar Ledger na Solana Agora' }}</span>
          </button>
        </div>

        <!-- Anchor Calculation Summary Cards -->
        <div class="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
          <div class="bg-slate-950/70 p-3.5 rounded-xl border border-slate-800/80">
            <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">1. Content Hash (RFC 8785)</span>
            <span class="text-slate-200 font-bold break-all block mt-1">{{ currentLedger().content_hash?.slice(0, 24) || '—' }}…</span>
            <span class="text-[10px] text-cyan-400 mt-1 block">Derivado dos alvos A e B</span>
          </div>

          <div class="bg-slate-950/70 p-3.5 rounded-xl border border-slate-800/80">
            <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">2. Raiz MMR (Mountain Range)</span>
            <span class="text-slate-200 font-bold break-all block mt-1">{{ currentLedger().anchor?.mmr_root?.slice(0, 24) || '—' }}…</span>
            <span class="text-[10px] text-purple-400 mt-1 block">Árvore de Merkle incremental</span>
          </div>

          <div class="bg-slate-950/70 p-3.5 rounded-xl border border-slate-800/80">
            <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">3. Compromisso Criptográfico Base58</span>
            <span class="text-emerald-400 font-bold break-all block mt-1">{{ currentLedger().anchor?.anchor_commitment || '—' }}</span>
            <span class="text-[10px] text-slate-400 mt-1 block">H(ARKHE:v1 || content || mmr)</span>
          </div>
        </div>

        <!-- Progress Alert Bar (if active, completed, or error) -->
        @if (anchorProgress().step === 'error') {
          <div
            role="alert"
            class="p-4 rounded-xl border border-rose-500/40 bg-rose-950/30 text-xs space-y-3">
            <div class="flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div class="flex items-start gap-3">
                <div class="w-10 h-10 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-400 flex items-center justify-center shrink-0">
                  <mat-icon svgIcon="gpp_bad"></mat-icon>
                </div>
                <div class="space-y-1">
                  <div class="flex items-center gap-2">
                    <strong class="text-sm font-bold text-rose-300">Ancoragem não confirmada</strong>
                    <span class="text-[10px] font-mono uppercase font-bold px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                      FAIL-CLOSED
                    </span>
                  </div>
                  <p class="text-rose-100/90 font-mono">
                    {{ anchorProgress().error || anchorProgress().stepMessage }}
                  </p>
                </div>
              </div>
              <div class="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  (click)="anchorToSolana.emit()"
                  [disabled]="anchorProgress().active"
                  class="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs cursor-pointer disabled:opacity-50">
                  <mat-icon class="text-sm" svgIcon="refresh"></mat-icon>
                  <span>Tentar Novamente</span>
                </button>
              </div>
            </div>

            @if (anchorProgress().txSignature) {
              <div class="pt-2 border-t border-rose-500/20 flex flex-wrap items-center justify-between gap-2 font-mono">
                <div class="truncate text-rose-200">
                  Assinatura enviada: <strong class="text-white">{{ anchorProgress().txSignature }}</strong>
                </div>
                <button
                  type="button"
                  (click)="prefillInspector.emit(anchorProgress().txSignature || '')"
                  class="inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:text-cyan-200 underline font-bold cursor-pointer">
                  <span>Inspecionar Assinatura</span>
                </button>
              </div>
            }
          </div>
        }

        <arkhe-status-region
          ariaLabel="Progresso da ancoragem Solana"
          [announcement]="anchorStatusAnnouncement() ?? ''">
          @if (anchorProgress().step !== 'idle' && anchorProgress().step !== 'error') {
            <div
              class="p-4 rounded-xl border text-xs font-mono space-y-2"
              [class.bg-emerald-950/40]="anchorProgress().step === 'completed'"
              [class.border-emerald-800]="anchorProgress().step === 'completed'"
              [class.text-emerald-200]="anchorProgress().step === 'completed'"
              [class.bg-cyan-950/40]="anchorProgress().active"
              [class.border-cyan-800]="anchorProgress().active"
              [class.text-cyan-200]="anchorProgress().active">
              <div class="flex items-center justify-between">
                <div class="flex items-center gap-2">
                  <mat-icon class="text-sm" aria-hidden="true" [svgIcon]="anchorProgress().step === 'completed' ? 'check_circle' : 'sync'"></mat-icon>
                  <strong class="font-bold">{{ anchorProgress().stepMessage }}</strong>
                </div>
                <span class="text-[10px] uppercase font-bold px-2 py-0.5 rounded bg-black/40">
                  Etapa: {{ anchorProgress().step }}
                </span>
              </div>

              @if (anchorProgress().txSignature) {
                <div class="pt-2 border-t border-white/10 flex flex-wrap items-center justify-between gap-2">
                  <div class="truncate">
                    Assinatura: <strong class="text-white">{{ anchorProgress().txSignature }}</strong>
                  </div>
                  <a
                    [href]="'https://explorer.solana.com/tx/' + anchorProgress().txSignature + '?cluster=' + solanaCluster()"
                    target="_blank"
                    rel="noopener noreferrer"
                    class="inline-flex items-center gap-1 text-[11px] text-emerald-400 hover:text-emerald-300 underline font-bold">
                    <span>Ver no Solana Explorer</span>
                    <mat-icon class="text-xs" aria-hidden="true" svgIcon="open_in_new"></mat-icon>
                  </a>
                </div>
              }
            </div>
          }
        </arkhe-status-region>
      </div>

      <!-- Deep On-Chain Transaction Inspector -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5 space-y-5">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 class="text-sm font-bold text-white flex items-center gap-2">
              <mat-icon class="text-indigo-400" svgIcon="policy"></mat-icon>
              <span>Inspetor &amp; Validador On-Chain de Transação Solana</span>
            </h3>
            <p class="text-xs text-slate-400 mt-0.5">
              Verifica as 4 regras on-chain oficiais do Arkhe Preflight: I4 (Assinatura), I5 (Transação), I6 (Memo Binding) e I7 (Tempo).
            </p>
          </div>

          <!-- Quick Prefill Buttons -->
          <div class="flex items-center gap-2 text-xs">
            <span class="text-[color:var(--arkhe-dark-text-muted)] text-[11px]">Exemplos rápidos:</span>
            <button
              type="button"
              (click)="prefillInspector.emit(currentLedger().anchor?.tx_signature || '')"
              class="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-[11px] cursor-pointer">
              Transação Atual
            </button>
            <button
              type="button"
              (click)="prefillInspector.emit('qyNxwU2g7rN3dQFtu4GaPgztnyscXn5FQrxX5rb2VLcPZ23vgdNxXDpFA6m2dxNFZFUAXrLtH7oBphaY7YCBUkp')"
              class="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 font-mono text-[11px] cursor-pointer">
              Válida Canônica
            </button>
          </div>
        </div>

        <!-- Search Input Box -->
        <div class="flex items-center gap-2">
          <div class="flex-1">
            <arkhe-form-field
              controlId="solana-tx-signature-input"
              label="Assinatura base58 da transação Solana"
              [visuallyHiddenLabel]="true"
              type="text"
              placeholder="Insira a assinatura base58 da transação Solana (64 bytes)..."
              [value]="inspectSearchSignature()"
              controlClass="w-full bg-slate-950 rounded-xl pl-9 pr-3 py-2 text-xs text-slate-100 font-mono focus:border-cyan-500"
              (valueChange)="inspectSearchSignatureChange.emit($event)"
              (enterPressed)="inspectTransaction.emit(undefined)">
              <mat-icon
                arkheFieldPrefix
                class="absolute left-3 top-2.5 text-[color:var(--arkhe-dark-text-muted)] text-sm pointer-events-none"
                aria-hidden="true"
                svgIcon="search"></mat-icon>
            </arkhe-form-field>
          </div>
          <button
            type="button"
            (click)="inspectTransaction.emit(undefined)"
            [disabled]="isInspectingTx()"
            class="arkhe-btn-primary flex items-center gap-1 px-4 py-2 rounded-xl font-bold text-xs cursor-pointer disabled:opacity-50">
            <mat-icon class="text-sm" aria-hidden="true" svgIcon="manage_search"></mat-icon>
            <span>{{ isInspectingTx() ? 'Consultando…' : 'Inspecionar On-Chain' }}</span>
          </button>
        </div>

        <!-- Inspection Output Dashboard -->
        <arkhe-status-region
          ariaLabel="Resultado da inspeção de transação Solana"
          [announcement]="inspectionStatusAnnouncement() ?? ''">
          @if (inspectedTx(); as tx) {
          <div class="space-y-4">
            @if (!tx.fetching && (!tx.signatureValid || tx.error || !tx.found)) {
              <div
                role="alert"
                class="p-4 rounded-xl border border-rose-500/40 bg-rose-950/30 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                <div class="flex items-start gap-2.5">
                  <mat-icon class="text-rose-400 text-lg shrink-0" svgIcon="error"></mat-icon>
                  <div>
                    <div class="flex items-center gap-2">
                      <span class="font-bold text-rose-300">
                        {{ !tx.signatureValid ? 'Assinatura Solana inválida (Regra I4)' : 'Transação não confirmada no RPC' }}
                      </span>
                      <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300">
                        {{ !tx.signatureValid ? 'Formato Inválido' : 'Não Encontrada' }}
                      </span>
                    </div>
                    <p class="text-rose-100/90 font-mono mt-1">
                      {{ tx.signatureError || tx.error || 'Transação não encontrada no RPC selecionado.' }}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  (click)="inspectTransaction.emit(tx.signature)"
                  [disabled]="isInspectingTx()"
                  class="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 font-semibold text-xs shrink-0 cursor-pointer disabled:opacity-50">
                  <mat-icon class="text-sm text-cyan-400" svgIcon="refresh"></mat-icon>
                  <span>Inspecionar Novamente</span>
                </button>
              </div>
            }
            <!-- 4-Check Verification Scoreboard -->
            <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
              <div
                data-testid="solana-rule-i4"
                class="bg-slate-950/70 p-3 rounded-xl border space-y-1"
                [class.border-slate-800/80]="tx.signatureValid"
                [class.border-rose-500/40]="!tx.signatureValid">
                <div class="flex items-center justify-between">
                  <span class="font-mono font-bold text-slate-400">Regra I4</span>
                  <span
                    data-testid="solana-rule-i4-badge"
                    class="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold"
                    [class.bg-emerald-950]="tx.signatureValid"
                    [class.text-emerald-300]="tx.signatureValid"
                    [class.bg-rose-950]="!tx.signatureValid"
                    [class.text-rose-300]="!tx.signatureValid">
                    {{ tx.signatureValid ? 'PASS' : 'FAIL' }}
                  </span>
                </div>
                <div class="font-semibold text-slate-200">Formato Assinatura</div>
                <div
                  class="text-[11px] font-mono"
                  [class.text-slate-400]="tx.signatureValid"
                  [class.text-rose-300]="!tx.signatureValid">
                  {{ tx.signatureValid ? ((tx.signatureByteLength ?? 64) + ' bytes decodificáveis') : (tx.signatureError || 'Assinatura base58 inválida') }}
                </div>
              </div>

              <div data-testid="solana-rule-i5" class="bg-slate-950/70 p-3 rounded-xl border border-slate-800/80 space-y-1">
                <div class="flex items-center justify-between">
                  <span class="font-mono font-bold text-slate-400">Regra I5</span>
                  <span
                    data-testid="solana-rule-i5-badge"
                    class="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold"
                    [class.bg-slate-800]="tx.fetching || !tx.signatureValid"
                    [class.text-slate-300]="tx.fetching"
                    [class.text-slate-400]="!tx.fetching && !tx.signatureValid"
                    [class.bg-emerald-950]="!tx.fetching && tx.signatureValid && tx.found && !tx.err"
                    [class.text-emerald-300]="!tx.fetching && tx.signatureValid && tx.found && !tx.err"
                    [class.bg-rose-950]="!tx.fetching && tx.signatureValid && (!tx.found || !!tx.err)"
                    [class.text-rose-300]="!tx.fetching && tx.signatureValid && (!tx.found || !!tx.err)">
                    @if (tx.fetching) {
                      CONSULTANDO
                    } @else if (!tx.signatureValid) {
                      PENDENTE
                    } @else {
                      {{ tx.found && !tx.err ? 'PASS' : 'FAIL' }}
                    }
                  </span>
                </div>
                <div class="font-semibold text-slate-200">Validade On-Chain</div>
                <div class="text-[11px] text-slate-400 font-mono">
                  @if (tx.fetching) {
                    Consultando RPC…
                  } @else if (!tx.signatureValid) {
                    Aguardando assinatura válida
                  } @else {
                    {{ tx.found && !tx.err ? 'Finalized sem erros' : (tx.found ? 'Erro na execução on-chain' : 'Não encontrada no bloco') }}
                  }
                </div>
              </div>

              <div data-testid="solana-rule-i6" class="bg-slate-950/70 p-3 rounded-xl border border-slate-800/80 space-y-1">
                <div class="flex items-center justify-between">
                  <span class="font-mono font-bold text-slate-400">Regra I6</span>
                  <span
                    data-testid="solana-rule-i6-badge"
                    class="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold"
                    [class.bg-slate-800]="tx.fetching || !tx.signatureValid"
                    [class.text-slate-300]="tx.fetching"
                    [class.text-slate-400]="!tx.fetching && !tx.signatureValid"
                    [class.bg-emerald-950]="!tx.fetching && tx.signatureValid && tx.commitmentMatches"
                    [class.text-emerald-300]="!tx.fetching && tx.signatureValid && tx.commitmentMatches"
                    [class.bg-rose-950]="!tx.fetching && tx.signatureValid && !tx.commitmentMatches"
                    [class.text-rose-300]="!tx.fetching && tx.signatureValid && !tx.commitmentMatches">
                    @if (tx.fetching) {
                      CONSULTANDO
                    } @else if (!tx.signatureValid) {
                      PENDENTE
                    } @else {
                      {{ tx.commitmentMatches ? 'PASS' : 'FAIL' }}
                    }
                  </span>
                </div>
                <div class="font-semibold text-slate-200">Memo Commitment Binding</div>
                <div class="text-[11px] text-slate-400 font-mono">
                  @if (tx.fetching) {
                    Consultando RPC…
                  } @else if (!tx.signatureValid) {
                    Aguardando assinatura válida
                  } @else {
                    {{ tx.commitmentMatches ? 'Corresponde à raiz' : 'Memo não corresponde' }}
                  }
                </div>
              </div>

              <div data-testid="solana-rule-i7" class="bg-slate-950/70 p-3 rounded-xl border border-slate-800/80 space-y-1">
                <div class="flex items-center justify-between">
                  <span class="font-mono font-bold text-slate-400">Regra I7</span>
                  <span
                    data-testid="solana-rule-i7-badge"
                    class="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold"
                    [class.bg-slate-800]="tx.fetching || !tx.signatureValid"
                    [class.text-slate-300]="tx.fetching"
                    [class.text-slate-400]="!tx.fetching && !tx.signatureValid"
                    [class.bg-emerald-950]="!tx.fetching && tx.signatureValid && tx.blockTimeCompliesWithGeneratedAt"
                    [class.text-emerald-300]="!tx.fetching && tx.signatureValid && tx.blockTimeCompliesWithGeneratedAt"
                    [class.bg-rose-950]="!tx.fetching && tx.signatureValid && !tx.blockTimeCompliesWithGeneratedAt"
                    [class.text-rose-300]="!tx.fetching && tx.signatureValid && !tx.blockTimeCompliesWithGeneratedAt">
                    @if (tx.fetching) {
                      CONSULTANDO
                    } @else if (!tx.signatureValid) {
                      PENDENTE
                    } @else {
                      {{ tx.blockTimeCompliesWithGeneratedAt ? 'PASS' : 'FAIL' }}
                    }
                  </span>
                </div>
                <div class="font-semibold text-slate-200">Conformidade Temporal</div>
                <div class="text-[11px] text-slate-400 font-mono">
                  @if (tx.fetching) {
                    Consultando RPC…
                  } @else if (!tx.signatureValid) {
                    Drift: —
                  } @else {
                    Drift: {{ tx.driftFormatted }}
                  }
                </div>
              </div>
            </div>

            <!-- Transaction Metadata Grid -->
            <div class="bg-slate-950/60 p-4 rounded-xl border border-slate-800 space-y-3 font-mono text-xs">
              <div class="flex items-center justify-between pb-2 border-b border-slate-800">
                <span class="font-bold text-slate-300">Detalhes Técnicos da Transação</span>
                <a
                  [href]="'https://explorer.solana.com/tx/' + tx.signature + '?cluster=' + solanaCluster()"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="text-cyan-400 hover:text-cyan-300 flex items-center gap-1 text-[11px]">
                  <span>Abrir no Explorador Oficial</span>
                  <mat-icon class="text-xs" svgIcon="open_in_new"></mat-icon>
                </a>
              </div>

              <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Slot do Bloco</span>
                  <span class="text-slate-200 font-bold">{{ tx.slot || '—' }}</span>
                </div>
                <div>
                  <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Data do Bloco (Block Time)</span>
                  <span class="text-slate-200 font-bold">{{ tx.blockTimeIso || '—' }}</span>
                </div>
                <div>
                  <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Taxa Paga pelos Validadores</span>
                  <span class="text-emerald-400 font-bold">{{ tx.feeSol !== null ? tx.feeSol.toFixed(6) + ' SOL' : '—' }}</span>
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
                  <span class="text-[color:var(--arkhe-dark-text-muted)] text-[10px] block">Logs de Execução da VM Solana (BFP):</span>
                  <div class="bg-black/60 p-2.5 rounded-lg border border-slate-800/80 text-[10px] text-slate-400 space-y-0.5 max-h-32 overflow-y-auto">
                    @for (log of tx.programLogs; track $index) {
                      <div>{{ log }}</div>
                    }
                  </div>
                </div>
              }
            </div>
          </div>
          }
        </arkhe-status-region>
      </div>
    </div>
  `,
})
export class SolanaTabComponent {
  readonly rpcLatencyMs = input<number | null>(null);
  readonly availableClusters = input.required<readonly SolanaClusterConfig[]>();
  readonly solanaCluster = input.required<SolanaCluster>();
  readonly solanaWallet = input.required<SolanaWalletState>();
  readonly anchorProgress = input.required<OnChainAnchorProgress>();
  readonly currentLedger = input.required<ArkheLedger>();
  readonly inspectSearchSignature = input.required<string>();
  readonly isInspectingTx = input.required<boolean>();
  readonly inspectedTx = input<SolanaTxInspection | null>(null);

  readonly switchCluster = output<SolanaCluster>();
  readonly copyPublicKey = output<string>();
  readonly requestAirdrop = output<void>();
  readonly disconnectWallet = output<void>();
  readonly connectWallet = output<void>();
  readonly generateEphemeralWallet = output<void>();
  readonly retryWalletBalance = output<void>();
  readonly dismissWalletError = output<void>();
  readonly anchorToSolana = output<void>();
  readonly prefillInspector = output<string>();
  readonly inspectSearchSignatureChange = output<string>();
  readonly inspectTransaction = output<string | undefined>();

  readonly anchorStatusAnnouncement = computed(() => {
    const progress = this.anchorProgress();
    if (progress.step === 'idle' || progress.step === 'error') {
      return null;
    }
    return progress.stepMessage || `Etapa de ancoragem: ${progress.step}.`;
  });

  readonly inspectionStatusAnnouncement = computed(() => {
    const tx = this.inspectedTx();
    if (!tx || tx.fetching) {
      return null;
    }
    if (!tx.signatureValid) {
      return `Inspeção interrompida: I4 FAIL (${tx.signatureError || 'Assinatura base58 inválida'}).`;
    }
    if (tx.error || !tx.found) {
      return `I4 PASS. ${tx.error || 'Transação não encontrada no RPC selecionado.'}`;
    }
    const i4 = tx.signatureValid ? 'PASS' : 'FAIL';
    const i5 = tx.found && !tx.err ? 'PASS' : 'FAIL';
    const i6 = tx.commitmentMatches ? 'PASS' : 'FAIL';
    const i7 = tx.blockTimeCompliesWithGeneratedAt ? 'PASS' : 'FAIL';
    return `Inspeção concluída: I4 ${i4}, I5 ${i5}, I6 ${i6}, I7 ${i7}.`;
  });
}
