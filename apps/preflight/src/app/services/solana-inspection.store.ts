import {Injectable, computed, inject, signal} from '@angular/core';
import {
  SolanaInspectionPhase,
  SolanaRuleCheck,
  SolanaTxInspection,
} from '../models/solana.types';
import {base58Decode} from './crypto-utils';
import {SolanaWeb3Service} from './solana-web3.service';

interface SignatureValidationResult {
  valid: boolean;
  byteLength: number | null;
  error: string | null;
}

@Injectable({
  providedIn: 'root',
})
export class SolanaInspectionStore {
  private readonly solanaService = inject(SolanaWeb3Service);
  private inspectSeq = 0;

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

  readonly ruleChecks = computed<readonly SolanaRuleCheck[]>(() => {
    const phase = this.phase();
    const tx = this.inspectedTx();

    if (phase === 'idle' || !tx) {
      return [
        {
          id: 'I4',
          title: 'Formato Assinatura',
          status: 'PENDING',
          detail: 'Informe uma assinatura base58 de 64 bytes para validar',
        },
        {
          id: 'I5',
          title: 'Validade On-Chain',
          status: 'PENDING',
          detail: 'Aguardando consulta RPC',
        },
        {
          id: 'I6',
          title: 'Memo Commitment Binding',
          status: 'PENDING',
          detail: 'Aguardando confirmação on-chain',
        },
        {
          id: 'I7',
          title: 'Conformidade Temporal',
          status: 'PENDING',
          detail: 'Drift: —',
        },
      ];
    }

    if (phase === 'validating') {
      return [
        {
          id: 'I4',
          title: 'Formato Assinatura',
          status: 'PENDING',
          detail: 'Decodificando base58 (64 bytes)…',
        },
        {
          id: 'I5',
          title: 'Validade On-Chain',
          status: 'PENDING',
          detail: 'Aguardando validação da assinatura',
        },
        {
          id: 'I6',
          title: 'Memo Commitment Binding',
          status: 'PENDING',
          detail: 'Aguardando confirmação on-chain',
        },
        {
          id: 'I7',
          title: 'Conformidade Temporal',
          status: 'PENDING',
          detail: 'Drift: —',
        },
      ];
    }

    // Rule I4 failed synchronously before RPC
    if (!tx.signatureValid) {
      return [
        {
          id: 'I4',
          title: 'Formato Assinatura',
          status: 'FAIL',
          detail: tx.signatureError || 'Esperado 64 bytes base58 válidos',
        },
        {
          id: 'I5',
          title: 'Validade On-Chain',
          status: 'PENDING',
          detail: 'Consulta RPC bloqueada até assinatura válida',
        },
        {
          id: 'I6',
          title: 'Memo Commitment Binding',
          status: 'PENDING',
          detail: 'Aguardando confirmação on-chain',
        },
        {
          id: 'I7',
          title: 'Conformidade Temporal',
          status: 'PENDING',
          detail: 'Drift: —',
        },
      ];
    }

    // Valid signature while RPC request is in flight: never flash premature FAILs
    if (phase === 'fetching' || tx.fetching) {
      return [
        {
          id: 'I4',
          title: 'Formato Assinatura',
          status: 'PASS',
          detail: '64 bytes base58 válidos',
        },
        {
          id: 'I5',
          title: 'Validade On-Chain',
          status: 'PENDING',
          detail: 'Consultando confirmação no RPC…',
        },
        {
          id: 'I6',
          title: 'Memo Commitment Binding',
          status: 'PENDING',
          detail: 'Aguardando extração do memo SPL…',
        },
        {
          id: 'I7',
          title: 'Conformidade Temporal',
          status: 'PENDING',
          detail: 'Aguardando blockTime on-chain…',
        },
      ];
    }

    // RPC error or transaction not found on chain
    if (phase === 'error' || !tx.found) {
      return [
        {
          id: 'I4',
          title: 'Formato Assinatura',
          status: 'PASS',
          detail: '64 bytes base58 válidos',
        },
        {
          id: 'I5',
          title: 'Validade On-Chain',
          status: 'FAIL',
          detail: tx.error || 'Transação não encontrada no RPC selecionado.',
        },
        {
          id: 'I6',
          title: 'Memo Commitment Binding',
          status: 'PENDING',
          detail: 'Aguardando confirmação on-chain',
        },
        {
          id: 'I7',
          title: 'Conformidade Temporal',
          status: 'PENDING',
          detail: 'Drift: —',
        },
      ];
    }

    // Resolved on-chain transaction
    const i5Pass = tx.found && !tx.err;
    return [
      {
        id: 'I4',
        title: 'Formato Assinatura',
        status: 'PASS',
        detail: '64 bytes base58 válidos',
      },
      {
        id: 'I5',
        title: 'Validade On-Chain',
        status: i5Pass ? 'PASS' : 'FAIL',
        detail: i5Pass
          ? 'Finalized sem erros'
          : `Transação falhou na VM: ${JSON.stringify(tx.err)}`,
      },
      {
        id: 'I6',
        title: 'Memo Commitment Binding',
        status: tx.commitmentMatches ? 'PASS' : 'FAIL',
        detail: tx.commitmentMatches
          ? 'Corresponde à raiz canônica'
          : 'Memo não corresponde ao compromisso esperado',
      },
      {
        id: 'I7',
        title: 'Conformidade Temporal',
        status: tx.blockTimeCompliesWithGeneratedAt ? 'PASS' : 'FAIL',
        detail: `Drift: ${tx.driftFormatted}`,
      },
    ];
  });

  readonly phaseSummary = computed<string>(() => {
    const phase = this.phase();
    const tx = this.inspectedTx();
    const rules = this.ruleChecks();

    switch (phase) {
      case 'idle':
        return 'Fase: Aguardando assinatura';
      case 'validating':
        return 'Fase: Validando formato base58…';
      case 'fetching':
        return 'Fase: Consultando RPC · I5–I7 pendentes';
      case 'error':
        return 'Fase: Erro na consulta RPC · I5 falhou';
      case 'resolved': {
        if (tx && !tx.signatureValid) {
          return 'Fase: Resolvido · 1 falha de formato';
        }
        const passCount = rules.filter(r => r.status === 'PASS').length;
        const failCount = rules.filter(r => r.status === 'FAIL').length;
        if (failCount === 0) {
          return `Fase: Resolvido · ${passCount}/${rules.length} aprovadas`;
        }
        return `Fase: Resolvido · ${failCount} ${failCount === 1 ? 'falha' : 'falhas'} detectadas`;
      }
    }
  });

  setSearchSignature(signature: string): void {
    this.searchSignature.set(signature);
  }

  async inspect(
    signature: string,
    expectedCommitment?: string,
    generatedAtIso?: string,
  ): Promise<SolanaTxInspection> {
    const seq = ++this.inspectSeq;
    const cleanSig = signature.trim();
    this.searchSignature.set(cleanSig);
    this.phase.set('validating');

    const validation = this.validateSignature(cleanSig);

    if (!validation.valid) {
      const invalidReport = this.buildInitialInspection(
        cleanSig,
        expectedCommitment,
        validation,
        false,
        validation.error,
      );
      this.inspectedTx.set(invalidReport);
      this.phase.set('resolved');
      return invalidReport;
    }

    const fetchingReport = this.buildInitialInspection(
      cleanSig,
      expectedCommitment,
      validation,
      true,
      null,
    );
    this.inspectedTx.set(fetchingReport);
    this.phase.set('fetching');

    try {
      const report = await this.solanaService.inspectTransaction(
        cleanSig,
        expectedCommitment,
        generatedAtIso,
      );

      if (seq !== this.inspectSeq) {
        return report;
      }

      const normalized: SolanaTxInspection = {
        ...report,
        signatureValid: true,
        signatureByteLength: validation.byteLength,
        signatureError: null,
      };
      this.inspectedTx.set(normalized);
      this.phase.set(normalized.error || !normalized.found ? 'error' : 'resolved');
      return normalized;
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Consulta indisponível.';
      const errorReport: SolanaTxInspection = {
        ...fetchingReport,
        fetching: false,
        error: msg,
      };
      if (seq === this.inspectSeq) {
        this.inspectedTx.set(errorReport);
        this.phase.set('error');
      }
      return errorReport;
    }
  }

  async retryWalletBalance(): Promise<void> {
    this.dismissWalletError();
    await this.solanaService.refreshBalance();
  }

  dismissWalletError(): void {
    this.solanaService.walletState.update(state => ({...state, error: null}));
  }

  reset(): void {
    this.inspectSeq += 1;
    this.phase.set('idle');
    this.inspectedTx.set(null);
  }

  private validateSignature(signature: string): SignatureValidationResult {
    if (!signature) {
      return {
        valid: false,
        byteLength: 0,
        error: 'Esperado 64 bytes base58; assinatura vazia.',
      };
    }

    try {
      const decoded = base58Decode(signature);
      if (decoded.length !== 64) {
        return {
          valid: false,
          byteLength: decoded.length,
          error: `Esperado 64 bytes base58; recebido ${decoded.length} bytes.`,
        };
      }
      return {
        valid: true,
        byteLength: decoded.length,
        error: null,
      };
    } catch (err: unknown) {
      const detail = err instanceof Error ? err.message : 'caractere base58 inválido';
      return {
        valid: false,
        byteLength: null,
        error: `Esperado 64 bytes base58; ${detail}`,
      };
    }
  }

  private buildInitialInspection(
    signature: string,
    expectedCommitment: string | undefined,
    validation: SignatureValidationResult,
    fetching: boolean,
    error: string | null,
  ): SolanaTxInspection {
    return {
      signature,
      cluster: this.selectedCluster(),
      signatureValid: validation.valid,
      signatureByteLength: validation.byteLength,
      signatureError: validation.error,
      found: false,
      fetching,
      error,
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
      expectedCommitment: expectedCommitment || null,
      commitmentMatches: false,
      blockTimeCompliesWithGeneratedAt: false,
      driftSeconds: null,
      driftFormatted: '—',
      programLogs: [],
      rawResult: null,
    };
  }
}
