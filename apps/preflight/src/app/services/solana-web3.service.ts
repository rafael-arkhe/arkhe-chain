import { memoMessage, signedMemoTransaction } from './solana-transaction';
import {Injectable, signal} from '@angular/core';
import {
  ARKHE_COMMITMENT_DOMAIN,
  ARKHE_MEMO_PREFIX,
  ARKHE_MEMO_PROGRAM_ID,
  OnChainAnchorProgress,
  SOLANA_CLUSTERS,
  SolanaCluster,
  SolanaTxInspection,
  SolanaWalletState
} from '../models/solana.types';
import {base58Decode, base58Encode, hexToBytes, sha256Sync} from './crypto-utils';
import {tPreflight} from './preflight-i18n';

interface InjectedSolana {
  isPhantom?: boolean;
  isSolflare?: boolean;
  publicKey?: { toBase58: () => string; toString: () => string };
  connect: (opts?: { onlyIfTrusted?: boolean }) => Promise<{ publicKey: { toBase58: () => string } }>;
  disconnect: () => Promise<void>;
  signAndSendTransaction?: (tx: unknown) => Promise<{ signature: string }>;
  request?: (request: { method: string; params: { message: string } }) => Promise<{ signature: string }>;
  signMessage?: (msg: Uint8Array) => Promise<{ signature: Uint8Array }>;
}

interface SolanaRawTxResponse {
  slot?: number;
  blockTime?: number;
  meta?: {
    err?: unknown;
    fee?: number;
    logMessages?: string[];
    innerInstructions?: {
      instructions?: {
        programId?: string;
        parsed?: string | { info?: string };
      }[];
    }[];
  };
  transaction?: {
    message?: {
      instructions?: {
        programId?: string;
        parsed?: string | { info?: string };
      }[];
    };
  };
}

export interface SolanaRpcJsonError {
  code?: number;
  message?: string;
}

export interface SolanaRpcJsonEnvelope<T = unknown> {
  result?: T;
  error?: string | SolanaRpcJsonError;
}

export type SolanaProxyErrorCode = 'HTTP_ERROR' | 'NON_JSON_RESPONSE' | 'INVALID_JSON' | 'RPC_ERROR';

export interface SolanaProxyErrorDetails {
  code: SolanaProxyErrorCode;
  status: number;
  statusText: string;
  contentType: string | null;
  summary: string;
}

export class SolanaProxyError extends Error {
  readonly code: SolanaProxyErrorCode;
  readonly status: number;
  readonly statusText: string;
  readonly contentType: string | null;
  readonly summary: string;

  constructor(message: string, details: SolanaProxyErrorDetails) {
    super(message);
    this.name = 'SolanaProxyError';
    this.code = details.code;
    this.status = details.status;
    this.statusText = details.statusText;
    this.contentType = details.contentType;
    this.summary = details.summary;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

@Injectable({
  providedIn: 'root'
})
export class SolanaWeb3Service {
  readonly selectedCluster = signal<SolanaCluster>('devnet');
  readonly customRpcUrl = signal<string>('https://api.devnet.solana.com');

  readonly walletState = signal<SolanaWalletState>({
    connected: false,
    connecting: false,
    publicKey: null,
    balanceLamports: 0,
    balanceSol: 0,
    providerType: 'ephemeral',
    walletName: 'Nenhuma',
    cluster: 'devnet',
    lastUpdated: null,
    error: null
  });

  readonly anchorProgress = signal<OnChainAnchorProgress>({
    active: false,
    step: 'idle',
    stepMessage: 'Aguardando ação...',
    txSignature: null,
    commitmentBase58: null,
    memoPayload: null,
    slot: null,
    blockTime: null,
    error: null
  });

  readonly inspectedTx = signal<SolanaTxInspection | null>(null);
  readonly isInspecting = signal<boolean>(false);
  readonly rpcLatencyMs = signal<number | null>(null);

  // Stored ephemeral keypair for testnet exploration without browser extensions
  private ephemeralSecretKey: CryptoKey | null = null;

  constructor() {
    if (typeof window !== 'undefined') {
      void this.initStoredEphemeralWallet().catch(error => this.walletState.update(state => ({ ...state, error: String(error) })));
    }
  }

  // --- Cluster Management ---

  getRpcUrl(): string {
    const cluster = this.selectedCluster();
    if (cluster === 'custom') {
      return this.customRpcUrl();
    }
    return SOLANA_CLUSTERS[cluster]?.rpcUrl || 'https://api.devnet.solana.com';
  }

  getExplorerUrl(txSignature: string): string {
    const cluster = this.selectedCluster();
    const tpl = SOLANA_CLUSTERS[cluster]?.explorerUrl || 'https://explorer.solana.com/tx/{sig}?cluster=devnet';
    return tpl.replace('{sig}', txSignature);
  }

  setCluster(cluster: SolanaCluster) {
    this.selectedCluster.set(cluster);
    this.pingCluster();
    if (this.walletState().connected && this.walletState().publicKey) {
      this.refreshBalance();
    }
  }

  setCustomRpcUrl(url: string) {
    this.customRpcUrl.set(url.trim());
    if (this.selectedCluster() === 'custom') {
      this.pingCluster();
    }
  }

  async pingCluster(): Promise<number | null> {
    const startTime = performance.now();
    try {
      await this.callRpc('getSlot', []);
      const latency = Math.round(performance.now() - startTime);
      this.rpcLatencyMs.set(latency);
      return latency;
    } catch {
      this.rpcLatencyMs.set(null);
      return null;
    }
  }

  // --- RPC Communication with Automatic Backend Proxy Fallback ---

  /**
   * Executa uma chamada JSON-RPC Solana.
   *
   * @throws {SolanaProxyError} Quando `/api/solana-proxy` retorna status HTTP não-OK,
   * resposta não-JSON/inválida ou erro JSON-RPC (sem propagar `SyntaxError` bruto de gateway).
   * @throws {Error} Quando o endpoint RPC direto retorna erro JSON-RPC.
   */
  async callRpc<T = unknown>(method: string, params: unknown[] = []): Promise<T> {
    const rpcUrl = this.getRpcUrl();
    const payload = {
      jsonrpc: '2.0',
      id: Date.now(),
      method,
      params
    };

    // Mutations use a single request: a lost response must never cause automatic resubmission.
    if (['sendTransaction', 'requestAirdrop'].includes(method)) {
      const response = await fetch('/api/solana-proxy', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ rpcUrl, body: payload }), signal: AbortSignal.timeout(15000) });
      const json = await this.parseRpcJsonResponse<T>(response);
      if (json.error) {
        const errorMessage = typeof json.error === 'string'
          ? this.sanitizeErrorSummary(json.error)
          : this.sanitizeErrorSummary(json.error.message || 'Falha na requisição Solana.');
        throw new SolanaProxyError(errorMessage, {
          code: 'RPC_ERROR',
          status: response.status,
          statusText: response.statusText,
          contentType: response.headers?.get('content-type') ?? null,
          summary: errorMessage
        });
      }
      return json.result as T;
    }

    // First attempt direct call to RPC endpoint
    try {
      const response = await fetch(rpcUrl, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(6000)
      });

      if (response.ok) {
        const json = await this.parseRpcJsonResponse<T>(response);
        if (json.error) {
          const errorMessage = typeof json.error === 'string'
            ? json.error
            : json.error.message || `Erro RPC: ${JSON.stringify(json.error)}`;
          throw new Error(errorMessage);
        }
        return json.result as T;
      }
    } catch {
      // CORS or network failure: fallback to server-side proxy
    }

    // Proxy fallback through Express backend `/api/solana-proxy`
    const proxyResponse = await fetch('/api/solana-proxy', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        rpcUrl,
        body: payload
      }),
      signal: AbortSignal.timeout(8000)
    });

    const proxyJson = await this.parseRpcJsonResponse<T>(proxyResponse);
    if (proxyJson.error) {
      const errorMessage = typeof proxyJson.error === 'string'
        ? this.sanitizeErrorSummary(proxyJson.error)
        : this.sanitizeErrorSummary(proxyJson.error.message || 'Erro RPC Solana.');
      throw new SolanaProxyError(errorMessage, {
        code: 'RPC_ERROR',
        status: proxyResponse.status,
        statusText: proxyResponse.statusText,
        contentType: proxyResponse.headers?.get('content-type') ?? null,
        summary: errorMessage
      });
    }

    return proxyJson.result as T;
  }

  private async parseRpcJsonResponse<T = unknown>(response: Response): Promise<SolanaRpcJsonEnvelope<T>> {
    const rawText = await response.text();
    const contentType = response.headers?.get('content-type') ?? null;
    const normalizedContentType = contentType?.split(';')[0]?.trim().toLowerCase() ?? '';
    const isJsonContentType =
      normalizedContentType === 'application/json' ||
      normalizedContentType.endsWith('+json');
    const trimmed = rawText.trim();
    const looksLikeHtml =
      normalizedContentType === 'text/html' ||
      normalizedContentType === 'application/xhtml+xml' ||
      /^<!doctype\s+html/i.test(trimmed) ||
      /^<(?:html|head|body|title|h1|p|div|script|style)\b/i.test(trimmed);

    const statusLabel = response.statusText ? ` ${response.statusText}` : '';

    let parsed: unknown = null;
    let parseFailed = false;
    if (trimmed.length > 0 && !looksLikeHtml && (isJsonContentType || normalizedContentType === '')) {
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        parseFailed = true;
      }
    }

    const extractJsonErrorSummary = (value: unknown): string | null => {
      if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
      const err = (value as SolanaRpcJsonEnvelope<T>).error;
      if (typeof err === 'string' && err.trim()) return this.sanitizeErrorSummary(err);
      if (err && typeof err === 'object' && typeof err.message === 'string' && err.message.trim()) {
        return this.sanitizeErrorSummary(err.message);
      }
      return null;
    };

    if (!response.ok) {
      const jsonError = extractJsonErrorSummary(parsed);
      const summary = jsonError ?? this.buildSafeNonJsonSummary(trimmed, normalizedContentType, looksLikeHtml);
      const formattedSummary = summary.endsWith('.') ? summary : `${summary}.`;
      throw new SolanaProxyError(
        `Proxy Solana retornou HTTP ${response.status}${statusLabel}: ${formattedSummary}`,
        {
          code: 'HTTP_ERROR',
          status: response.status,
          statusText: response.statusText,
          contentType,
          summary
        }
      );
    }

    if (looksLikeHtml || (normalizedContentType !== '' && !isJsonContentType)) {
      const summary = this.buildSafeNonJsonSummary(trimmed, normalizedContentType, looksLikeHtml);
      const formattedSummary = summary.endsWith('.') ? summary : `${summary}.`;
      throw new SolanaProxyError(
        `Proxy Solana retornou HTTP ${response.status}${statusLabel} com resposta não-JSON: ${formattedSummary}`,
        {
          code: 'NON_JSON_RESPONSE',
          status: response.status,
          statusText: response.statusText,
          contentType,
          summary
        }
      );
    }

    if (parseFailed || trimmed.length === 0 || !parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      const summary = trimmed.length === 0
        ? 'corpo de resposta vazio'
        : 'corpo JSON inválido ou malformado';
      throw new SolanaProxyError(
        `Proxy Solana retornou HTTP ${response.status}${statusLabel} com JSON inválido: ${summary}.`,
        {
          code: 'INVALID_JSON',
          status: response.status,
          statusText: response.statusText,
          contentType,
          summary
        }
      );
    }

    return parsed as SolanaRpcJsonEnvelope<T>;
  }

  private buildSafeNonJsonSummary(trimmedBody: string, normalizedContentType: string, looksLikeHtml: boolean): string {
    if (looksLikeHtml) {
      return 'resposta HTML inesperada do gateway';
    }
    if (!trimmedBody) {
      return 'corpo de resposta vazio';
    }
    if (normalizedContentType && normalizedContentType !== 'application/json') {
      return `conteúdo não-JSON (${normalizedContentType})`;
    }
    return 'resposta não-JSON do proxy';
  }

  private sanitizeErrorSummary(raw: string): string {
    const cleaned = raw.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
    if (!cleaned) return 'erro interno do proxy';
    return cleaned.length > 160 ? `${cleaned.slice(0, 157)}...` : cleaned;
  }

  // --- Wallet Management ---

  private getInjectedProvider(): InjectedSolana | null {
    if (typeof window === 'undefined') return null;
    const win = window as unknown as { solana?: InjectedSolana; phantom?: { solana?: InjectedSolana }; solflare?: InjectedSolana };
    if (win.phantom?.solana) return win.phantom.solana;
    if (win.solana) return win.solana;
    if (win.solflare) return win.solflare;
    return null;
  }

  hasInjectedWallet(): boolean {
    return this.getInjectedProvider() !== null;
  }

  async connectInjectedWallet(): Promise<void> {
    const provider = this.getInjectedProvider();
    if (!provider) {
      throw new Error('Nenhuma carteira Web3 Solana (Phantom / Solflare) detectada no navegador.');
    }

    this.walletState.update(s => ({...s, connecting: true, error: null}));

    try {
      const resp = await provider.connect();
      const pubkey = resp.publicKey ? resp.publicKey.toBase58() : provider.publicKey?.toBase58() || null;
      if (!pubkey) throw new Error('Falha ao obter a chave pública da carteira.');

      const walletName = provider.isPhantom ? 'Phantom Wallet' : provider.isSolflare ? 'Solflare' : 'Web3 Injetada';

      this.walletState.set({
        connected: true,
        connecting: false,
        publicKey: pubkey,
        balanceLamports: 0,
        balanceSol: 0,
        providerType: 'injected',
        walletName,
        cluster: this.selectedCluster(),
        lastUpdated: new Date().toISOString(),
        error: null
      });

      await this.refreshBalance();
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Falha na conexão com a carteira';
      this.walletState.update(s => ({...s, connecting: false, error: msg}));
      throw e;
    }
  }

  async generateNewEphemeralWallet(): Promise<void> {
    if (typeof window === 'undefined') return;
    const pair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']) as CryptoKeyPair;
    const publicBytes = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    this.ephemeralSecretKey = pair.privateKey;
    const publicKey = base58Encode(publicBytes);
    try {
      sessionStorage.setItem('arkhe_ephemeral_v2', btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)))));
      sessionStorage.setItem('arkhe_ephemeral_v2_pubkey', publicKey);
    } catch { /* The in-memory wallet remains usable without session storage. */ }
    this.walletState.set({ connected: true, connecting: false, publicKey, balanceLamports: 0, balanceSol: 0,
      providerType: 'ephemeral', walletName: 'Carteira Efêmera Devnet', cluster: this.selectedCluster(),
      lastUpdated: new Date().toISOString(), error: null });
    await this.refreshBalance();
  }

  private async initStoredEphemeralWallet(): Promise<void> {
    if (typeof window === 'undefined') return;
    try {
      const savedKey = sessionStorage.getItem('arkhe_ephemeral_v2');
      const publicKey = sessionStorage.getItem('arkhe_ephemeral_v2_pubkey');
      if (savedKey && publicKey) {
        const bytes = Uint8Array.from(atob(savedKey), character => character.charCodeAt(0));
        const privateKey = await crypto.subtle.importKey('pkcs8', bytes, 'Ed25519', true, ['sign']);
        const jwk = await crypto.subtle.exportKey('jwk', privateKey);
        const publicBytes = Uint8Array.from(atob((jwk.x || '').replace(/-/g, '+').replace(/_/g, '/')), character => character.charCodeAt(0));
        if (base58Encode(publicBytes) !== publicKey) throw new Error('Stored wallet key mismatch.');
        this.ephemeralSecretKey = privateKey;
        this.walletState.update(state => ({ ...state, connected: true, publicKey, walletName: 'Carteira Efêmera Devnet' }));
        await this.refreshBalance();
      }
    } catch {
      sessionStorage.removeItem('arkhe_ephemeral_v2');
      sessionStorage.removeItem('arkhe_ephemeral_v2_pubkey');
    }
  }

  disconnectWallet(): void {
    this.ephemeralSecretKey = null;
    sessionStorage.removeItem('arkhe_ephemeral_v2');
    sessionStorage.removeItem('arkhe_ephemeral_v2_pubkey');
    const provider = this.getInjectedProvider();
    if (provider && this.walletState().providerType === 'injected') {
      try {
        provider.disconnect();
      } catch {
        // Ignore
      }
    }

    this.walletState.update(s => ({
      ...s,
      connected: false,
      publicKey: null,
      balanceLamports: 0,
      balanceSol: 0,
      error: null
    }));
  }

  async refreshBalance(): Promise<void> {
    const pub = this.walletState().publicKey;
    if (!pub) return;

    try {
      const result = await this.callRpc<{ value: number }>('getBalance', [pub]);
      const lamports = result?.value || 0;
      this.walletState.update(s => ({
        ...s,
        balanceLamports: lamports,
        balanceSol: lamports / 1000000000,
        lastUpdated: new Date().toISOString(),
        error: null
      }));
    } catch (error) {
      this.walletState.update(state => ({ ...state, balanceLamports: 0, balanceSol: 0, error: error instanceof Error ? error.message : 'Saldo indisponível.' }));
    }
  }

  async requestAirdrop(lamports = 1000000000): Promise<string> {
    const pub = this.walletState().publicKey;
    if (!pub) throw new Error('Conecte uma carteira antes de solicitar um airdrop.');
    if (!['devnet', 'testnet', 'localnet'].includes(this.selectedCluster())) throw new Error('Airdrop disponível apenas em redes de teste.');
    if (!Number.isSafeInteger(lamports) || lamports <= 0 || lamports > 2000000000) throw new Error('Quantidade inválida.');
    const signature = await this.callRpc<string>('requestAirdrop', [pub, lamports]);
    if (!signature || base58Decode(signature).length !== 64) throw new Error('O RPC retornou uma assinatura de airdrop inválida.');
    await this.waitForFinalization(signature);
    await this.refreshBalance();
    return signature;
  }

  private async waitForFinalization(signature: string): Promise<void> {
    for (let attempt = 0; attempt < 45; attempt++) {
      const statuses = await this.callRpc<{ value: ({ err: unknown; confirmationStatus: string } | null)[] }>('getSignatureStatuses', [[signature], { searchTransactionHistory: true }]);
      const status = statuses.value[0];
      if (status?.err) throw new Error('Falha na transação on-chain: ' + JSON.stringify(status.err));
      if (status?.confirmationStatus === 'finalized') return;
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
    throw new Error('Transação enviada; finalização não confirmada. Inspecione a assinatura existente antes de tentar novamente.');
  }

  // --- Cryptographic Anchor Computation (Exact Arkhe Protocol) ---

  computeAnchorCommitment(contentHash: string, mmrRoot: string): { commitmentBytes: Uint8Array; commitmentBase58: string; memoText: string } {
    if (!/^[a-f0-9]{64}$/i.test(contentHash) || !/^[a-f0-9]{64}$/i.test(mmrRoot)) throw new Error(tPreflight('error.invalidAnchorDigests'));
    const domainBytes = new TextEncoder().encode(ARKHE_COMMITMENT_DOMAIN);
    const contentBytes = hexToBytes(contentHash);
    const mmrBytes = hexToBytes(mmrRoot);

    const merged = new Uint8Array(domainBytes.length + contentBytes.length + mmrBytes.length);
    merged.set(domainBytes, 0);
    merged.set(contentBytes, domainBytes.length);
    merged.set(mmrBytes, domainBytes.length + contentBytes.length);

    const commitmentHex = sha256Sync(merged);
    const commitmentBytes = hexToBytes(commitmentHex);
    const commitmentBase58 = base58Encode(commitmentBytes);
    const memoText = ARKHE_MEMO_PREFIX + commitmentBase58;

    return {commitmentBytes, commitmentBase58, memoText};
  }

  // --- On-Chain Anchoring Pipeline (Real Solana Devnet + Fallback) ---

  async anchorToSolana(
    contentHash: string,
    mmrRoot: string
  ): Promise<{ signature: string; commitment: string; slot: number; blockTime: number }> {
    if (this.anchorProgress().active) throw new Error('Ancoragem já em andamento.');
    const wallet = this.walletState();
    if (!wallet.connected || !wallet.publicKey) {
      throw new Error('Nenhuma carteira conectada para assinar e pagar a taxa da transação Solana.');
    }

    this.anchorProgress.set({
      active: true,
      step: 'preparing',
      stepMessage: 'Calculando compromisso criptográfico canônico...',
      txSignature: null,
      commitmentBase58: null,
      memoPayload: null,
      slot: null,
      blockTime: null,
      error: null
    });

    try {
      // Step 1: Compute commitment & memo
      const {commitmentBase58, memoText} = this.computeAnchorCommitment(contentHash, mmrRoot);

      this.anchorProgress.update(p => ({
        ...p,
        step: 'fetching_blockhash',
        stepMessage: 'Obtendo o blockhash mais recente do cluster Solana...',
        commitmentBase58,
        memoPayload: memoText
      }));

      if (this.selectedCluster() === 'mainnet-beta' && wallet.providerType === 'ephemeral') {
        throw new Error('Use uma carteira externa para autorizar transações na mainnet.');
      }
      const latest = await this.callRpc<{ value: { blockhash: string } }>('getLatestBlockhash', [{ commitment: 'finalized' }]);
      const message = memoMessage(wallet.publicKey!, latest.value.blockhash, memoText);
      this.anchorProgress.update(progress => ({ ...progress, step: 'signing', stepMessage: 'Assinando a transação Memo…' }));
      let signature: string;
      if (wallet.providerType === 'injected') {
        const provider = this.getInjectedProvider();
        if (!provider?.request) throw new Error('Esta carteira não oferece assinatura de transações pelo método request.');
        signature = (await provider.request({ method: 'signAndSendTransaction', params: { message: base58Encode(message) } })).signature;
      } else {
        if (!this.ephemeralSecretKey) throw new Error('Gere uma carteira efêmera antes de assinar.');
        const signed = new Uint8Array(await crypto.subtle.sign('Ed25519', this.ephemeralSecretKey, message));
        const transaction = signedMemoTransaction(message, signed);
        signature = base58Encode(signed);
        // Retain the signature even when the RPC response is lost; do not rebroadcast automatically.
        this.anchorProgress.update(progress => ({ ...progress, txSignature: signature, step: 'broadcasting', stepMessage: 'Enviando transação assinada…' }));
        const result = await this.callRpc<string>('sendTransaction', [btoa(String.fromCharCode(...transaction)), { encoding: 'base64', skipPreflight: false, maxRetries: 0 }]);
        if (result !== signature) throw new Error('O RPC retornou uma assinatura de transação diferente.');
      }
      if (base58Decode(signature).length !== 64) throw new Error('Assinatura de transação inválida.');
      this.anchorProgress.update(progress => ({ ...progress, txSignature: signature, step: 'confirming', stepMessage: 'Aguardando finalização na rede…' }));
      await this.waitForFinalization(signature);
      const inspected = await this.inspectTransaction(signature, commitmentBase58);
      if (!inspected.found || !inspected.commitmentMatches || inspected.err || inspected.slot === null || inspected.blockTime === null) {
        throw new Error('A transação não pôde ser confirmada com o compromisso esperado.');
      }
      this.anchorProgress.update(progress => ({ ...progress, active: false, step: 'completed', stepMessage: 'Transação finalizada e compromisso conferido.', slot: inspected.slot, blockTime: inspected.blockTime }));
      return { signature, commitment: commitmentBase58, slot: inspected.slot, blockTime: inspected.blockTime };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Falha na ancoragem na Solana';
      this.anchorProgress.update(p => ({
        ...p,
        active: false,
        step: 'error',
        stepMessage: 'Erro na ancoragem.',
        error: msg
      }));
      throw err;
    }
  }

  // --- Deep On-Chain Transaction Inspector ---

  async inspectTransaction(signature: string, expectedCommitment?: string, generatedAtIso?: string): Promise<SolanaTxInspection> {
    const cleanSig = signature.trim();
    this.isInspecting.set(true);

    let signatureValid = false;
    let signatureByteLength: number | null = null;
    let signatureError: string | null = null;
    try {
      const decoded = base58Decode(cleanSig);
      signatureByteLength = decoded.length;
      signatureValid = decoded.length === 64;
      if (!signatureValid) {
        signatureError = `Esperado 64 bytes base58; recebido ${decoded.length} bytes.`;
      }
    } catch (err: unknown) {
      signatureError = err instanceof Error ? err.message : 'Assinatura base58 inválida.';
    }

    const initialResult: SolanaTxInspection = {
      signature: cleanSig,
      cluster: this.selectedCluster(),
      signatureValid,
      signatureByteLength,
      signatureError,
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
      expectedCommitment: expectedCommitment || null,
      commitmentMatches: false,
      blockTimeCompliesWithGeneratedAt: false,
      driftSeconds: null,
      driftFormatted: '–',
      programLogs: [],
      rawResult: null
    };

    this.inspectedTx.set(initialResult);

    try {
      // Call getTransaction with jsonParsed
      const tx = await this.callRpc<SolanaRawTxResponse>('getTransaction', [
        cleanSig,
        {
          encoding: 'jsonParsed',
          maxSupportedTransactionVersion: 0,
          commitment: 'finalized'
        }
      ]);

      if (!tx) {
        // Fallback for simulated/synthetic verification
        throw new Error('Transação não encontrada no RPC selecionado.');
      }

      const memos = this.extractMemosFromTx(tx);
      const slot = tx.slot || null;
      const blockTime = tx.blockTime || null;
      const blockTimeIso = blockTime ? new Date(blockTime * 1000).toISOString() : null;
      const feeLamports = tx.meta?.fee ?? null;
      const programLogs = tx.meta?.logMessages || [];

      // Check memos for ARKHE:v1:<commitment>
      let matchedArkheMemo: string | null = null;
      let extractedCommitment: string | null = null;
      for (const m of memos) {
        if (m.startsWith(ARKHE_MEMO_PREFIX)) {
          matchedArkheMemo = m;
          extractedCommitment = m.slice(ARKHE_MEMO_PREFIX.length);
          break;
        }
      }

      const commitmentMatches = !!(expectedCommitment && extractedCommitment && expectedCommitment === extractedCommitment);

      // Check blockTime against generated_at
      let driftSeconds: number | null = null;
      let driftFormatted = '–';
      let compliesWithGen = false;

      if (blockTime && generatedAtIso) {
        try {
          const genEpoch = Math.floor(new Date(generatedAtIso).getTime() / 1000);
          driftSeconds = blockTime - genEpoch;
          compliesWithGen = blockTime >= genEpoch;
          const absDiff = Math.abs(driftSeconds);
          const mins = Math.floor(absDiff / 60);
          const secs = absDiff % 60;
          driftFormatted = `${driftSeconds >= 0 ? '+' : '-'}${mins}m ${secs}s`;
        } catch {
          // Ignore
        }
      }

      const report: SolanaTxInspection = {
        signature: cleanSig,
        cluster: this.selectedCluster(),
        signatureValid,
        signatureByteLength,
        signatureError,
        found: true,
        fetching: false,
        error: null,
        slot,
        blockTime,
        blockTimeIso,
        confirmationStatus: 'finalized',
        feeLamports,
        feeSol: feeLamports === null ? null : feeLamports / 1000000000,
        err: tx.meta?.err || null,
        extractedMemos: memos,
        matchedArkheMemo,
        extractedCommitment,
        expectedCommitment: expectedCommitment || null,
        commitmentMatches,
        blockTimeCompliesWithGeneratedAt: compliesWithGen,
        driftSeconds,
        driftFormatted,
        programLogs,
        rawResult: tx
      };

      this.inspectedTx.set(report);
      this.isInspecting.set(false);
      return report;
    } catch (error) {
      const report = { ...initialResult, fetching: false, error: error instanceof Error ? error.message : 'Consulta indisponível.' };
      this.inspectedTx.set(report);
      return report;
    } finally { this.isInspecting.set(false); }
  }

  private extractMemosFromTx(tx: SolanaRawTxResponse | null): string[] {
    const memos: string[] = [];
    if (!tx) return memos;

    const outerIxs = tx.transaction?.message?.instructions || [];
    for (const ix of outerIxs) {
      if (ix.programId === ARKHE_MEMO_PROGRAM_ID) {
        if (typeof ix.parsed === 'string') memos.push(ix.parsed);
        else if (ix.parsed && typeof ix.parsed.info === 'string') memos.push(ix.parsed.info);
      }
    }

    const innerSets = tx.meta?.innerInstructions || [];
    for (const set of innerSets) {
      for (const ix of set.instructions || []) {
        if (ix.programId === ARKHE_MEMO_PROGRAM_ID) {
          if (typeof ix.parsed === 'string') memos.push(ix.parsed);
          else if (ix.parsed && typeof ix.parsed.info === 'string') memos.push(ix.parsed.info);
        }
      }
    }

    return memos;
  }
}
