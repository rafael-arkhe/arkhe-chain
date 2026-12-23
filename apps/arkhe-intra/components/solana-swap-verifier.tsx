'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { CopyButton } from './copy-button';
import { Notice } from './ui';

type WasmModule = {
  default: () => Promise<unknown>;
  evaluate_solana_swap_message_v0: (bytes: Uint8Array, contextJson: string) => string;
  compile_solana_swap_message_v0: (requestJson: string) => string;
  reconcile_solana_swap_confirmation: (requestJson: string) => string;
};

export type SolanaSwapTab = 'evaluate' | 'reconcile' | 'gateway';

let wasmPromise: Promise<WasmModule> | undefined;

function loadVerifierWasm(): Promise<WasmModule> {
  return (wasmPromise ??= (async () => {
    try {
      // @ts-expect-error Runtime-served WebAssembly module from /public/verifier
      const mod = (await import(/* webpackIgnore: true */ /* turbopackIgnore: true */ '/verifier/arkhe_verify_wasm.js')) as WasmModule;
      await mod.default();
      return mod;
    } catch (err) {
      wasmPromise = undefined;
      throw err;
    }
  })());
}

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.trim();
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

export type GatewayResponseResult = {
  data: unknown;
  nonJson: boolean;
};

const MAX_NON_JSON_SNIPPET_CHARS = 180;

function sanitizeGatewaySnippet(raw: string): string {
  const withoutTags = raw.replace(/<[^>]*>/g, ' ');
  const collapsed = withoutTags.replace(/\s+/g, ' ').trim();
  if (!collapsed) return '';
  if (collapsed.length <= MAX_NON_JSON_SNIPPET_CHARS) return collapsed;
  return `${collapsed.slice(0, MAX_NON_JSON_SNIPPET_CHARS).trimEnd()}…`;
}

export async function readGatewayResponse(
  resp: Pick<Response, 'status' | 'ok' | 'text'>,
): Promise<GatewayResponseResult> {
  const raw = await resp.text();
  if (raw.trim()) {
    try {
      return { data: JSON.parse(raw), nonJson: false };
    } catch {
      // Fallback estruturado para respostas HTML/texto do proxy/gateway (ex.: 502/504)
    }
  }

  const snippet = sanitizeGatewaySnippet(raw);
  const error = snippet
    ? `HTTP ${resp.status}: resposta não-JSON do gateway (${snippet})`
    : `HTTP ${resp.status}: resposta não-JSON do gateway`;

  return {
    data: {
      error,
      status: resp.status,
      nonJson: true,
      snippet,
    },
    nonJson: true,
  };
}

export type SolanaSwapQuery = {
  readonly tab: SolanaSwapTab;
  readonly receiptId: string;
};

export type SolanaSwapQueryInput =
  | URLSearchParams
  | { get(name: string): string | null }
  | string
  | Record<string, string | null | undefined>
  | null
  | undefined;

const SOLANA_SWAP_TAB_ALIASES: Record<string, SolanaSwapTab> = {
  evaluate: 'evaluate',
  payload: 'evaluate',
  reconcile: 'reconcile',
  gateway: 'gateway',
  receipt: 'gateway',
};

function readSolanaSwapParam(input: SolanaSwapQueryInput, key: string): string | null {
  if (!input) return null;
  if (typeof input === 'string') {
    const cleaned = input.startsWith('?') ? input.slice(1) : input;
    return new URLSearchParams(cleaned).get(key);
  }
  if (typeof (input as { get?: unknown }).get === 'function') {
    return (input as { get(name: string): string | null }).get(key);
  }
  const value = (input as Record<string, string | null | undefined>)[key];
  return typeof value === 'string' ? value : null;
}

function normalizeSolanaSwapTab(raw: string | null | undefined): SolanaSwapTab | null {
  if (typeof raw !== 'string') return null;
  const normalized = raw.trim().toLowerCase();
  return SOLANA_SWAP_TAB_ALIASES[normalized] ?? null;
}

export function parseSolanaSwapQuery(searchParams: SolanaSwapQueryInput): SolanaSwapQuery {
  const rawReceiptId = readSolanaSwapParam(searchParams, 'receiptId');
  const receiptId = typeof rawReceiptId === 'string' ? rawReceiptId.trim() : '';
  const parsedTab = normalizeSolanaSwapTab(readSolanaSwapParam(searchParams, 'tab'));
  const tab: SolanaSwapTab = parsedTab ?? (receiptId ? 'gateway' : 'evaluate');
  return { tab, receiptId };
}

export function buildSolanaSwapQuery(state: Partial<SolanaSwapQuery>): string {
  const params = new URLSearchParams();
  const receiptId = typeof state.receiptId === 'string' ? state.receiptId.trim() : '';
  const tab = normalizeSolanaSwapTab(state.tab) ?? (receiptId ? 'gateway' : 'evaluate');

  if (tab !== 'evaluate' || receiptId) {
    params.set('tab', tab);
  }
  if (receiptId) {
    params.set('receiptId', receiptId);
  }
  return params.toString();
}

export function buildSolanaSwapExportFilename(receiptId?: string | null): string {
  const trimmed = typeof receiptId === 'string' ? receiptId.trim() : '';
  const sanitized = trimmed
    .replace(/[^a-zA-Z0-9_-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);

  return sanitized ? `solana-swap-recibo-${sanitized}.json` : 'solana-swap-resultado.json';
}

const TAB_ORDER: readonly SolanaSwapTab[] = ['evaluate', 'reconcile', 'gateway'];

export function SolanaSwapVerifier() {
  const router = useRouter();
  const pathname = usePathname() || '/verificar/solana-swap';
  const searchParams = useSearchParams();
  const currentSearchString = searchParams.toString();
  const queryState = useMemo(() => parseSolanaSwapQuery(searchParams), [searchParams]);

  const [tab, setTab] = useState<SolanaSwapTab>(queryState.tab);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<unknown>(null);
  const [source, setSource] = useState('');

  // Tab 1: Local Rust/WASM Compile & Evaluate
  const [compileInput, setCompileInput] = useState('');
  const [messageB64, setMessageB64] = useState('');
  const [evalContextJson, setEvalContextJson] = useState('');

  // Tab 2: Local Rust/WASM Evidence #3 Reconciliation
  const [reconcileJson, setReconcileJson] = useState('');

  // Tab 3: Server-proxied Gateway /v1/solana/swap/*
  const [receiptId, setReceiptId] = useState(queryState.receiptId);
  const [bundleJson, setBundleJson] = useState('');

  const abortControllerRef = useRef<AbortController | null>(null);
  const requestSeqRef = useRef(0);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useEffect(() => {
    setTab(queryState.tab);
    setReceiptId((current) =>
      current.trim() === queryState.receiptId ? current : queryState.receiptId,
    );
  }, [queryState.tab, queryState.receiptId]);

  useEffect(() => {
    return () => {
      requestSeqRef.current += 1;
      abortControllerRef.current?.abort();
      abortControllerRef.current = null;
    };
  }, []);

  const syncUrlQuery = useCallback(
    (nextTab: SolanaSwapTab, nextReceiptId: string) => {
      const serialized = buildSolanaSwapQuery({ tab: nextTab, receiptId: nextReceiptId });
      if (serialized === currentSearchString) return;
      const nextUrl = serialized ? `${pathname}?${serialized}` : pathname;
      router.replace(nextUrl, { scroll: false });
    },
    [currentSearchString, pathname, router],
  );

  function clearOutput() {
    setError('');
    setResult(null);
    setSource('');
  }

  function cancelInFlightRequests() {
    requestSeqRef.current += 1;
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    setBusy(false);
  }

  function selectTab(nextTab: SolanaSwapTab) {
    cancelInFlightRequests();
    setTab(nextTab);
    clearOutput();
    syncUrlQuery(nextTab, receiptId);
  }

  function handleReceiptIdChange(nextValue: string) {
    setReceiptId(nextValue);
    syncUrlQuery(tab, nextValue);
  }

  function handleTabKeyDown(event: React.KeyboardEvent<HTMLButtonElement>, index: number) {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') nextIndex = (index + 1) % TAB_ORDER.length;
    else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + TAB_ORDER.length) % TAB_ORDER.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = TAB_ORDER.length - 1;
    if (nextIndex !== null) {
      event.preventDefault();
      selectTab(TAB_ORDER[nextIndex]);
      tabRefs.current[nextIndex]?.focus();
    }
  }

  const formattedResult = useMemo(() => (result ? JSON.stringify(result, null, 2) : ''), [result]);

  function downloadResultJson() {
    if (!formattedResult) return;
    const blob = new Blob([`${formattedResult}\n`], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    try {
      const link = document.createElement('a');
      link.href = url;
      link.download = buildSolanaSwapExportFilename(receiptId);
      link.click();
    } finally {
      URL.revokeObjectURL(url);
    }
  }

  async function runWasmCompile() {
    const seq = ++requestSeqRef.current;
    setBusy(true);
    clearOutput();
    try {
      const wasm = await loadVerifierWasm();
      const parsed = JSON.parse(wasm.compile_solana_swap_message_v0(compileInput));
      if (seq !== requestSeqRef.current) return;
      if (parsed?.compiledMessageBase64) {
        setMessageB64(parsed.compiledMessageBase64);
      }
      setResult(parsed);
      setSource('Navegador · arkhe-verify-wasm (compile_solana_swap_message_v0) · 100% offline.');
    } catch (cause) {
      if (seq !== requestSeqRef.current) return;
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      if (seq === requestSeqRef.current) {
        setBusy(false);
      }
    }
  }

  async function runWasmEvaluate() {
    const seq = ++requestSeqRef.current;
    setBusy(true);
    clearOutput();
    try {
      const wasm = await loadVerifierWasm();
      const bytes = base64ToBytes(messageB64);
      const parsed = JSON.parse(wasm.evaluate_solana_swap_message_v0(bytes, evalContextJson));
      if (seq !== requestSeqRef.current) return;
      setResult(parsed);
      setSource('Navegador · arkhe-verify-wasm (evaluate_solana_swap_message_v0) · autoridade Rust offline.');
    } catch (cause) {
      if (seq !== requestSeqRef.current) return;
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      if (seq === requestSeqRef.current) {
        setBusy(false);
      }
    }
  }

  async function runWasmReconcile() {
    const seq = ++requestSeqRef.current;
    setBusy(true);
    clearOutput();
    try {
      const wasm = await loadVerifierWasm();
      const parsed = JSON.parse(wasm.reconcile_solana_swap_confirmation(reconcileJson));
      if (seq !== requestSeqRef.current) return;
      setResult(parsed);
      setSource('Navegador · arkhe-verify-wasm (reconcile_solana_swap_confirmation · Evidência #3) · 100% offline.');
    } catch (cause) {
      if (seq !== requestSeqRef.current) return;
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      if (seq === requestSeqRef.current) {
        setBusy(false);
      }
    }
  }

  async function callGateway(action: string, extra: Record<string, unknown> = {}) {
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const seq = ++requestSeqRef.current;

    setBusy(true);
    clearOutput();
    try {
      const resp = await fetch('/api/solana-swap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, ...extra }),
        signal: controller.signal,
      });
      const { data, nonJson } = await readGatewayResponse(resp);
      if (seq !== requestSeqRef.current || controller.signal.aborted) {
        return;
      }
      if (!resp.ok || nonJson) {
        const payloadError =
          data && typeof data === 'object' && 'error' in data && typeof (data as { error?: unknown }).error === 'string'
            ? (data as { error: string }).error
            : '';
        const errorMessage = payloadError
          ? payloadError.startsWith(`HTTP ${resp.status}`)
            ? payloadError
            : `HTTP ${resp.status}: ${payloadError}`
          : `HTTP ${resp.status}`;
        setError(errorMessage);
        setResult(data);
      } else {
        if (action === 'bundle') {
          setBundleJson(JSON.stringify(data, null, 2));
        }
        setResult(data);
        setSource(`Gateway /v1/solana/swap/* via proxy autenticado (${action}) · zero credenciais expostas no navegador.`);
      }
    } catch (cause) {
      if (seq !== requestSeqRef.current || controller.signal.aborted || (cause instanceof Error && cause.name === 'AbortError')) {
        return;
      }
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null;
      }
      if (seq === requestSeqRef.current) {
        setBusy(false);
      }
    }
  }

  return (
    <section className="panel pix-panel">
      <div className="page-actions" role="tablist" aria-label="Modos do verificador Solana Swap">
        <button
          ref={(el) => {
            tabRefs.current[0] = el;
          }}
          id="swap-tab-evaluate"
          type="button"
          role="tab"
          tabIndex={tab === 'evaluate' ? 0 : -1}
          aria-selected={tab === 'evaluate'}
          aria-controls="swap-tabpanel-evaluate"
          className={tab === 'evaluate' ? 'button' : 'button secondary'}
          onClick={() => selectTab('evaluate')}
          onKeyDown={(event) => handleTabKeyDown(event, 0)}
        >
          1. Compilar &amp; Avaliar MessageV0 (WASM)
        </button>
        <button
          ref={(el) => {
            tabRefs.current[1] = el;
          }}
          id="swap-tab-reconcile"
          type="button"
          role="tab"
          tabIndex={tab === 'reconcile' ? 0 : -1}
          aria-selected={tab === 'reconcile'}
          aria-controls="swap-tabpanel-reconcile"
          className={tab === 'reconcile' ? 'button' : 'button secondary'}
          onClick={() => selectTab('reconcile')}
          onKeyDown={(event) => handleTabKeyDown(event, 1)}
        >
          2. Reconciliação On-Chain (Evidência #3)
        </button>
        <button
          ref={(el) => {
            tabRefs.current[2] = el;
          }}
          id="swap-tab-gateway"
          type="button"
          role="tab"
          tabIndex={tab === 'gateway' ? 0 : -1}
          aria-selected={tab === 'gateway'}
          aria-controls="swap-tabpanel-gateway"
          className={tab === 'gateway' ? 'button' : 'button secondary'}
          onClick={() => selectTab('gateway')}
          onKeyDown={(event) => handleTabKeyDown(event, 2)}
        >
          3. Gateway /v1/solana/swap/*
        </button>
      </div>

      <p>
        Modo estritamente <strong>dry-run / verificação offline</strong>: zero assinaturas reais de carteira e zero transmissões em rede.
      </p>

      {tab === 'evaluate' ? (
        <div role="tabpanel" id="swap-tabpanel-evaluate" aria-labelledby="swap-tab-evaluate" tabIndex={0}>
          <label htmlFor="swap-compile-json">
            (Opcional) Pedido de compilação MessageV0 JSON (payer, recentBlockhash, swapInstructionsPayload, addressLookupTables)
          </label>
          <textarea
            id="swap-compile-json"
            rows={6}
            value={compileInput}
            disabled={busy}
            onChange={(e) => setCompileInput(e.target.value)}
            spellCheck={false}
          />
          <div className="page-actions">
            <button type="button" className="button secondary" disabled={busy || !compileInput.trim()} onClick={() => void runWasmCompile()}>
              Compilar MessageV0 em Rust/WASM
            </button>
          </div>

          <label htmlFor="swap-msg-b64">MessageV0 compilada (Base64)</label>
          <textarea
            id="swap-msg-b64"
            rows={3}
            value={messageB64}
            disabled={busy}
            onChange={(e) => setMessageB64(e.target.value)}
            spellCheck={false}
          />

          <label htmlFor="swap-eval-ctx">Contexto de avaliação JSON (policy, addressLookupTables, swapInstructionsPayload)</label>
          <textarea
            id="swap-eval-ctx"
            rows={10}
            value={evalContextJson}
            disabled={busy}
            onChange={(e) => setEvalContextJson(e.target.value)}
            spellCheck={false}
          />
          <div className="page-actions">
            <button
              type="button"
              className="button"
              disabled={busy || !messageB64.trim() || !evalContextJson.trim()}
              onClick={() => void runWasmEvaluate()}
            >
              Avaliar política no núcleo Rust/WASM
            </button>
          </div>
        </div>
      ) : null}

      {tab === 'reconcile' ? (
        <div role="tabpanel" id="swap-tabpanel-reconcile" aria-labelledby="swap-tab-reconcile" tabIndex={0}>
          <label htmlFor="swap-reconcile-json">
            Payload de reconciliação JSON (policy, authorizedSha256, authorizedBlake3, evidence)
          </label>
          <textarea
            id="swap-reconcile-json"
            rows={14}
            value={reconcileJson}
            disabled={busy}
            onChange={(e) => setReconcileJson(e.target.value)}
            spellCheck={false}
          />
          <div className="page-actions">
            <button type="button" className="button" disabled={busy || !reconcileJson.trim()} onClick={() => void runWasmReconcile()}>
              Reconciliar confirmação on-chain (WASM)
            </button>
          </div>
        </div>
      ) : null}

      {tab === 'gateway' ? (
        <div role="tabpanel" id="swap-tabpanel-gateway" aria-labelledby="swap-tab-gateway" tabIndex={0}>
          <div className="page-actions">
            <button type="button" className="button" disabled={busy} onClick={() => void callGateway('health')}>
              Saúde e Contadores
            </button>
            <button type="button" className="button secondary" disabled={busy} onClick={() => void callGateway('policy')}>
              Política Ativa
            </button>
            <button type="button" className="button secondary" disabled={busy} onClick={() => void callGateway('public-keys')}>
              Chaves Públicas
            </button>
            <button type="button" className="button secondary" disabled={busy} onClick={() => void callGateway('receipts', { limit: 25, offset: 0 })}>
              Listar Recibos
            </button>
            <button type="button" className="button secondary" disabled={busy} onClick={() => void callGateway('checkpoint')}>
              Checkpoint MMR
            </button>
          </div>

          <label htmlFor="swap-receipt-id">ID do Recibo (para exportar bundle MMR ou consultar confirmação on-chain)</label>
          <input
            id="swap-receipt-id"
            value={receiptId}
            disabled={busy}
            onChange={(e) => handleReceiptIdChange(e.target.value)}
            placeholder="rcpt-..."
            spellCheck={false}
          />
          <div className="page-actions">
            <button
              type="button"
              className="button secondary"
              disabled={busy || !receiptId.trim()}
              onClick={() => void callGateway('bundle', { receiptId: receiptId.trim() })}
            >
              Exportar Bundle Offline
            </button>
            <button
              type="button"
              className="button secondary"
              disabled={busy || !receiptId.trim()}
              onClick={() => void callGateway('confirmation', { receiptId: receiptId.trim() })}
            >
              Consultar Confirmação On-Chain
            </button>
          </div>

          <label htmlFor="swap-bundle-json">Bundle JSON para validar via /verify-bundle</label>
          <textarea
            id="swap-bundle-json"
            rows={8}
            value={bundleJson}
            disabled={busy}
            onChange={(e) => setBundleJson(e.target.value)}
            spellCheck={false}
          />
          <div className="page-actions">
            <button
              type="button"
              className="button"
              disabled={busy || !bundleJson.trim()}
              onClick={() => {
                try {
                  const payload = JSON.parse(bundleJson);
                  void callGateway('verify-bundle', { payload });
                } catch {
                  setError('Bundle JSON inválido.');
                }
              }}
            >
              Verificar Bundle no Gateway
            </button>
          </div>
        </div>
      ) : null}

      {busy ? <p role="status">Processando…</p> : null}
      {error ? <Notice error>{error}</Notice> : null}
      {result ? (
        <>
          {source ? <p>{source}</p> : null}
          <div className="page-actions">
            <CopyButton
              value={formattedResult}
              label="Copiar JSON"
              copiedLabel="JSON copiado"
              ariaLabel="Copiar resultado JSON da verificação Solana Swap"
              copiedAnnouncement="Resultado JSON copiado para a área de transferência."
              failedAnnouncement="Não foi possível copiar o resultado JSON."
            />
            <button type="button" className="button secondary" onClick={downloadResultJson}>
              Baixar JSON
            </button>
          </div>
          <pre className="pix-result">{formattedResult}</pre>
        </>
      ) : null}
    </section>
  );
}
