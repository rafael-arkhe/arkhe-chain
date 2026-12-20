'use client';

import { useEffect, useRef, useState } from 'react';
import { Notice } from './ui';

type WasmModule = {
  default: () => Promise<unknown>;
  evaluate_solana_swap_message_v0: (bytes: Uint8Array, contextJson: string) => string;
  compile_solana_swap_message_v0: (requestJson: string) => string;
  reconcile_solana_swap_confirmation: (requestJson: string) => string;
};

type Tab = 'evaluate' | 'reconcile' | 'gateway';

export type GatewayResponsePayload = {
  ok: boolean;
  status: number;
  isJson: boolean;
  data: unknown;
  errorMessage: string | null;
};

const MAX_NON_JSON_EXCERPT = 160;

function sanitizeResponseExcerpt(raw: string): string {
  const withoutTags = raw.replace(/<[^>]*>/g, ' ');
  const collapsed = withoutTags.replace(/\s+/g, ' ').trim();
  if (!collapsed) return '';
  return collapsed.length > MAX_NON_JSON_EXCERPT
    ? `${collapsed.slice(0, MAX_NON_JSON_EXCERPT)}…`
    : collapsed;
}

export async function readGatewayResponse(
  resp: Pick<Response, 'ok' | 'status' | 'text'>,
): Promise<GatewayResponsePayload> {
  const raw = await resp.text();
  if (raw.trim()) {
    try {
      const parsed: unknown = JSON.parse(raw);
      const errField =
        parsed &&
        typeof parsed === 'object' &&
        'error' in parsed &&
        typeof (parsed as { error?: unknown }).error === 'string'
          ? (parsed as { error: string }).error
          : null;
      return {
        ok: resp.ok,
        status: resp.status,
        isJson: true,
        data: parsed,
        errorMessage: resp.ok ? null : errField ? `HTTP ${resp.status}: ${errField}` : `HTTP ${resp.status}`,
      };
    } catch {
      // Fall through to structured non-JSON fallback.
    }
  }

  const excerpt = sanitizeResponseExcerpt(raw);
  const errorMessage = excerpt
    ? `HTTP ${resp.status}: resposta não-JSON do gateway (${excerpt})`
    : `HTTP ${resp.status}: resposta não-JSON do gateway`;

  return {
    ok: false,
    status: resp.status,
    isJson: false,
    data: {
      error: errorMessage,
      status: resp.status,
      rawExcerpt: excerpt,
    },
    errorMessage,
  };
}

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

export function SolanaSwapVerifier() {
  const [tab, setTab] = useState<Tab>('evaluate');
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
  const [receiptId, setReceiptId] = useState('');
  const [bundleJson, setBundleJson] = useState('');

  const abortControllerRef = useRef<AbortController | null>(null);
  const requestSeqRef = useRef(0);

  useEffect(() => {
    return () => {
      requestSeqRef.current += 1;
      abortControllerRef.current?.abort();
      abortControllerRef.current = null;
    };
  }, []);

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

  function selectTab(nextTab: Tab) {
    cancelInFlightRequests();
    setTab(nextTab);
    clearOutput();
  }

  async function runWasmCompile() {
    const seq = ++requestSeqRef.current;
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    setBusy(true);
    clearOutput();
    try {
      const wasm = await loadVerifierWasm();
      if (seq !== requestSeqRef.current) return;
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
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    setBusy(true);
    clearOutput();
    try {
      const wasm = await loadVerifierWasm();
      if (seq !== requestSeqRef.current) return;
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
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    setBusy(true);
    clearOutput();
    try {
      const wasm = await loadVerifierWasm();
      if (seq !== requestSeqRef.current) return;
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
    const seq = ++requestSeqRef.current;
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    setBusy(true);
    clearOutput();
    try {
      const resp = await fetch('/api/solana-swap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, ...extra }),
        signal: controller.signal,
      });
      const parsed = await readGatewayResponse(resp);
      if (seq !== requestSeqRef.current || controller.signal.aborted) return;
      if (!parsed.ok) {
        setError(parsed.errorMessage ?? `HTTP ${parsed.status}`);
        setResult(parsed.data);
      } else {
        if (action === 'bundle') {
          setBundleJson(JSON.stringify(parsed.data, null, 2));
        }
        setResult(parsed.data);
        setSource(`Gateway /v1/solana/swap/* via proxy autenticado (${action}) · zero credenciais expostas no navegador.`);
      }
    } catch (cause) {
      if (seq !== requestSeqRef.current || controller.signal.aborted || (cause instanceof Error && cause.name === 'AbortError')) {
        return;
      }
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      if (seq === requestSeqRef.current) {
        if (abortControllerRef.current === controller) {
          abortControllerRef.current = null;
        }
        setBusy(false);
      }
    }
  }

  return (
    <section className="panel pix-panel">
      <div className="page-actions" role="tablist" aria-label="Modos do verificador Solana Swap">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'evaluate'}
          className={tab === 'evaluate' ? 'button' : 'button secondary'}
          onClick={() => selectTab('evaluate')}
        >
          1. Compilar &amp; Avaliar MessageV0 (WASM)
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'reconcile'}
          className={tab === 'reconcile' ? 'button' : 'button secondary'}
          onClick={() => selectTab('reconcile')}
        >
          2. Reconciliação On-Chain (Evidência #3)
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'gateway'}
          className={tab === 'gateway' ? 'button' : 'button secondary'}
          onClick={() => selectTab('gateway')}
        >
          3. Gateway /v1/solana/swap/*
        </button>
      </div>

      <p>
        Modo estritamente <strong>dry-run / verificação offline</strong>: zero assinaturas reais de carteira e zero transmissões em rede.
      </p>

      {tab === 'evaluate' ? (
        <>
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
        </>
      ) : null}

      {tab === 'reconcile' ? (
        <>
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
        </>
      ) : null}

      {tab === 'gateway' ? (
        <>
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
            onChange={(e) => setReceiptId(e.target.value)}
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
        </>
      ) : null}

      {busy ? <p role="status">Processando…</p> : null}
      {error ? <Notice error>{error}</Notice> : null}
      {result ? (
        <>
          {source ? <p>{source}</p> : null}
          <pre className="pix-result">{JSON.stringify(result, null, 2)}</pre>
        </>
      ) : null}
    </section>
  );
}
