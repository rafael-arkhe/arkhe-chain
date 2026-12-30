'use client';
import { useMemo, useState } from 'react';
import { triggerBlobDownload } from '@arkhe/offline-web-policy/blob-download';
import { CopyButton } from './copy-button';
import { Notice } from './ui';
import {
  api,
  buildPixVerificationExportFilename,
  classifyPixOutcome,
  formatUiError,
  normalizeHexPublicKey,
  type PixOutcomeInput,
  validatePixReceiptFileSize,
} from '../lib/client';

export { classifyPixOutcome, normalizeHexPublicKey };

type Outcome = PixOutcomeInput;
let engine: Promise<typeof import('/pix/arkhe_pix_wasm.js')> | undefined;

function loadEngine() {
  return (engine ??= (async () => {
    try {
      const module = await import(
        /* webpackIgnore: true */ /* turbopackIgnore: true */ '/pix/arkhe_pix_wasm.js'
      );
      await module.default();
      return module;
    } catch (error) {
      engine = undefined;
      throw error;
    }
  })());
}

export function PixVerifier({ enterprise = false }: { enterprise?: boolean }) {
  const [receipt, setReceipt] = useState('');
  const [key, setKey] = useState('');
  const [fileName, setFileName] = useState('');
  const [result, setResult] = useState<Outcome | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [source, setSource] = useState('');

  function reset() {
    setResult(null);
    setError('');
    setSource('');
  }

  function clearAll() {
    setReceipt('');
    setKey('');
    setFileName('');
    reset();
  }

  async function loadReceiptFile(file: File) {
    reset();
    const sizeCheck = validatePixReceiptFileSize(file.size);
    if (!sizeCheck.ok) {
      setFileName('');
      setError(sizeCheck.error);
      return;
    }
    try {
      const text = await file.text();
      const textSizeCheck = validatePixReceiptFileSize(new TextEncoder().encode(text).length);
      if (!textSizeCheck.ok) {
        setFileName('');
        setError(textSizeCheck.error);
        return;
      }
      setReceipt(text);
      setFileName(file.name);
    } catch {
      setFileName('');
      setError('Não foi possível ler o arquivo JSON selecionado.');
    }
  }

  async function verify(server = false) {
    setBusy(true);
    reset();
    try {
      const sizeCheck = validatePixReceiptFileSize(new TextEncoder().encode(receipt).length);
      if (!sizeCheck.ok) throw new Error(sizeCheck.error);
      if (server) {
        setResult(await api<Outcome>('enterprise/receipts/verify', { receipt }));
        setSource('Servidor · chave fixada pelo operador. Evento mínimo na auditoria; recibo não armazenado.');
      } else {
        const normalizedKey = normalizeHexPublicKey(key);
        if (!/^[a-f0-9]{64}$/.test(normalizedKey)) throw new Error('Informe a chave pública em 64 caracteres hex minúsculos.');
        const module = await loadEngine();
        setResult(JSON.parse(module.verify_receipt_json(receipt, normalizedKey)));
        setSource('Browser · chave fornecida por você. Recibo não enviado ao servidor.');
      }
    } catch (cause) {
      setResult(null);
      setError(formatUiError(cause, 'Falha ao verificar recibo Pix.'));
    } finally {
      setBusy(false);
    }
  }

  const formattedResult = useMemo(() => (result ? JSON.stringify(result, null, 2) : ''), [result]);

  function downloadResultJson() {
    if (!result || !formattedResult) return;
    const downloaded = triggerBlobDownload(
      `${formattedResult}\n`,
      'application/json',
      buildPixVerificationExportFilename(result),
    );
    if (!downloaded) {
      setError('Não foi possível exportar o resultado JSON da verificação Pix neste ambiente.');
      return;
    }
    setError('');
  }

  const outcome = result ? classifyPixOutcome(result) : null;

  return (
    <section className="panel pix-panel">
      <h2>
        {enterprise
          ? 'Verificação de recibo Pix · política do operador'
          : 'Assinatura do recibo · synthetic-poc'}
      </h2>
      <p>
        {enterprise
          ? 'A avaliação pelo operador valida liquidação Pix via gateway ao vivo com isolamento multi-tenant. A verificação local no navegador valida apenas a assinatura criptográfica (synthetic-poc); autorização KYA requer verificação externa.'
          : 'Liquidação, identidade das partes e autorização KYA não verificadas. Propósito e passaporte são declarações assinadas; seus hashes não validam os artefatos referenciados.'}
      </p>
      <label htmlFor="pix-receipt-file">Carregar recibo JSON (.json, máximo 32 KiB)</label>
      <input
        id="pix-receipt-file"
        type="file"
        accept="application/json,.json"
        disabled={busy}
        onChange={(event) => {
          const file = event.target.files?.[0];
          event.target.value = '';
          if (file) void loadReceiptFile(file);
        }}
      />
      {fileName ? <small>Arquivo carregado: {fileName}</small> : null}
      <label htmlFor="pix-receipt">Recibo JSON (máximo 32 KiB)</label>
      <textarea
        id="pix-receipt"
        rows={14}
        value={receipt}
        disabled={busy}
        onChange={(e) => {
          setReceipt(e.target.value);
          setFileName('');
          reset();
        }}
        spellCheck={false}
      />
      <label htmlFor="pix-key">Chave pública confiável para verificação local (hex minúsculo)</label>
      <input
        id="pix-key"
        value={key}
        disabled={busy}
        onChange={(e) => {
          setKey(e.target.value);
          reset();
        }}
        spellCheck={false}
      />
      <p>
        Obtenha a chave por canal independente. A chave pública da fixture permite que qualquer
        pessoa emita recibos de teste.
      </p>
      <div className="page-actions">
        <button
          type="button"
          className="button"
          disabled={busy || !receipt || !normalizeHexPublicKey(key)}
          onClick={() => void verify()}
        >Verificar localmente</button>
        {enterprise ? (
          <button
            type="button"
            className="button secondary"
            disabled={busy || !receipt}
            onClick={() => void verify(true)}
          >
            Avaliar com política do operador
          </button>
        ) : null}
        <button
          type="button"
          className="button secondary"
          disabled={busy || (!receipt && !key && !result && !error)}
          onClick={clearAll}
        >Limpar</button>
      </div>
      {busy ? <p role="status">Verificando…</p> : null}
      {error ? (
        <Notice error>
          {error.startsWith('Não verificável.') ? error : `Não verificável. ${error}`}
        </Notice>
      ) : null}
      {result && outcome ? (
        <>
          <Notice error={outcome.isError}>{outcome.message}</Notice>
          <p>{source}</p>
          <div className="page-actions">
            <CopyButton
              value={formattedResult}
              label="Copiar JSON"
              copiedLabel="JSON copiado"
              ariaLabel="Copiar resultado JSON da verificação Pix"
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
