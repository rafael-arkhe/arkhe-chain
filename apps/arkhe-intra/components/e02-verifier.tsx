'use client';
import { useMemo, useRef, useState } from 'react';
import { Cpu, FileJson, Play, ShieldAlert, ShieldCheck, WifiOff } from 'lucide-react';
import { createReactI18n } from '@arkhe/i18n-pt-br/react';
import { triggerBlobDownload } from '@arkhe/offline-web-policy/blob-download';
import e02Catalog from '@arkhe/i18n-pt-br/catalogs/e02';
import { api, formatUiError } from '@/lib/client';
import { validateE02UploadFile, verifyE02Browser } from '@/lib/e02-browser.mjs';
import type { E02VerifierWasm } from '@/lib/e02-browser.mjs';
import { formatE02ReportJson } from '@/lib/e02-report.mjs';
import { CopyButton } from './copy-button';
import { Digest, Notice } from './ui';

import type { E02Result as Result } from '@/lib/e02.mjs';
import { E02ResultDialog } from './e02-result-dialog';

const { t } = createReactI18n(e02Catalog);

type SlotKey = 'dataset' | 'ref' | 'anchor';
type Engine = 'browser-wasm' | 'server';

const ENGINES: Record<Engine, string> = {
  'browser-wasm': t('engine.browserWasm'),
  server: t('engine.server'),
};

let verifierPromise: Promise<E02VerifierWasm> | null = null;
function loadVerifier(): Promise<E02VerifierWasm> {
  verifierPromise ??= (async () => {
    const mod = await import(
      /* webpackIgnore: true */ /* turbopackIgnore: true */ '/verifier/arkhe_verify_wasm.js'
    );
    await mod.default();
    return mod;
  })();
  return verifierPromise.catch(cause => { verifierPromise = null; throw cause; });
}

const SLOTS: { key: SlotKey; label: string; hint: string }[] = [
  { key: 'dataset', label: t('slot.dataset.label'), hint: t('slot.dataset.hint') },
  { key: 'ref', label: t('slot.ref.label'), hint: t('slot.ref.hint') },
  { key: 'anchor', label: t('slot.anchor.label'), hint: t('slot.anchor.hint') },
];
const EMPTY: Record<SlotKey, string> = { dataset: '', ref: '', anchor: '' };

export function E02Verifier() {
  const returnFocus = useRef<HTMLElement | null>(null);
  const [texts, setTexts] = useState<Record<SlotKey, string>>(EMPTY);
  const [names, setNames] = useState<Record<SlotKey, string>>(EMPTY);
  const [result, setResult] = useState<Result | null>(null);
  const [engine, setEngine] = useState<Engine | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [isDemo, setIsDemo] = useState(false);
  const [expectedCount, setExpectedCount] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const ready = Boolean(texts.dataset && texts.ref && texts.anchor);
  const hasState = Boolean(
    texts.dataset || texts.ref || texts.anchor || expectedCount || isDemo || result || error,
  );
  const formattedReport = useMemo(
    () => formatE02ReportJson({ engine, isDemo, result }),
    [engine, isDemo, result],
  );

  function clearAll() {
    setTexts(EMPTY);
    setNames(EMPTY);
    setExpectedCount('');
    setIsDemo(false);
    setResult(null);
    setEngine(null);
    setDialogOpen(false);
    setError('');
  }

  function clearSlotOnError(key: SlotKey, message: string) {
    setIsDemo(Object.entries(names).some(([slot, name]) => slot !== key && name.endsWith('(demo)')));
    setTexts((current) => ({ ...current, [key]: '' }));
    setNames((current) => ({ ...current, [key]: '' }));
    setResult(null);
    setDialogOpen(false);
    setError(message);
  }

  async function load(key: SlotKey, file: File) {
    const validation = validateE02UploadFile(file);
    if (!validation.ok) {
      clearSlotOnError(
        key,
        validation.reason === 'empty' ? t('error.fileEmpty') : t('error.fileTooLarge'),
      );
      return;
    }
    let text: string;
    try {
      text = await file.text();
    } catch {
      clearSlotOnError(key, t('error.fileReadFailed'));
      return;
    }
    setIsDemo(Object.entries(names).some(([slot, name]) => slot !== key && name.endsWith('(demo)')));
    setTexts((current) => ({ ...current, [key]: text }));
    setNames((current) => ({ ...current, [key]: file.name }));
    setResult(null);
    setDialogOpen(false);
    setError('');
  }

  async function demo() {
    setBusy(true);
    setError('');
    try {
      const [dataset, ref, anchor] = await Promise.all(
        (['dataset', 'ref', 'anchor'] as const).map(async (name) => {
          const response = await fetch(`/e02/fixtures/${name}.json`, { cache: 'no-store' });
          if (!response.ok) throw new Error(t('error.demoLoadFailed'));
          return response.text();
        }),
      );
      setIsDemo(true);
      setTexts({ dataset, ref, anchor });
      setNames({ dataset: 'dataset.json (demo)', ref: 'ref.json (demo)', anchor: 'anchor.json (demo)' });
      setResult(null);
      setDialogOpen(false);
    } catch (cause) {
      setError(formatUiError(cause, t('error.demoLoadGeneric')));
    } finally {
      setBusy(false);
    }
  }

  async function verifyInBrowser() {
    returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setBusy(true);
    setError('');
    setResult(null);
    setDialogOpen(false);
    try {
      const wasm = await loadVerifier();
      setResult(
        verifyE02Browser(
          { refText: texts.ref, anchorText: texts.anchor, datasetText: texts.dataset, includeDetails: true, expectedLeafCount: expectedCount ? Number(expectedCount) : undefined },
          wasm,
        ),
      );
      setEngine('browser-wasm');
      setDialogOpen(true);
    } catch (cause) {
      const fallback = t('error.wasmLoadGeneric');
      const detail = formatUiError(cause, fallback);
      setError(detail === fallback ? fallback : t('error.wasmLoadDetail', { message: detail }));
    } finally {
      setBusy(false);
    }
  }

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setBusy(true);
    setError('');
    setResult(null);
    setDialogOpen(false);
    try {
      setResult(await api<Result>('e02/verify', { ...texts, expectedLeafCount: expectedCount ? Number(expectedCount) : undefined }));
      setEngine('server');
      setDialogOpen(true);
    } catch (cause) {
      setError(formatUiError(cause, t('error.verifyFailed')));
    } finally {
      setBusy(false);
    }
  }

  function download() {
    if (!result || !formattedReport) return;
    const downloaded = triggerBlobDownload(
      `${formattedReport}\n`,
      'application/json',
      'laudo-e02.json',
    );
    if (!downloaded) {
      setError('Não foi possível exportar o laudo E02 em JSON neste ambiente.');
      return;
    }
    setError('');
  }

  return (
    <div className="editor-layout e02-workspace">
      {result && dialogOpen ? <E02ResultDialog result={result} engine={engine ? ENGINES[engine] : ''}
        restoreFocus={returnFocus.current} isDemo={isDemo} download={download} exportError={error} close={() => setDialogOpen(false)} /> : null}
      <div>
        <form className="panel" onSubmit={submit}>
          <h2>
            <FileJson size={18} aria-hidden="true" /> {t('panel.title')}
          </h2>
          <p>{t('panel.description')}</p>
          <div className="verification-steps">
            {SLOTS.map((slot) => (
              <label key={slot.key}>
                {slot.label}
                <input
                  type="file"
                  accept="application/json,.json"
                  disabled={busy}
                  onChange={(event) => {
                    const file = event.target.files?.[0];
                    event.target.value = '';
                    if (file) void load(slot.key, file);
                  }}
                />
                <small>{names[slot.key] || slot.hint}</small>
              </label>
            ))}
          </div>
          <label>{t('panel.expectedCountLabel')}
            <input type="number" min="1" max="4096" step="1" value={expectedCount} disabled={busy}
              onChange={event => { setExpectedCount(event.target.value); setResult(null); setDialogOpen(false); }} />
            <small>{t('panel.expectedCountHint')}</small>
          </label>
          {isDemo ? <Notice>{t('panel.demoNotice')}</Notice> : null}
          {error ? <Notice error>{error}</Notice> : null}
          <div className="page-actions">
            <button className="button" type="button" onClick={verifyInBrowser} disabled={!ready || busy}>
              <Cpu size={16} aria-hidden="true" /> {busy ? t('actions.verifying') : t('actions.verifyBrowser')}
            </button>
            <button className="button secondary" type="submit" disabled={!ready || busy}>
              <Play size={16} aria-hidden="true" /> {t('actions.verifyServer')}
            </button>
            <button className="button secondary" type="button" onClick={demo} disabled={busy}>
              {t('actions.loadDemo')}
            </button>
            <button
              className="button secondary"
              type="button"
              onClick={clearAll}
              disabled={busy || !hasState}
            >
              {t('actions.clear')}
            </button>
          </div>
        </form>

        {result ? (
          <section className="panel" aria-live="polite">
            <button className="button secondary" type="button" onClick={event => { returnFocus.current = event.currentTarget; setDialogOpen(true); }}>
              {t('actions.openDialog')}
            </button>
            <p className="eyebrow">{t('result.eyebrow')}</p>
            <h2>
              {result.outcome === 'VERIFIED' ? (
                <ShieldCheck size={18} aria-hidden="true" />
              ) : (
                <ShieldAlert size={18} aria-hidden="true" />
              )}
              {result.outcome === 'VERIFIED' ? t('result.verified') : t('result.notVerifiable')}
            </h2>
            <p>
              <span className={`badge ${result.outcome === 'VERIFIED' ? 'pass' : 'fail'}`}>
                {result.outcome}
              </span>
              {result.reason ? <> · <code>{result.reason}</code></> : null}
            </p>
            {engine ? (
              <p>
                <small>{t('result.enginePrefix', { engine: ENGINES[engine] })}</small>
              </p>
            ) : null}
            <p>{result.statement}</p>
            <p>{result.observation_warning}</p>
            <dl>
              <div>
                <dt>{t('result.root')}</dt>
                <dd>{result.observed.root ? <Digest value={result.observed.root} /> : '–'}</dd>
              </div>
              <div>
                <dt>{t('result.leaves')}</dt>
                <dd>{result.observed.n ?? '–'}</dd>
              </div>
              <div>
                <dt>{t('result.anchor')}</dt>
                <dd>{result.observed.anchor_ref ? <Digest value={result.observed.anchor_ref} /> : '–'}</dd>
              </div>
              <div>
                <dt>{t('result.slotPayer')}</dt>
                <dd>
                  {result.observed.anchor_slot ?? '–'} ·{' '}
                  <span className="mono">
                    {result.observed.anchor_payer ? `${result.observed.anchor_payer.slice(0, 8)}…` : '–'}
                  </span>
                </dd>
              </div>
              <div>
                <dt>{t('result.datasetDigest')}</dt>
                <dd>{result.observed.dataset_digest ? <Digest value={result.observed.dataset_digest} /> : '–'}</dd>
              </div>
              <div>
                <dt>{t('result.provenance')}</dt>
                <dd>
                  {result.observed.signed
                    ? t('result.provenanceDeclared', { kid: result.observed.provenance_kid ?? '' })
                    : t('result.provenanceUndeclared')}
                </dd>
              </div>
            </dl>
            <details>
              <summary>{t('result.jsonSummary')}</summary>
              <pre className="mono break-all">{formattedReport}</pre>
            </details>
            <div className="page-actions">
              <CopyButton
                value={formattedReport}
                label={t('actions.copyReport')}
                copiedLabel={t('actions.copyReportCopied')}
                ariaLabel={t('actions.copyReportAriaLabel')}
                copiedAnnouncement={t('actions.copyReportCopiedAnnouncement')}
                failedAnnouncement={t('actions.copyReportFailedAnnouncement')}
              />
              <button className="button secondary" type="button" onClick={download}>
                {t('actions.downloadReport')}
              </button>
            </div>
          </section>
        ) : null}
      </div>

      <aside className="panel">
        <h2>
          <WifiOff size={18} aria-hidden="true" /> {t('aside.title')}
        </h2>
        <p>{t('aside.p1')}</p>
        <p>
          <strong>{t('aside.p2.strong')}</strong>
          {t('aside.p2.rest')}
        </p>
        <p>
          {t('aside.p3.prefix')}
          <strong>{t('aside.p3.strong')}</strong>
          {t('aside.p3.suffix')}
        </p>
        <p>{t('aside.p4')}</p>
        <pre className="mono break-all">
          node scripts/e02_verify.mjs --receipt ref.json --anchor anchor.json --dataset dataset.json
        </pre>
        <p>
          {t('aside.p5.prefix')}
          <code>NOT_VERIFIABLE</code>
          {t('aside.p5.suffix')}
        </p>
      </aside>
    </div>
  );
}
