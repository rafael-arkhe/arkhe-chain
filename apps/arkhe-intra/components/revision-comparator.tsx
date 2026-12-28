'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowLeftRight,
  Columns2,
  FileDiff,
  Rows3,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
} from 'lucide-react';
import type {
  Document,
  RevisionComparatorEntry,
  SnapshotVerificationStatus,
} from '@/lib/types';
import {
  canonicalDocumentBytes,
  computeRevisionDiff,
  formatUnifiedDiffText,
} from '@/lib/revision-diff.mjs';
import { Badge, CopyButton, Notice } from './ui';

type DiffLayout = 'unified' | 'split';

type Blake3WasmModule = {
  default: () => Promise<unknown>;
  blake3_hex: (bytes: Uint8Array) => string;
};

let blake3WasmPromise: Promise<Blake3WasmModule> | undefined;

function loadBlake3Wasm(): Promise<Blake3WasmModule> {
  return (blake3WasmPromise ??= (async () => {
    try {
      const mod = (await import(/* webpackIgnore: true */ /* turbopackIgnore: true */ '/verifier/arkhe_verify_wasm.js')) as Blake3WasmModule;
      await mod.default();
      return mod;
    } catch (err) {
      blake3WasmPromise = undefined;
      throw err;
    }
  })());
}

function buildRevisionEntries(document: Document): RevisionComparatorEntry[] {
  const history = Array.isArray(document.revisionHistory) ? document.revisionHistory : [];
  const archived: RevisionComparatorEntry[] = history.map(cycle => ({
    revision: cycle.revision,
    digest: cycle.digest,
    isCurrent: false,
    hasSnapshot: Boolean(
      cycle.snapshot
      && typeof cycle.snapshot.title === 'string'
      && typeof cycle.snapshot.department === 'string'
      && typeof cycle.snapshot.body === 'string',
    ),
    snapshot: cycle.snapshot ?? null,
    archivedAt: cycle.archivedAt,
    rejection: cycle.rejection,
    signaturesCount: Array.isArray(cycle.signatures) ? cycle.signatures.length : 0,
  }));

  const current: RevisionComparatorEntry = {
    revision: document.revision,
    digest: document.digest,
    isCurrent: true,
    hasSnapshot: true,
    snapshot: {
      title: document.title,
      department: document.department,
      body: document.body,
    },
    signaturesCount: Array.isArray(document.signatures) ? document.signatures.length : 0,
  };

  return [...archived, current].sort((a, b) => a.revision - b.revision);
}

function VerificationPill({
  label,
  entry,
  status,
}: {
  label: string;
  entry: RevisionComparatorEntry;
  status: SnapshotVerificationStatus;
}) {
  const verdict = status === 'verified' ? 'PASS' : status === 'mismatch' ? 'FAIL' : 'INCONCLUSIVE';
  const statusText =
    status === 'verified'
      ? 'BLAKE3 verificado'
      : status === 'mismatch'
        ? 'Divergência BLAKE3'
        : !entry.hasSnapshot
          ? 'Snapshot indisponível (legado)'
          : status === 'pending'
            ? 'Verificando BLAKE3…'
            : 'Verificação local indisponível';

  const Icon =
    status === 'verified'
      ? ShieldCheck
      : status === 'mismatch'
        ? ShieldAlert
        : ShieldQuestion;

  return (
    <div className="comparator-verify-item" role="status" aria-live="polite">
      <span className="comparator-verify-label">
        {label}: <strong>v{entry.revision}</strong>
      </span>
      <Badge verdict={verdict}>
        <Icon size={14} aria-hidden="true" />
        {statusText}
      </Badge>
      <CopyButton
        value={entry.digest}
        label={`${entry.digest.slice(0, 12)}…`}
        copiedLabel="Digest copiado"
        className="comparator-digest-copy mono"
        title={`Copiar digest BLAKE3 completo da revisão v${entry.revision}: ${entry.digest}`}
        ariaLabel={`Copiar digest BLAKE3 da revisão v${entry.revision} (${label})`}
        copiedAnnouncement={`Digest BLAKE3 da revisão v${entry.revision} copiado para a área de transferência.`}
        failedAnnouncement={`Não foi possível copiar o digest BLAKE3 da revisão v${entry.revision}.`}
      />
    </div>
  );
}

export function RevisionComparator({ document }: { document: Document }) {
  const entries = useMemo(() => buildRevisionEntries(document), [document]);
  const entriesByRevision = useMemo(() => {
    const map = new Map<number, RevisionComparatorEntry>();
    for (const entry of entries) {
      map.set(entry.revision, entry);
    }
    return map;
  }, [entries]);
  const defaultBase = entries.length >= 2 ? entries[entries.length - 2].revision : entries[0]?.revision ?? 1;
  const defaultTarget = entries[entries.length - 1]?.revision ?? document.revision;

  const [baseRevision, setBaseRevision] = useState<number>(defaultBase);
  const [targetRevision, setTargetRevision] = useState<number>(defaultTarget);
  const [layout, setLayout] = useState<DiffLayout>('unified');
  const [changedOnly, setChangedOnly] = useState<boolean>(false);
  const [verificationMap, setVerificationMap] = useState<Record<number, SnapshotVerificationStatus>>({});
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const effectiveBaseRev = entriesByRevision.has(baseRevision) ? baseRevision : defaultBase;
  const effectiveTargetRev = entriesByRevision.has(targetRevision) ? targetRevision : defaultTarget;

  const baseEntry = entriesByRevision.get(effectiveBaseRev) ?? entries[0];
  const targetEntry = entriesByRevision.get(effectiveTargetRev) ?? entries[entries.length - 1];

  useEffect(() => {
    let cancelled = false;
    const uniqueToVerify = new Map<number, RevisionComparatorEntry>();
    if (baseEntry) uniqueToVerify.set(baseEntry.revision, baseEntry);
    if (targetEntry) uniqueToVerify.set(targetEntry.revision, targetEntry);
    const toVerify = Array.from(uniqueToVerify.values());

    const initial: Record<number, SnapshotVerificationStatus> = {};
    for (const entry of toVerify) {
      initial[entry.revision] = entry.hasSnapshot ? 'pending' : 'unavailable';
    }
    setVerificationMap(prev => ({ ...prev, ...initial }));

    const verifiable = toVerify.filter(entry => entry.hasSnapshot && entry.snapshot);
    if (verifiable.length === 0) return () => { cancelled = true; };

    void loadBlake3Wasm()
      .then(wasm => {
        if (cancelled) return;
        const encoder = new TextEncoder();
        const updates: Record<number, SnapshotVerificationStatus> = {};
        for (const entry of verifiable) {
          if (!entry.snapshot) continue;
          const bytes = canonicalDocumentBytes(document.id, document.authorId, entry.revision, entry.snapshot);
          const computed = wasm.blake3_hex(encoder.encode(bytes));
          updates[entry.revision] = computed === entry.digest ? 'verified' : 'mismatch';
        }
        setVerificationMap(prev => ({ ...prev, ...updates }));
      })
      .catch(() => {
        if (cancelled) return;
        const fallback: Record<number, SnapshotVerificationStatus> = {};
        for (const entry of verifiable) {
          fallback[entry.revision] = 'unavailable';
        }
        setVerificationMap(prev => ({ ...prev, ...fallback }));
      });

    return () => {
      cancelled = true;
    };
  }, [document.id, document.authorId, baseEntry, targetEntry]);

  const diff = useMemo(() => {
    if (!baseEntry?.snapshot || !targetEntry?.snapshot) return null;
    return computeRevisionDiff(baseEntry.snapshot, targetEntry.snapshot, {
      contextLines: 3,
      changedOnly,
    });
  }, [baseEntry, targetEntry, changedOnly]);

  const unifiedDiffText = useMemo(
    () =>
      formatUnifiedDiffText(diff, {
        baseRev: baseEntry?.revision,
        targetRev: targetEntry?.revision,
        documentTitle: document.title,
      }),
    [diff, baseEntry?.revision, targetEntry?.revision, document.title],
  );

  if (entries.length < 2 || !baseEntry || !targetEntry) return null;

  function handleSwapRevisions() {
    setBaseRevision(effectiveTargetRev);
    setTargetRevision(effectiveBaseRev);
  }

  function handleLayoutKeyDown(event: React.KeyboardEvent<HTMLButtonElement>, index: number) {
    const tabs: DiffLayout[] = ['unified', 'split'];
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') nextIndex = (index + 1) % tabs.length;
    else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + tabs.length) % tabs.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = tabs.length - 1;
    if (nextIndex !== null) {
      event.preventDefault();
      setLayout(tabs[nextIndex]);
      tabRefs.current[nextIndex]?.focus();
    }
  }

  const baseStatus = verificationMap[baseEntry.revision] ?? (baseEntry.hasSnapshot ? 'pending' : 'unavailable');
  const targetStatus = verificationMap[targetEntry.revision] ?? (targetEntry.hasSnapshot ? 'pending' : 'unavailable');
  const changedMeta = diff ? diff.metadataDiffs.filter(item => item.changed) : [];

  return (
    <section
      id="comparador-revisoes"
      className="panel revision-comparator"
      aria-labelledby="comparator-heading"
    >
      <div className="comparator-header">
        <div className="comparator-title-group">
          <FileDiff size={20} aria-hidden="true" />
          <div>
            <h2 id="comparator-heading">Comparador de revisões</h2>
            <p className="comparator-subtitle">
              Compare texto e metadados entre ciclos arquivados com conferência local de digest BLAKE3.
            </p>
          </div>
        </div>

        <div className="comparator-controls">
          <label className="comparator-select-field" htmlFor="comparator-base-select">
            <span>Revisão base</span>
            <select
              id="comparator-base-select"
              value={effectiveBaseRev}
              onChange={event => setBaseRevision(Number(event.target.value))}
            >
              {entries.map(entry => (
                <option key={entry.revision} value={entry.revision}>
                  v{entry.revision} {entry.isCurrent ? '(atual)' : '(arquivada)'}
                  {!entry.hasSnapshot ? ' · sem snapshot' : ''}
                </option>
              ))}
            </select>
          </label>

          <button
            type="button"
            className="button secondary comparator-swap-btn"
            onClick={handleSwapRevisions}
            disabled={effectiveBaseRev === effectiveTargetRev}
            title={`Inverter revisões (v${effectiveTargetRev} como base e v${effectiveBaseRev} como alvo)`}
          >
            <ArrowLeftRight size={15} aria-hidden="true" />
            Inverter revisões
          </button>

          <label className="comparator-select-field" htmlFor="comparator-target-select">
            <span>Revisão alvo</span>
            <select
              id="comparator-target-select"
              value={effectiveTargetRev}
              onChange={event => setTargetRevision(Number(event.target.value))}
            >
              {entries.map(entry => (
                <option key={entry.revision} value={entry.revision}>
                  v{entry.revision} {entry.isCurrent ? '(atual)' : '(arquivada)'}
                  {!entry.hasSnapshot ? ' · sem snapshot' : ''}
                </option>
              ))}
            </select>
          </label>

          <div className="comparator-layout-tabs" role="tablist" aria-label="Modo de exibição das diferenças">
            <button
              ref={el => {
                tabRefs.current[0] = el;
              }}
              id="tab-diff-unified"
              type="button"
              role="tab"
              aria-selected={layout === 'unified'}
              aria-controls="panel-diff-view"
              tabIndex={layout === 'unified' ? 0 : -1}
              onClick={() => setLayout('unified')}
              onKeyDown={event => handleLayoutKeyDown(event, 0)}
            >
              <Rows3 size={15} aria-hidden="true" />
              Unificado
            </button>
            <button
              ref={el => {
                tabRefs.current[1] = el;
              }}
              id="tab-diff-split"
              type="button"
              role="tab"
              aria-selected={layout === 'split'}
              aria-controls="panel-diff-view"
              tabIndex={layout === 'split' ? 0 : -1}
              onClick={() => setLayout('split')}
              onKeyDown={event => handleLayoutKeyDown(event, 1)}
            >
              <Columns2 size={15} aria-hidden="true" />
              Lado a lado
            </button>
          </div>

          <label className="checkbox comparator-changed-only">
            <input
              type="checkbox"
              checked={changedOnly}
              onChange={event => setChangedOnly(event.target.checked)}
            />
            Somente alterações
          </label>

          <CopyButton
            value={unifiedDiffText}
            label="Copiar diff"
            copiedLabel="Diff copiado"
            className="button secondary comparator-copy-diff-btn"
            disabled={!unifiedDiffText}
            title={
              unifiedDiffText
                ? `Copiar diff unificado entre v${baseEntry.revision} e v${targetEntry.revision}`
                : 'Nenhuma alteração de corpo disponível para copiar'
            }
            ariaLabel={`Copiar diff unificado entre v${baseEntry.revision} e v${targetEntry.revision}`}
            copiedAnnouncement={`Diff unificado entre v${baseEntry.revision} e v${targetEntry.revision} copiado para a área de transferência.`}
            failedAnnouncement="Não foi possível copiar o diff unificado."
          />
        </div>
      </div>

      <div className="comparator-verify-bar" role="group" aria-label="Integridade BLAKE3 das revisões selecionadas">
        <VerificationPill label="Base" entry={baseEntry} status={baseStatus} />
        <VerificationPill label="Alvo" entry={targetEntry} status={targetStatus} />
        {diff ? (
          <div className="comparator-stats" aria-live="polite">
            <span className="diff-stat-add">+{diff.stats.added}</span>
            <span className="diff-stat-del">-{diff.stats.removed}</span>
            <span className="diff-stat-hunks">
              {diff.stats.totalHunks} {diff.stats.totalHunks === 1 ? 'trecho' : 'trechos'}
            </span>
          </div>
        ) : null}
      </div>

      {baseStatus === 'mismatch' || targetStatus === 'mismatch' ? (
        <Notice error>
          Divergência criptográfica detectada: o texto exibido não corresponde ao digest BLAKE3 assinado para uma das
          revisões selecionadas.
        </Notice>
      ) : null}

      {!diff ? (
        <Notice>
          Uma das revisões selecionadas pertence a um ciclo legado sem snapshot de conteúdo arquivado. Apenas os
          metadados e assinaturas estão disponíveis para essa revisão.
        </Notice>
      ) : (
        <div
          id="panel-diff-view"
          role="tabpanel"
          aria-labelledby={layout === 'unified' ? 'tab-diff-unified' : 'tab-diff-split'}
        >
          {diff.truncatedToParagraph ? (
            <Notice>
              Documento extenso: comparação por parágrafos ativada automaticamente para preservar desempenho.
            </Notice>
          ) : null}

          {changedMeta.length > 0 ? (
            <div className="comparator-meta-diffs" role="group" aria-label="Alterações de metadados">
              <h3>Metadados alterados</h3>
              <ul>
                {changedMeta.map(item => (
                  <li key={item.field} className="comparator-meta-row">
                    <strong>{item.label}</strong>
                    <div className="diff-line diff-removed">
                      <span className="diff-marker" aria-hidden="true">-</span>
                      <span>
                        <span className="sr-only">Removido: </span>
                        {item.before}
                      </span>
                    </div>
                    <div className="diff-line diff-added">
                      <span className="diff-marker" aria-hidden="true">+</span>
                      <span>
                        <span className="sr-only">Adicionado: </span>
                        {item.after}
                      </span>
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {diff.identical ? (
            <p className="comparator-empty">
              Nenhuma alteração de conteúdo ou metadados entre v{baseEntry.revision} e v{targetEntry.revision}.
            </p>
          ) : layout === 'unified' ? (
            <div className="comparator-unified" role="region" aria-label="Diferenças em modo unificado">
              {diff.hunks.length === 0 ? (
                <p className="comparator-empty">O corpo do documento permaneceu idêntico entre estas revisões.</p>
              ) : (
                diff.hunks.map((hunk, hunkIdx) => (
                  <div className="comparator-hunk" key={`${hunk.baseStart}-${hunk.targetStart}-${hunkIdx}`}>
                    <div className="comparator-hunk-header mono">
                      @@ -{hunk.baseStart},{hunk.baseCount} +{hunk.targetStart},{hunk.targetCount} @@
                    </div>
                    <table className="comparator-table">
                      <caption className="sr-only">
                        Trecho {hunkIdx + 1} das diferenças entre v{baseEntry.revision} e v{targetEntry.revision}
                      </caption>
                      <thead>
                        <tr>
                          <th scope="col">Linha base</th>
                          <th scope="col">Linha alvo</th>
                          <th scope="col">Alteração</th>
                          <th scope="col">Conteúdo</th>
                        </tr>
                      </thead>
                      <tbody>
                        {hunk.lines.map((line, lineIdx) => (
                          <tr
                            key={`${hunkIdx}-${lineIdx}`}
                            className={
                              line.type === 'added'
                                ? 'diff-added'
                                : line.type === 'removed'
                                  ? 'diff-removed'
                                  : 'diff-context'
                            }
                          >
                            <td className="diff-lineno mono">{line.baseLine ?? ''}</td>
                            <td className="diff-lineno mono">{line.targetLine ?? ''}</td>
                            <td className="diff-marker mono">
                              {line.type === 'added' ? '+' : line.type === 'removed' ? '-' : ' '}
                            </td>
                            <td className="diff-code">{line.text || '\u00a0'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ))
              )}
            </div>
          ) : (
            <div className="comparator-split" role="region" aria-label="Diferenças em modo lado a lado">
              {diff.sideBySideRows.length === 0 ? (
                <p className="comparator-empty">O corpo do documento permaneceu idêntico entre estas revisões.</p>
              ) : (
                <table className="comparator-table comparator-split-table">
                  <caption className="sr-only">
                    Comparação lado a lado entre v{baseEntry.revision} e v{targetEntry.revision}
                  </caption>
                  <thead>
                    <tr>
                      <th scope="colgroup" colSpan={3}>Revisão base (v{baseEntry.revision})</th>
                      <th scope="colgroup" colSpan={3}>Revisão alvo (v{targetEntry.revision})</th>
                    </tr>
                  </thead>
                  <tbody>
                    {diff.sideBySideRows.map((row, rowIdx) => (
                      <tr key={rowIdx}>
                        <td
                          className={`diff-lineno mono ${row.left?.type === 'removed' ? 'diff-removed' : row.left ? 'diff-context' : 'diff-empty'}`}
                        >
                          {row.left?.baseLine ?? ''}
                        </td>
                        <td
                          className={`diff-marker mono ${row.left?.type === 'removed' ? 'diff-removed' : row.left ? 'diff-context' : 'diff-empty'}`}
                        >
                          {row.left?.type === 'removed' ? '-' : row.left ? ' ' : ''}
                        </td>
                        <td
                          className={`diff-code ${row.left?.type === 'removed' ? 'diff-removed' : row.left ? 'diff-context' : 'diff-empty'}`}
                        >
                          {row.left ? row.left.text || '\u00a0' : ''}
                        </td>
                        <td
                          className={`diff-lineno mono ${row.right?.type === 'added' ? 'diff-added' : row.right ? 'diff-context' : 'diff-empty'}`}
                        >
                          {row.right?.targetLine ?? ''}
                        </td>
                        <td
                          className={`diff-marker mono ${row.right?.type === 'added' ? 'diff-added' : row.right ? 'diff-context' : 'diff-empty'}`}
                        >
                          {row.right?.type === 'added' ? '+' : row.right ? ' ' : ''}
                        </td>
                        <td
                          className={`diff-code ${row.right?.type === 'added' ? 'diff-added' : row.right ? 'diff-context' : 'diff-empty'}`}
                        >
                          {row.right ? row.right.text || '\u00a0' : ''}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
