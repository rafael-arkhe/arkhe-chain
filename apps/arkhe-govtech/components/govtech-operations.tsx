'use client';
import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { ArrowUpRight, FileCheck2, Fingerprint, Check, Copy, X, Download, Clock3, ShieldCheck, LockKeyhole, ClipboardList, Search } from 'lucide-react';
import { govDate, govNames, money, type GovState, type GovPilot, type GovCase } from '@intra/lib/govtech-types';
import { pilotCriteria } from '@intra/lib/govtech-gates.mjs';
import { formatUiError } from '@intra/lib/client';
import { useClipboardCopy } from '@intra/lib/use-clipboard-copy';
import { DEFAULT_GOVTECH_FILTER_ALL, filterGovExecutionReceipts, formatGovExecutionCsv, GOV_QUEUE_STAGES, groupGovQueueCases, summarizeGovMetrics, triggerGovBlobDownload } from '@/lib/govtech-tabs';

export function GovCopyCode({ label, value }: { label?: string; value: string }) {
  const { status, copy } = useClipboardCopy({
    resetDelayMs: 2000,
    copiedAnnouncement: `${label || 'Valor'} copiado`,
    errorAnnouncement: `Falha ao copiar ${label || 'valor'}`,
  });

  const handleCopy = () => {
    void copy(value);
  };

  return (
    <div className="gov-field">
      {label ? <span>{label}</span> : null}
      <div className="gov-code-row">
        <code>{value}</code>
        <button
          type="button"
          className="gov-copy-btn"
          aria-label={
            status === 'error'
              ? `Falha ao copiar ${label || 'valor'}`
              : status === 'copied'
                ? `${label || 'Valor'} copiado`
                : `Copiar ${label || 'valor'}`
          }
          onClick={handleCopy}
        >
          {status === 'copied' ? <Check size={14} /> : status === 'error' ? <X size={14} /> : <Copy size={14} />}
          <span aria-live="polite">{status === 'copied' ? 'Copiado' : status === 'error' ? 'Falha ao copiar' : 'Copiar'}</span>
        </button>
      </div>
    </div>
  );
}

export function GovDialog({ title, children, close, busy = false, icon, className = 'gov-dialog-wide', closeLabel = 'Fechar modal' }: { title: string; children: ReactNode; close: () => void; busy?: boolean; icon?: ReactNode; className?: string; closeLabel?: string }) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const handleClose = () => { if (!busy) close(); };
  useEffect(() => {
    const dialog = ref.current;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (dialog && !dialog.open) dialog.showModal();
    return () => {
      if (dialog?.open) dialog.close();
      if (previousFocus && previousFocus.isConnected && !previousFocus.hasAttribute('disabled')) {
        previousFocus.focus();
        if (document.activeElement === previousFocus) return;
      }
      const fallback = document.querySelector<HTMLElement>('.gov-message[role="alert"], .gov-message[role="status"], .gov-message, main h1, .gov-app h1, #conteudo, h1');
      if (fallback) {
        if (!fallback.hasAttribute('tabindex')) fallback.setAttribute('tabindex', '-1');
        fallback.focus();
      }
    };
  }, []);
  return <dialog ref={ref} className={['gov-modal', className].filter(Boolean).join(' ')} aria-labelledby={titleId} onCancel={e => { e.preventDefault(); handleClose(); }} onClick={e => { if (e.target === e.currentTarget) handleClose(); }}><button type="button" className="gov-icon gov-modal-close" disabled={busy} aria-label={closeLabel} onClick={handleClose}><X size={18} /></button>{icon ?? <Fingerprint size={28} />}<h2 id={titleId}>{title}</h2>{children}</dialog>;
}

export function GovConfirm({ title, description, busy, error, close, confirm }: { title: string; description: string; busy: boolean; error?: string; close: () => void; confirm: () => void }) {
  return <GovDialog title={title} busy={busy} close={() => { if (!busy) close(); }}><p>{description}</p>{error && <p className="gov-message error" role="alert">{error}</p>}<div className="gov-note">A operação registra um evento na trilha de auditoria. Somente o simulador local está habilitado.</div><div className="gov-form-actions"><button type="button" className="gov-secondary" disabled={busy} onClick={close}>Voltar</button><button type="button" className="gov-primary" disabled={busy} onClick={confirm}><Check size={16} />{busy ? 'Processando…' : 'Confirmar operação'}</button></div></GovDialog>;
}

export function GovQueue({ data, open, onLoadMore, loadingMore = false, busy = false, query = '', agency = DEFAULT_GOVTECH_FILTER_ALL, onQueryChange, onAgencyChange, onClearFilters }: { data: GovState; open: (id: string) => void; onLoadMore?: () => void | Promise<void>; loadingMore?: boolean; busy?: boolean; query?: string; agency?: string; onQueryChange?: (nextQuery: string) => void; onAgencyChange?: (nextAgency: string) => void; onClearFilters?: () => void }) {
  const canReview = ['owner', 'reviewer'].includes(data.user.role);
  const { agenciesById, casesByStage, filteredCount, queueTotalCount, hasActiveFilters } = groupGovQueueCases(data.cases, data.agencies, { query, agency });
  const clearQueueFilters = () => {
    if (onClearFilters) {
      onClearFilters();
      return;
    }
    onQueryChange?.('');
    onAgencyChange?.(DEFAULT_GOVTECH_FILTER_ALL);
  };
  return <><div className="gov-pagehead"><div><p className="gov-eyebrow">SUPERVISÃO HUMANA</p><h1>Autoridade com <em>responsabilidade.</em></h1><p>Uma fila de trabalho por etapa, com separação de funções e política rastreável.</p></div><span className="gov-badge">Revisão independente</span></div>{!canReview && <div className="gov-note">Você acompanha suas propostas. Aprovações exigem outra pessoa com papel de revisão ou governança.</div>}<div className="gov-filters"><label><Search size={16} aria-hidden="true" /><input aria-label="Buscar aprovações" placeholder="Buscar título, referência ou órgão…" value={query} onChange={e => onQueryChange?.(e.target.value)} /></label><select aria-label="Filtrar órgão na fila" value={agency} onChange={e => onAgencyChange?.(e.target.value)}><option value={DEFAULT_GOVTECH_FILTER_ALL}>Todos os órgãos</option>{data.agencies.map(a => <option key={a.id} value={a.id}>{a.short}</option>)}</select>{hasActiveFilters && <button type="button" className="gov-secondary" onClick={clearQueueFilters}><X size={14} aria-hidden="true" />Limpar</button>}<span role="status" aria-live="polite" aria-atomic="true">{hasActiveFilters ? `${filteredCount} de ${queueTotalCount} processos na fila` : filteredCount === 1 ? '1 processo na fila' : `${filteredCount} processos na fila`}</span></div>{hasActiveFilters && filteredCount === 0 ? <section className="gov-panel"><div className="gov-empty"><FileCheck2 size={30} /><h2>Nenhum processo corresponde aos filtros aplicados</h2><p>Ajuste a busca ou o órgão selecionado para visualizar a fila de aprovações.</p><button type="button" className="gov-secondary" onClick={clearQueueFilters}><X size={14} aria-hidden="true" />Limpar filtros</button></div></section> : <div className="gov-kanban">{GOV_QUEUE_STAGES.map(stage => { const stageCases = casesByStage.get(stage) ?? []; return <section className="gov-panel" key={stage}><div className="gov-panel-head"><h2>{govNames[stage]}</h2><span className={`gov-badge ${stage}`}>{stageCases.length}</span></div><div className="gov-kanban-cards">{stageCases.map(c => <button key={c.id} type="button" className="gov-case-card" onClick={() => open(c.id)}><span>{c.reference}<ArrowUpRight size={15} /></span><strong>{c.title}</strong><small>{agenciesById.get(c.agency)?.short ?? c.agency} · {money(c.items.reduce((n, i) => n + i.amount, 0))}</small><div><Clock3 size={13} />{govDate(c.createdAt)}</div><p>{stage === 'revalidation_required' ? 'Autorização invalidada por política · solicite nova revisão' : stage === 'review' ? (c.authorId === data.user.id ? 'Sua proposta · outra pessoa precisa revisar' : 'Disponível para revisão independente') : stage === 'authorized' ? 'Pronta para simulação sob política vigente' : 'Motivo de rejeição registrado'}</p></button>)}{stageCases.length === 0 && <div className="gov-empty"><FileCheck2 size={24} /><p>Nenhum processo nesta etapa.</p></div>}</div></section>; })}</div>}{data.nextCursor !== null && onLoadMore && <div className="gov-panel-foot"><span>Exibindo {data.cases.length} de {data.caseCount} processos visíveis.</span><button type="button" className="gov-secondary" disabled={loadingMore || busy} onClick={() => void onLoadMore()}>{loadingMore ? 'Carregando mais processos…' : 'Carregar mais processos'}</button></div>}<div className="gov-note"><LockKeyhole size={17} /> O proponente não aprova a própria proposta. Alterações de política exigem nova revisão antes do despacho.</div></>;
}

export function GovExecution({ data, open, onInspectReceipt, resolvingCaseId = null, inspectError = '', busy = false, query = '', onQueryChange, onClearFilters, onExportSuccess, onExportError }: { data: GovState; open: (id: string) => void; onInspectReceipt: (caseId: string) => void | Promise<void>; resolvingCaseId?: string | null; inspectError?: string; busy?: boolean; query?: string; onQueryChange?: (nextQuery: string) => void; onClearFilters?: () => void; onExportSuccess?: (message: string) => void; onExportError?: (message: string) => void }) {
  const receipts = data.journal;
  const metrics = summarizeGovMetrics(data.cases, receipts);
  const casesById = new Map<string, GovCase>(data.cases.map(c => [c.id, c]));
  const filteredReceipts = filterGovExecutionReceipts(receipts, query, casesById);
  const hasExecutionFilter = query.trim().length > 0;
  const clearExecutionFilters = () => {
    if (onClearFilters) {
      onClearFilters();
      return;
    }
    onQueryChange?.('');
  };
  function exportExecutionCsv() {
    if (filteredReceipts.length === 0) return;
    const csv = formatGovExecutionCsv(filteredReceipts, casesById);
    const downloaded = triggerGovBlobDownload(new Blob([csv], { type: 'text/csv;charset=utf-8' }), 'arkhe-govtech-execucoes.csv');
    if (!downloaded) {
      onExportError?.('Não foi possível exportar os recibos de execução em CSV neste ambiente.');
      return;
    }
    onExportSuccess?.(`${filteredReceipts.length} recibos exportados em CSV.`);
  }
  return <><div className="gov-pagehead"><div><p className="gov-eyebrow">COCKPIT DE EXECUÇÃO</p><h1>Efeito com <em>recibo.</em></h1><p>Operações concluídas, valores declarados e compromissos do journal local.</p></div><span className="gov-badge review">Simulador · sem efeito externo</span></div>{inspectError && <div className="gov-message error" role="alert" aria-live="assertive" aria-atomic="true">{inspectError}</div>}<div className="gov-metrics"><div className="gov-metric"><span>Operações concluídas<Fingerprint size={18} /></span><strong>{receipts.length}</strong><small>um recibo por processo</small></div><div className="gov-metric"><span>Volume sintético<ClipboardList size={18} /></span><strong className="gov-metric-currency">{money(metrics.receiptTotal)}</strong><small>não representa despesa pública</small></div><div className="gov-metric"><span>Prontas para simular<FileCheck2 size={18} /></span><strong>{metrics.authorized}</strong><small>{metrics.revalidationRequired ? `${metrics.revalidationRequired} aguardando revalidação` : 'política revalidada no despacho'}</small></div><div className="gov-metric"><span>Efeitos externos<ShieldCheck size={18} /></span><strong>{metrics.externalEffect}</strong><small>conectores oficiais não habilitados</small></div></div><div className="gov-filters"><label><Search size={16} /><input aria-label="Buscar execuções" placeholder="Buscar operação, processo, destino ou data…" value={query} onChange={e => onQueryChange?.(e.target.value)} /></label>{hasExecutionFilter && <button type="button" className="gov-secondary" onClick={clearExecutionFilters}><X size={14} aria-hidden="true" />Limpar</button>}<button type="button" className="gov-secondary" disabled={filteredReceipts.length === 0} onClick={exportExecutionCsv}><Download size={15} />Exportar CSV</button><span>{filteredReceipts.length} de {receipts.length} recibos</span></div><section className="gov-panel"><div className="gov-panel-head"><h2>Recibos e conciliação local</h2><span>OperationId único</span></div>{filteredReceipts.map(r => <div className="gov-execution-row" key={r.operationId}><span className="gov-connector-icon"><Check size={20} /></span><div><strong>{casesById.get(r.caseId)?.title || `Processo ${r.caseId.slice(0, 8)}`}</strong><small>{r.target} · {govDate(r.at)}</small><GovCopyCode label="OperationId" value={r.operationId} /></div><b>{money(r.total)}</b><button type="button" className="gov-secondary" disabled={Boolean(resolvingCaseId) || busy} aria-busy={resolvingCaseId === r.caseId || undefined} onClick={() => void onInspectReceipt(r.caseId)}>{resolvingCaseId === r.caseId ? 'Carregando recibo…' : 'Inspecionar recibo'}</button><button type="button" className="gov-icon" aria-label="Abrir processo executado" onClick={() => open(r.caseId)}><ArrowUpRight size={16} /></button></div>)}{!receipts.length && <div className="gov-empty"><Fingerprint size={30} /><h3>O journal aguarda a primeira operação</h3><p>Revise e autorize uma proposta antes da execução local.</p></div>}{receipts.length > 0 && !filteredReceipts.length && <div className="gov-empty"><Fingerprint size={30} /><h3>Nenhum recibo corresponde aos filtros aplicados</h3><p>Ajuste ou limpe a busca para visualizar os recibos do journal local.</p>{hasExecutionFilter && <button type="button" className="gov-secondary" onClick={clearExecutionFilters}><X size={14} aria-hidden="true" />Limpar filtros</button>}</div>}</section><div className="gov-note">A atomicidade é local ao SQLite: efeito simulado, journal e evidência compartilham uma transação. Destinos remotos exigirão protocolo de deduplicação e reconciliação de resultado incerto.</div></>;
}

const controls = Object.fromEntries(pilotCriteria.map(item => [item.id, item]));

export function GovPilotScreen({ data, busy, save }: { data: GovState; busy: boolean; save: (p: GovPilot) => Promise<void> }) {
  const [editing, setEditing] = useState(false), [draft, setDraft] = useState<GovPilot | null>(data.pilot), [localError, setLocalError] = useState('');
  const plan = data.pilot; if (!plan) return <div className="gov-empty"><LockKeyhole /><h2>Plano reservado à revisão e governança</h2></div>;
  const complete = plan.controls.filter(c => c.state === 'documented').length;
  function report() { const text = `# Plano de piloto Arkhe GovTech\n\nRevisão ${plan!.revision}\nResponsável: ${plan!.owner || 'A definir'}\nData-alvo: ${plan!.targetDate || 'A definir'}\n\n${plan!.controls.map(c => `## ${controls[c.id].title}\nEstado declarado: ${c.state}\nLimite desta instalação: ${controls[c.id].bound}\nReferência da equipe: ${c.evidence || 'Nenhuma.'}\n`).join('\n')}\n## Observações\n${plan!.notes}\n\nPlanejamento declarado; não certifica prontidão de produção.\n`; const downloaded = triggerGovBlobDownload(new Blob([text], { type: 'text/markdown;charset=utf-8' }), 'arkhe-govtech-plano-piloto.md'); if (!downloaded) { setLocalError('Não foi possível exportar o plano de piloto em Markdown neste ambiente.'); return; } setLocalError(''); }
  return <><div className="gov-pagehead"><div><p className="gov-eyebrow">DO LABORATÓRIO AO PILOTO</p><h1>Prontidão com <em>critérios.</em></h1><p>Planejamento persistente para um processo público delimitado. Estados declarados pela equipe.</p></div><div className="gov-inline-actions"><button className="gov-secondary" onClick={report}><Download size={16} />Exportar plano</button><button className="gov-primary" disabled={data.user.role !== 'owner'} onClick={() => { setDraft(structuredClone(plan)); setLocalError(''); setEditing(true); }}>Editar plano <ArrowUpRight size={16} /></button></div></div>{!editing && localError && <p role="alert" className="gov-message error">{localError}</p>}<section className="gov-panel gov-pad"><div className="gov-pilot-summary"><div><p className="gov-eyebrow">CONTROLES COM REFERÊNCIA DOCUMENTADA</p><h2>{complete} de 5</h2><p className="gov-muted">A marcação não substitui qualificação independente.</p></div><dl><dt>Responsável</dt><dd>{plan.owner || 'A definir'}</dd><dt>Data-alvo</dt><dd>{plan.targetDate || 'A definir'}</dd><dt>Versão</dt><dd>{plan.revision}</dd></dl></div><div className="gov-progress" role="progressbar" aria-valuenow={complete} aria-valuemin={0} aria-valuemax={5} aria-label={`${complete} de 5 controles documentados`}><span style={{ width: `${complete / 5 * 100}%` }} /></div></section><div className="gov-pilot-controls">{plan.controls.map((c, i) => <section className="gov-panel gov-pad" key={c.id}><div className="gov-connector-top"><span className="gov-eyebrow">CRITÉRIO {String(i + 1).padStart(2, '0')}</span><span className={`gov-badge ${c.state === 'documented' ? 'authorized' : c.state === 'progress' ? 'review' : ''}`}>{c.state === 'documented' ? 'Documentado' : c.state === 'progress' ? 'Em preparação' : 'Pendente'}</span></div><h2>{controls[c.id].title}</h2><p className="gov-muted">{controls[c.id].detail}</p><div className="gov-note"><strong>Limite desta instalação. </strong>{controls[c.id].bound}</div>{c.evidence ? <div className="gov-note">Referência da equipe: {c.evidence}</div> : null}</section>)}</div>{plan.notes && <section className="gov-panel gov-pad"><h2>Observações do plano</h2><p className="gov-body-text">{plan.notes}</p></section>}{editing && draft && <GovDialog title="Editar plano de piloto" busy={busy} close={() => { if (!busy) setEditing(false); }}><form onSubmit={async e => { e.preventDefault(); setLocalError(''); if (draft.controls.some(c => c.state === 'documented' && c.evidence.trim().length < 15)) { setLocalError('Cada controle documentado exige uma referência de pelo menos 15 caracteres.'); return; } try { await save(draft); setEditing(false); } catch (err) { setLocalError(formatUiError(err, 'Falha ao salvar.')); } }}><div className="gov-form-grid"><label className="gov-field">Responsável pelo plano<input value={draft.owner} maxLength={160} disabled={busy} onChange={e => setDraft({ ...draft, owner: e.target.value })} /></label><label className="gov-field">Data-alvo<input type="date" value={draft.targetDate} disabled={busy} onChange={e => setDraft({ ...draft, targetDate: e.target.value })} /></label></div>{draft.controls.map(c => <div className="gov-pilot-edit" key={c.id}><h3>{controls[c.id].title}</h3><label className="gov-field">Estado declarado<select value={c.state} disabled={busy} onChange={e => setDraft({ ...draft, controls: draft.controls.map(v => v.id === c.id ? { ...v, state: e.target.value } : v) })}><option value="pending">Pendente</option><option value="progress">Em preparação</option><option value="documented">Documentado</option></select></label><label className="gov-field">Referência da evidência<textarea value={c.evidence} maxLength={1500} disabled={busy} onChange={e => setDraft({ ...draft, controls: draft.controls.map(v => v.id === c.id ? { ...v, evidence: e.target.value } : v) })} /></label></div>)}<label className="gov-field">Observações<textarea value={draft.notes} maxLength={4000} disabled={busy} onChange={e => setDraft({ ...draft, notes: e.target.value })} /></label>{localError && <p role="alert" className="gov-message error">{localError}</p>}<div className="gov-form-actions"><button type="button" disabled={busy} className="gov-secondary" onClick={() => setEditing(false)}>Cancelar</button><button className="gov-primary" disabled={busy}>{busy ? 'Salvando…' : 'Salvar plano versionado'} <Check size={16} /></button></div></form></GovDialog>}</>;
}

export function GovInspect({ c, data, close }: { c: GovCase; data: GovState; close: () => void }) {
  const events = data.events.filter(e => e.event.caseId === c.id).slice().reverse();
  return <GovDialog title="Dossiê da operação" close={close}><p>{c.reference} · {govNames[c.status]}</p><GovCopyCode label="Digest da proposta" value={c.digest} />{c.proof && <><GovCopyCode label="Política vinculada" value={c.proof.policyDigest} /><div className="gov-proof"><ShieldCheck size={20} /><div><strong>{money(c.proof.total)} ≤ {money(c.proof.limit)}</strong><p>{c.proof.prefixTotals.length - 1} passos aritméticos; revisão humana {c.review ? 'registrada' : 'pendente'}.</p></div></div></>}{c.receipt && <GovCopyCode label="OperationId" value={c.receipt.operationId} />}<h3>Linha do tempo</h3><div className="gov-timeline">{events.map(e => <div key={e.seq}><span /><div><strong>{({ created: 'Proposta criada', submit: 'Enviada para revisão', approve: 'Aprovação assinada', execute: 'Execução local', reject: 'Rejeição motivada', 'authorization-invalidated': 'Autorização invalidada por política', resubmit: 'Nova revisão' } as Record<string, string>)[e.event.action] || e.event.action}</strong><small>{govDate(e.event.at)} · {e.event.actor}</small><GovCopyCode label="Hash do evento" value={e.hash} /></div></div>)}{!events.length && <p>Eventos detalhados disponíveis para revisão e governança.</p>}</div><div className="gov-note">Dossiê local. Insumos e poderes jurídicos não foram certificados. O histórico exibido contém até os 100 eventos mais recentes da instalação.</div><button type="button" className="gov-secondary" onClick={close}>Fechar dossiê</button></GovDialog>;
}
