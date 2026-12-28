'use client';
import { useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { triggerBlobDownload } from '@arkhe/offline-web-policy/blob-download';
import { ArrowUpRight, Plus, ShieldCheck, Landmark, Layers3, Fingerprint, CircleCheck, CirclePause, Search, Download, ArrowLeft, FileCheck2, AlertTriangle, Plug, Scale, X, Check, Play, LockKeyhole, Upload, Copy } from 'lucide-react';
import { api, formatUiError, signLocally } from '@intra/lib/client';
import { useClipboardCopy } from '@intra/lib/use-clipboard-copy';
import { govNames as names, money, govDate as date, type GovCase as Case, type GovState as State } from '@intra/lib/govtech-types';
import { GovNewCase, GovPolicy, GovReview } from './govtech-forms';
import { GovQueue, GovExecution, GovPilotScreen, GovInspect, GovConfirm, GovCopyCode } from './govtech-operations';
import { verifyGovBundle } from '@intra/public/govtech/verify.mjs';
import { buildGovTechQueryUrl, canClearGovVerifyState, clearGovCaseDraft, createEmptyGovVerifyState, DEFAULT_GOVTECH_FILTER_ALL, DEFAULT_GOVTECH_TAB, filterGovEvidenceEvents, formatGovCasesCsv, formatGovEvidenceCsv, formatGovVerifySummary, GOV_EVIDENCE_ACTION_LABELS, hasGovCaseDraftContent, parseGovTechQueryState, readGovCaseDraft, readGovVerifyBundle, resolveGovTechSelectedCaseState, summarizeGovMetrics, type GovTechQueryState, type GovTechStatusFilter, type GovTechTab } from '@/lib/govtech-tabs';

const tabs = [['overview', 'Visão geral', Landmark], ['cases', 'Processos', Layers3], ['queue', 'Aprovações', FileCheck2], ['execution', 'Execuções', Play], ['policies', 'Políticas & alçadas', Scale], ['evidence', 'Evidências', Fingerprint], ['connectors', 'Conectividade', Plug], ['pilot', 'Plano do piloto', Landmark], ['verify', 'Verificar pacote', ShieldCheck]] as const;
const groups = [['Operação', ['overview', 'cases', 'queue', 'execution']], ['Governança', ['policies', 'evidence']], ['Qualificação', ['connectors', 'pilot', 'verify']]] as const;
type GovKind = State['kinds'][number];

export function GovtechApp({ initialTab = DEFAULT_GOVTECH_TAB }: { initialTab?: GovTechTab }) {
  const router = useRouter(), searchParams = useSearchParams();
  const queryState: GovTechQueryState = searchParams
    ? parseGovTechQueryState(searchParams)
    : { tab: initialTab, caseId: null, q: '', agency: DEFAULT_GOVTECH_FILTER_ALL, status: DEFAULT_GOVTECH_FILTER_ALL, evQ: '', evAction: DEFAULT_GOVTECH_FILTER_ALL, execQ: '', queueQ: '', queueAgency: DEFAULT_GOVTECH_FILTER_ALL };
  const tab: GovTechTab = queryState.tab, selected = queryState.caseId, filter = queryState.q, agency = queryState.agency, status = queryState.status, evidenceQuery = queryState.evQ, evidenceAction = queryState.evAction, executionQuery = queryState.execQ, queueQuery = queryState.queueQ, queueAgency = queryState.queueAgency;
  const q = useQuery<State>({ queryKey: ['govtech'], queryFn: () => api('govtech'), refetchInterval: 15000 }), qc = useQueryClient();
  const [creating, setCreating] = useState(false), [draftDirty, setDraftDirty] = useState(false), [error, setError] = useState(''), [success, setSuccess] = useState(''), [busy, setBusy] = useState(false), [checkpoint, setCheckpoint] = useState(''), [bundle, setBundle] = useState<unknown>(null), [verification, setVerification] = useState(''), [reviewing, setReviewing] = useState(false), [missingCaseNotice, setMissingCaseNotice] = useState('');
  const { status: linkCopyStatus, announcement: linkStatus, copy: copyLinkText, reset: resetLinkCopy, liveRegionProps: linkLiveRegionProps } = useClipboardCopy({
    copiedAnnouncement: 'Link do processo copiado.',
    errorAnnouncement: 'Não foi possível copiar o link do processo.',
  });
  const { status: verifyCopyStatus, announcement: verifyCopyAnnouncement, copy: copyVerifyText, reset: resetVerifyCopy, liveRegionProps: verifyCopyLiveRegionProps } = useClipboardCopy({
    copiedAnnouncement: 'Resumo da verificação copiado.',
    errorAnnouncement: 'Não foi possível copiar o resumo da verificação.',
  });
  const [inspection, setInspection] = useState<Case | null>(null), [confirmation, setConfirmation] = useState<{ title: string; description: string; fn: () => void | Promise<unknown>; success?: string } | null>(null);
  const [extraCases, setExtraCases] = useState<Case[]>([]), [nextCursorOverride, setNextCursorOverride] = useState<string | null | undefined>(undefined), [loadingMore, setLoadingMore] = useState(false), [resolvingCaseId, setResolvingCaseId] = useState<string | null>(null), [executionInspectError, setExecutionInspectError] = useState('');
  const data = q.data;
  const pageCaseIds = new Set((data?.cases ?? []).map(item => item.id));
  const loadedCases = data ? [...data.cases, ...extraCases.filter(item => !pageCaseIds.has(item.id))] : [];
  const effectiveNextCursor = nextCursorOverride !== undefined ? nextCursorOverride : (data?.nextCursor ?? null);
  const mergedData = data ? { ...data, cases: loadedCases, nextCursor: effectiveNextCursor } : undefined;
  const c = loadedCases.find(item => item.id === selected), owner = data?.user.role === 'owner', reviewer = owner || data?.user.role === 'reviewer';
  const selectedCaseQuery = useQuery<Case>({
    queryKey: ['govtech-case', selected],
    queryFn: () => api<Case>(`govtech/cases/${selected}`),
    enabled: Boolean(data && tab === 'cases' && selected && !c),
    retry: false,
  });
  const activeCase = c ?? selectedCaseQuery.data ?? null;
  const selectedCaseState = resolveGovTechSelectedCaseState({
    hasData: Boolean(data),
    tab,
    selected,
    cachedCase: c,
    fetchedCase: selectedCaseQuery.data,
    isPending: selectedCaseQuery.isPending,
    isError: selectedCaseQuery.isError,
    error: selectedCaseQuery.error,
    formatError: formatUiError,
  });
  useEffect(() => { resetLinkCopy({ clearAnnouncement: true }); }, [resetLinkCopy, selected]);
  useEffect(() => {
    if (!selected || selectedCaseState.kind !== 'not_found') return;
    setMissingCaseNotice(`Processo "${selected}" não encontrado nesta instalação. Exibindo a lista de processos.`);
    const nextUrl = buildGovTechQueryUrl({ tab: 'cases', caseId: null }, searchParams);
    router.replace(nextUrl, { scroll: false });
  }, [router, searchParams, selected, selectedCaseState.kind]);
  async function run(fn: () => Promise<unknown>, message: string): Promise<boolean> { setBusy(true); setError(''); setSuccess(''); try { await fn(); setSuccess(message); await qc.invalidateQueries({ queryKey: ['govtech'] }); await qc.invalidateQueries({ queryKey: ['govtech-case'] }); return true; } catch (e) { setError(formatUiError(e, 'Falha na operação.')); return false; } finally { setBusy(false); } }
  function action(c: Case, action: string, extra = {}) { return api(`govtech/cases/${c.id}/action`, { revision: c.revision, action, ...extra }); }
  async function download(c: Case) { await run(async () => { const value = await api(`govtech/cases/${c.id}/export`); const downloaded = triggerBlobDownload(JSON.stringify(value, null, 2), 'application/json', `arkhe-govtech-${c.id}.json`); if (!downloaded) throw new Error('Não foi possível exportar o pacote JSON neste ambiente.'); }, 'Pacote exportado. Retenha o checkpoint por um canal independente.'); }
  async function loadMoreCases() {
    if (!effectiveNextCursor || loadingMore || busy || resolvingCaseId) return;
    setLoadingMore(true);
    setError('');
    try {
      const nextPage = await api<State>(`govtech?beforeRowid=${encodeURIComponent(effectiveNextCursor)}`);
      setExtraCases(prev => {
        const seen = new Set([...(data?.cases ?? []).map(item => item.id), ...prev.map(item => item.id)]);
        return [...prev, ...nextPage.cases.filter(item => !seen.has(item.id))];
      });
      setNextCursorOverride(nextPage.nextCursor);
    } catch (e) {
      setError(formatUiError(e, 'Não foi possível carregar mais processos.'));
    } finally {
      setLoadingMore(false);
    }
  }
  async function inspectReceipt(caseId: string): Promise<void> {
    if (busy || resolvingCaseId) return;
    setExecutionInspectError('');
    const cached = loadedCases.find(item => item.id === caseId);
    if (cached) {
      setInspection(cached);
      return;
    }
    setResolvingCaseId(caseId);
    setBusy(true);
    setError('');
    try {
      const fetched = await api<Case>(`govtech/cases/${caseId}`);
      setInspection(fetched);
    } catch (e) {
      const message = formatUiError(e, 'Não foi possível carregar o processo do recibo.');
      setExecutionInspectError(message);
      setError(message);
    } finally {
      setResolvingCaseId(current => (current === caseId ? null : current));
      setBusy(false);
    }
  }
  async function copyCaseLink(targetCase: Case) {
    const canonicalPath = buildGovTechQueryUrl({ tab: 'cases', caseId: targetCase.id });
    const canonicalUrl = typeof window !== 'undefined' ? new URL(canonicalPath, window.location.origin).toString() : canonicalPath;
    await copyLinkText(canonicalUrl);
  }
  function clearVerifyState() {
    if (busy) return;
    const empty = createEmptyGovVerifyState();
    setBundle(empty.bundle);
    setCheckpoint(empty.checkpoint);
    setVerification(empty.verification);
    setError('');
    setSuccess('');
    resetVerifyCopy({ clearAnnouncement: true });
  }
  async function copyVerifySummary() {
    if (busy) return;
    const summary = formatGovVerifySummary(verification, checkpoint);
    if (!summary) return;
    await copyVerifyText(summary);
  }
  if (q.isPending) return <div className="gov-loading" role="status" aria-live="polite" aria-atomic="true">Preparando o ambiente GovTech…</div>;
  if (!data) return <div className="gov-loading" role="alert" aria-live="assertive" aria-atomic="true"><h1>Arkhe GovTech</h1><p>{formatUiError(q.error, 'Não foi possível carregar o ambiente.')}</p><button type="button" disabled={q.isFetching} onClick={() => void q.refetch()}>{q.isFetching ? 'Tentando novamente…' : 'Tentar novamente'}</button></div>;
  const cases = loadedCases.filter(c => (agency === DEFAULT_GOVTECH_FILTER_ALL || c.agency === agency) && (status === DEFAULT_GOVTECH_FILTER_ALL || c.status === status) && `${c.title} ${c.reference}`.toLowerCase().includes(filter.toLowerCase()));
  const hasCaseFilters = filter.trim().length > 0 || agency !== DEFAULT_GOVTECH_FILTER_ALL || status !== DEFAULT_GOVTECH_FILTER_ALL;
  const evidenceActions = Array.from(new Set(data.events.map(e => e.event.action)));
  const filteredEvents = filterGovEvidenceEvents(data.events, { q: evidenceQuery, action: evidenceAction });
  const hasEvidenceFilters = evidenceQuery.trim().length > 0 || evidenceAction !== DEFAULT_GOVTECH_FILTER_ALL;
  function exportEvidenceCsv() {
    const csv = formatGovEvidenceCsv(filteredEvents);
    const downloaded = triggerBlobDownload(csv, 'text/csv;charset=utf-8', 'arkhe-govtech-evidencias.csv');
    if (!downloaded) {
      setSuccess('');
      setError('Não foi possível exportar as evidências em CSV neste ambiente.');
      return;
    }
    setError('');
    setSuccess(`${filteredEvents.length} eventos exportados em CSV.`);
  }
  const updateQuery = (patch: Partial<GovTechQueryState>, mode: 'push' | 'replace' = 'push') => {
    const nextUrl = buildGovTechQueryUrl(patch, searchParams);
    const currentQuery = searchParams?.toString();
    const currentUrl = currentQuery ? `/?${currentQuery}` : '/';
    if (nextUrl !== currentUrl) {
      if (mode === 'replace') router.replace(nextUrl, { scroll: false });
      else router.push(nextUrl, { scroll: false });
    }
  };
  const guardNewCaseDiscard = (onDiscard?: () => void) => {
    if (creating && draftDirty) {
      setError('');
      setConfirmation({
        title: 'Descartar rascunho não salvo?',
        description: 'Existem dados preenchidos no formulário de novo processo que serão perdidos se você sair agora.',
        fn: () => {
          setDraftDirty(false);
          setCreating(false);
          onDiscard?.();
          if (!onDiscard && hasGovCaseDraftContent(readGovCaseDraft())) {
            setSuccess('Rascunho local preservado neste navegador.');
          }
        },
      });
      return;
    }
    setDraftDirty(false);
    setCreating(false);
    onDiscard?.();
  };
  const openCase = (id: string) => { setDraftDirty(false); setCreating(false); setReviewing(false); setMissingCaseNotice(''); resetLinkCopy({ clearAnnouncement: true }); updateQuery({ tab: 'cases', caseId: id }, 'push'); };
  const closeCase = () => { setReviewing(false); resetLinkCopy({ clearAnnouncement: true }); updateQuery({ tab: 'cases', caseId: null }, 'push'); };
  const changeTab = (t: GovTechTab) => {
    guardNewCaseDiscard(() => {
      updateQuery({ tab: t, caseId: null }, 'push');
      setReviewing(false);
      setMissingCaseNotice('');
      setExecutionInspectError('');
      resetLinkCopy({ clearAnnouncement: true });
      resetVerifyCopy({ clearAnnouncement: true });
      setError('');
      setSuccess('');
    });
  };
  const metrics = summarizeGovMetrics(loadedCases, data.journal);
  const agencyShortById = new Map<string, string>(data.agencies.map(a => [a.id, a.short]));
  const agencyNameById = new Map<string, string>(data.agencies.map(a => [a.id, a.name]));
  const kindById = new Map<string, GovKind>(data.kinds.map(k => [k.id, k]));
  const agencyName = (id: string) => agencyShortById.get(id) || id;
  const clearCaseFilters = () => updateQuery({ tab: 'cases', q: '', agency: DEFAULT_GOVTECH_FILTER_ALL, status: DEFAULT_GOVTECH_FILTER_ALL }, 'replace');
  function exportCasesCsv() {
    if (cases.length === 0) return;
    const csv = formatGovCasesCsv(cases, agencyShortById, kindById);
    const downloaded = triggerBlobDownload(csv, 'text/csv;charset=utf-8', 'arkhe-govtech-processos.csv');
    if (!downloaded) {
      setSuccess('');
      setError('Não foi possível exportar os processos em CSV neste ambiente.');
      return;
    }
    setError('');
    setSuccess(`${cases.length} processos exportados em CSV.`);
  }
  const rowsFor = (limit?: number) => limit ? cases.slice(0, limit) : cases;
  const list = (limit?: number) => { const rows = rowsFor(limit); const EmptyHeading = limit ? 'h3' : 'h2'; if (!rows.length) return <div className="gov-empty"><Layers3 size={30} /><EmptyHeading>Nenhum processo por aqui</EmptyHeading><p>{loadedCases.length ? 'Ajuste os filtros para encontrar um processo.' : 'Crie uma proposta para iniciar o ciclo de autorização.'}</p>{loadedCases.length > 0 && hasCaseFilters && <button type="button" className="gov-secondary" onClick={clearCaseFilters}><X size={14} aria-hidden="true" />Limpar filtros</button>}{!limit && data.user.role !== 'reviewer' && !loadedCases.length && <button className="gov-primary" onClick={() => { setCreating(true); updateQuery({ tab: 'cases', caseId: null }, 'push'); }}>Criar primeiro processo <Plus size={16} /></button>}</div>; return <div className="gov-table-wrap"><table className="gov-table"><thead><tr><th scope="col">Processo / finalidade</th><th scope="col">Órgão</th><th scope="col">Valor proposto</th><th scope="col">Situação</th><th scope="col"><span className="gov-sr">Abrir processo</span></th></tr></thead><tbody>{rows.map(c => <tr key={c.id}><td><button className="gov-row-title" onClick={() => openCase(c.id)}>{c.title}</button><small>{c.reference} · {kindById.get(c.kind)?.name}</small></td><td><span className="gov-agency">{agencyName(c.agency)}</span></td><td>{money(c.items.reduce((n, i) => n + i.amount, 0))}</td><td><span className={`gov-badge ${c.status}`}>{names[c.status]}</span></td><td><button className="gov-icon" aria-label={`Abrir ${c.title}`} onClick={() => openCase(c.id)}><ArrowUpRight size={17} /></button></td></tr>)}</tbody></table></div>; };
  return <div className="gov-app">
    <div className="gov-subbar"><div className="gov-subbar-inner"><nav aria-label="Módulos GovTech">{groups.map(([label, ids]) => <div className="gov-nav-group" key={label}><span>{label}{label === 'Qualificação' && data.qualifications.every(item => item.status === 'pending') ? ` · ${data.qualifications.length} pendentes` : ''}</span><div>{ids.map(id => { const [tid, tlabel, Icon] = tabs.find(item => item[0] === id)!; return <button key={tid} className={tab === tid ? 'selected' : ''} onClick={() => changeTab(tid)} aria-current={tab === tid ? 'page' : undefined}><Icon size={16} />{tlabel}</button>; })}</div></div>)}</nav><span className={`gov-live ${data.config.stopped ? 'stopped' : ''}`} role="status" aria-live="polite" aria-atomic="true"><i aria-hidden="true" />{data.config.stopped ? 'Autorizações suspensas' : 'Gate disponível'}</span></div></div>
    <div className="gov-content">{error && <div className="gov-message error" role="alert" aria-live="assertive" aria-atomic="true"><AlertTriangle size={18} />{error}<button aria-label="Fechar erro" onClick={() => setError('')}><X size={16} /></button></div>}{success && <div className="gov-message" role="status" aria-live="polite" aria-atomic="true"><CircleCheck size={18} />{success}<button aria-label="Fechar mensagem" onClick={() => setSuccess('')}><X size={16} /></button></div>}
      {tab === 'overview' && <><div className="gov-pagehead"><div><p className="gov-eyebrow">CENTRO DE GOVERNANÇA · GOVTECH / 01</p><h1>O público exige <em>evidência.</em></h1><p>Acompanhe cada proposta, da intenção ao efeito autorizado.</p></div><button className="gov-primary" disabled={data.user.role === 'reviewer'} onClick={() => { changeTab('cases'); setCreating(true); }}>Novo processo <Plus size={17} /></button></div>
        <ul className="gov-limits"><li><strong>Simulador</strong><span>Nenhum ato é enviado ao Estado.</span></li><li><strong>Efeito externo</strong><span>{metrics.externalEffect > 0 ? 'Há recibo com efeito externo.' : 'Nenhum recibo libera efeito.'}</span></li><li><strong>Qualificação</strong><span>{data.qualifications.filter(item => item.status === 'pending').length} de {data.qualifications.length} pendentes.</span></li><li><strong>Cadeia local</strong><span>{data.integrity ? 'Íntegra nesta base.' : 'Integridade requer atenção.'}</span></li></ul>
        <div className="gov-metrics">{[{ label: 'Processos registrados', value: data.caseCount, detail: 'no seu escopo de acesso', icon: Layers3 }, { label: 'Aguardando revisão', value: metrics.review, detail: 'supervisão humana obrigatória', icon: FileCheck2 }, { label: 'Execuções locais', value: metrics.executed, detail: 'nenhum efeito em sistemas públicos', icon: CircleCheck }, { label: 'Eventos de evidência', value: data.eventCount, detail: data.integrity ? 'cadeia local íntegra' : 'integridade requer atenção', icon: Fingerprint }].map(m => <div className="gov-metric" key={m.label}><span>{m.label}<m.icon size={18} /></span><strong>{m.value}</strong><small><i />{m.detail}</small></div>)}</div>
        <div className="gov-overview-grid"><section className="gov-panel"><div className="gov-panel-head"><div><p className="gov-eyebrow">INTENÇÃO → AUTORIZAÇÃO → EFEITO</p><h2>Ciclo de confiança</h2></div><span className="gov-badge">6 camadas</span></div><ol className="gov-cycle" aria-label="Ciclo de confiança">{[['01', 'Cognição', 'Proposta estruturada'], ['02', 'Governança', 'Política por órgão'], ['03', 'Autorização', 'Revisão independente'], ['04', 'Evidência', 'Cadeia SHA-256 local'], ['05', 'Verificação', 'Pacote offline'], ['06', 'Execução', 'Journal do simulador']].map(([n, title, sub]) => <li key={n}><span>{n}</span><strong>{title}</strong><small>{sub}</small></li>)}</ol><div className="gov-panel-foot"><LockKeyhole size={15} />Nenhuma proposta despacha sem política, revisão e evidência.</div></section><section className="gov-dark-panel"><span className="gov-eyebrow">FRONTEIRA DE AUTORIDADE</span><ShieldCheck size={34} /><h2>Propor é diferente<br />de autorizar.</h2><p>Revisão com chave local e separação entre proponente e revisor. Integrações estatais aguardam qualificação.</p><button onClick={() => changeTab('connectors')}>Ver estado das integrações <ArrowUpRight size={16} /></button></section></div>
        <section className="gov-panel"><div className="gov-panel-head"><div><p className="gov-eyebrow">FILA OPERACIONAL</p><h2>Processos recentes</h2></div><button className="gov-link" onClick={() => changeTab('cases')}>Ver todos <ArrowUpRight size={15} /></button></div>{list(5)}</section></>}
      {tab === 'cases' && !activeCase && !creating && selectedCaseState.kind !== 'loading' && selectedCaseState.kind !== 'error' && <><div className="gov-pagehead"><div><p className="gov-eyebrow">PROCESSOS ADMINISTRATIVOS</p><h1>Da proposta ao <em>recibo.</em></h1><p>Fluxos de despesas, licitações e atendimento com revisão independente.</p></div><button type="button" className="gov-primary" disabled={data.user.role === 'reviewer'} onClick={() => setCreating(true)}>Novo processo <Plus size={17} /></button></div>{missingCaseNotice && <div className="gov-note" role="status" aria-live="polite" aria-atomic="true"><AlertTriangle size={16} /><span>{missingCaseNotice}</span><button type="button" className="gov-icon" aria-label="Fechar aviso" onClick={() => setMissingCaseNotice('')}><X size={15} /></button></div>}<div className="gov-filters"><label><Search size={16} /><input aria-label="Buscar processos" placeholder="Buscar título ou referência…" value={filter} onChange={e => updateQuery({ tab: 'cases', q: e.target.value }, 'replace')} /></label><select aria-label="Filtrar órgão" value={agency} onChange={e => updateQuery({ tab: 'cases', agency: e.target.value }, 'replace')}><option value="all">Todos os órgãos</option>{data.agencies.map(a => <option key={a.id} value={a.id}>{a.short}</option>)}</select><select aria-label="Filtrar situação" value={status} onChange={e => updateQuery({ tab: 'cases', status: e.target.value as GovTechStatusFilter }, 'replace')}><option value="all">Todas as situações</option>{Object.entries(names).map(([id, n]) => <option key={id} value={id}>{n}</option>)}</select>{hasCaseFilters && <button type="button" className="gov-secondary" onClick={clearCaseFilters}><X size={14} aria-hidden="true" />Limpar</button>}<button type="button" className="gov-secondary" disabled={cases.length === 0} onClick={exportCasesCsv}><Download size={15} />Exportar CSV</button><span>{data.caseCount > loadedCases.length ? `${cases.length} exibidos · ${loadedCases.length} de ${data.caseCount} carregados` : `${cases.length} processos`}</span></div><section className="gov-panel">{list()}{effectiveNextCursor && <div className="gov-panel-foot"><span>Exibindo {loadedCases.length} de {data.caseCount} processos visíveis.</span><button type="button" className="gov-secondary" disabled={loadingMore || busy} onClick={() => void loadMoreCases()}>{loadingMore ? 'Carregando mais processos…' : 'Carregar mais processos'}</button></div>}</section></>}
      {tab === 'cases' && creating && <GovNewCase data={data} busy={busy} onDirtyChange={setDraftDirty} cancel={() => guardNewCaseDiscard()} submit={values => run(async () => { const created = await api<Case>('govtech/cases', values); clearGovCaseDraft(); setCreating(false); openCase(created.id); }, 'Rascunho registrado. Confira os dados e envie para revisão.')} />}
      {tab === 'cases' && !creating && selectedCaseState.kind === 'loading' && <div className="gov-loading" role="status" aria-live="polite" aria-atomic="true">Carregando processo…</div>}
      {tab === 'cases' && !creating && selectedCaseState.kind === 'error' && <section className="gov-panel gov-pad" role="alert" aria-live="assertive" aria-atomic="true"><p className="gov-eyebrow">FALHA AO CARREGAR PROCESSO</p><h2>Não foi possível carregar o processo</h2><p>{formatUiError(selectedCaseQuery.error, 'Não foi possível carregar o processo.')}</p><div className="gov-actions"><button type="button" className="gov-primary" disabled={selectedCaseQuery.isFetching} onClick={() => void selectedCaseQuery.refetch()}>{selectedCaseQuery.isFetching ? 'Tentando novamente…' : 'Tentar novamente'}</button><button type="button" className="gov-secondary" onClick={closeCase}><ArrowLeft size={16} />Todos os processos</button></div></section>}
      {tab === 'cases' && selected && activeCase && (() => { const c = activeCase; return <><button type="button" className="gov-link gov-back" onClick={closeCase}><ArrowLeft size={16} />Todos os processos</button><div className="gov-pagehead"><div><p className="gov-eyebrow">{agencyName(c.agency)} / {c.reference}</p><h1 className="gov-detail-title">{c.title}</h1><p>Criado em {date(c.createdAt)} · revisão {c.revision}</p></div><span className={`gov-badge ${c.status}`}>{names[c.status]}</span></div><div className="gov-detail-grid"><section className="gov-panel gov-pad"><h2>Proposta estruturada</h2><dl className="gov-dl"><div><dt>Modalidade</dt><dd>{kindById.get(c.kind)?.name}</dd></div><div><dt>Destino</dt><dd>{kindById.get(c.kind)?.target}</dd></div></dl><h3>Justificativa e contexto</h3><p className="gov-body-text">{c.body}</p><h3>Itens declarados</h3>{c.items.map((i, n) => <div className="gov-line-item" key={n}><span>{i.label}</span><strong>{money(i.amount)}</strong></div>)}<div className="gov-total"><span>Total proposto</span><strong>{money(c.items.reduce((n, i) => n + i.amount, 0))}</strong></div><h3>Compromissos da proposta</h3><GovCopyCode label="SHA-256 da fonte" value={c.sourceDigest} /><GovCopyCode label="Digest da proposta" value={c.digest} />{c.proof && <div className="gov-proof"><CircleCheck size={19} /><div><strong>Predicado aritmético verificado</strong><p>{money(c.proof.total)} ≤ {money(c.proof.limit)} · {c.items.length} itens</p><small>Verificação local em JavaScript. Não comprova autenticidade ou legalidade dos insumos.</small></div></div>}{c.receipt && <div className="gov-proof"><Fingerprint size={20} /><div><strong>Recibo do simulador persistido</strong><code>{c.receipt.operationId}</code><p>Nenhum ato foi enviado a sistema público.</p></div></div>}{c.rejection && <div className="gov-message error">Motivo da rejeição: {c.rejection}</div>}{c.status === 'revalidation_required' && <div className="gov-note"><AlertTriangle size={18} /><p>Autorização invalidada por política ou parada de emergência. Solicite nova revisão independente antes de executar no simulador.</p></div>}</section><aside className="gov-panel gov-pad"><p className="gov-eyebrow">PRÓXIMA ETAPA</p><h2>{names[c.status]}</h2><p className="gov-muted">Ações são validadas novamente no servidor. A revisão exige outra pessoa e sua chave de assinatura local.</p><div className="gov-actions">{c.status === 'draft' && c.authorId === data.user.id && <button disabled={busy} className="gov-primary" onClick={() => run(() => action(c, 'submit'), 'Enviado para revisão independente.')}><FileCheck2 size={16} />Enviar para revisão</button>}{c.status === 'review' && reviewer && c.authorId !== data.user.id && <><button disabled={busy} className="gov-primary" onClick={() => setReviewing(true)}><ShieldCheck size={16} />Revisar e assinar</button><form onSubmit={e => { e.preventDefault(); const form = e.currentTarget; const reason = String(new FormData(form).get('reason')); void run(async () => { await action(c, 'reject', { reason }); form.reset(); }, 'Processo rejeitado com motivo registrado.'); }}><label className="gov-field">Motivo de rejeição<textarea name="reason" minLength={5} maxLength={1000} required disabled={busy} placeholder="Explique a inconsistência encontrada…" /></label><button className="gov-secondary" disabled={busy}>Rejeitar proposta</button></form></>}{c.status === 'review' && c.authorId === data.user.id && <div className="gov-note">Aguardando um revisor ou responsável pela governança. Você não pode aprovar sua própria proposta.</div>}{c.status === 'revalidation_required' && ((owner || c.authorId === data.user.id) ? <button className="gov-primary" disabled={busy || data.config.stopped} onClick={() => run(() => action(c, 'resubmit'), 'Nova revisão solicitada com a política atual.')}>Solicitar nova revisão</button> : <div className="gov-note">Autorização invalidada por política. Aguardando o proponente ou a governança solicitar nova revisão.</div>)}{c.status === 'authorized' && <>{owner && <button disabled={busy || data.config.stopped} className="gov-primary" onClick={() => setConfirmation({ title: 'Confirmar execução local', description: `Executar ${c.reference}, com total de ${money(c.items.reduce((n, i) => n + i.amount, 0))}, no simulador? A política e a parada serão revalidadas antes do efeito.`, fn: () => action(c, 'execute'), success: 'Execução local concluída; recibo e journal persistidos atomicamente.' })}><Play size={16} />Executar no simulador</button>}{(owner || c.authorId === data.user.id) && <button className="gov-secondary" disabled={busy || data.config.stopped} onClick={() => run(() => action(c, 'resubmit'), 'Nova revisão solicitada com a política atual.')}>Solicitar nova revisão</button>}</>}<button type="button" className="gov-secondary" onClick={() => void copyCaseLink(c)}>{linkCopyStatus === 'copied' ? <Check size={16} /> : <Copy size={16} />}{linkCopyStatus === 'copied' ? 'Link copiado' : 'Copiar link do processo'}</button><p className={linkStatus ? 'gov-muted' : 'gov-sr'} {...linkLiveRegionProps}>{linkStatus}</p><button className="gov-secondary" onClick={() => setInspection(c)}><Fingerprint size={16} />Inspecionar dossiê</button>{reviewer && <button disabled={busy} className="gov-secondary" onClick={() => download(c)}><Download size={16} />Exportar evidências</button>}</div><div className="gov-note"><LockKeyhole size={18} /><p>Assinatura local Ed25519. Não equivale a e-CPF, cadeia ICP-Brasil ou mandato estatal.</p></div></aside></div>{reviewing && <GovReview serverError={error} busy={busy} cancel={() => setReviewing(false)} submit={pem => run(async () => { const challenge = await api<{ statement: string }>(`govtech/cases/${c.id}/challenge`); const signature = await signLocally(pem, challenge.statement); await action(c, 'approve', { statement: challenge.statement, signature }); setReviewing(false); }, 'Revisão assinada e autorização local registradas.')} />}</>; })()}
      {tab === 'policies' && <><div className="gov-pagehead"><div><p className="gov-eyebrow">GOVERNANÇA VERSIONADA</p><h1>Regras antes do <em>efeito.</em></h1><p>Alçadas em reais. Mudanças invalidam autorizações anteriores do órgão afetado.</p></div><span className="gov-badge">Versão {data.config.revision}</span></div><div className="gov-stop"><div><CirclePause size={26} /><div><h2>Parada de emergência</h2><p>{data.config.stopped ? 'Novas autorizações e execuções estão suspensas.' : 'Controle local desta instalação. Evidências já registradas são preservadas.'}</p></div></div><button disabled={!owner || busy} className={data.config.stopped ? 'gov-primary' : 'gov-danger'} onClick={() => setConfirmation({ title: data.config.stopped ? 'Retomar processamento' : 'Ativar parada de emergência', description: data.config.stopped ? 'A retomada muda a versão da configuração. Processos em revalidação continuam exigindo nova revisão.' : 'Novas autorizações e execuções serão suspensas nesta instalação e processos autorizados passarão para revalidação necessária. O histórico e os recibos existentes serão preservados.', fn: () => api('govtech/settings', { action: 'stop', revision: data.config.revision, stopped: !data.config.stopped }), success: data.config.stopped ? 'Processamento retomado. Autorizações invalidadas exigirão nova revisão.' : 'Parada de emergência ativada. Autorizações existentes marcadas para revalidação.' })}>{data.config.stopped ? 'Retomar processamento' : 'Suspender processamento'}</button></div><div className="gov-policy-grid">{data.config.policies.map(p => <GovPolicy key={`${p.agency}-${data.config.revision}`} p={p} name={agencyNameById.get(p.agency) ?? p.agency} disabled={!owner || busy} submit={values => setConfirmation({ title: 'Publicar nova versão da política', description: `Órgão ${p.agency}: alterar a alçada máxima de ${money(p.limit)} para ${money((values as { limit: number }).limit)}. A atualização invalidará autorizações anteriores deste órgão e exigirá nova revisão.`, fn: () => api('govtech/settings', { action: 'policy', revision: data.config.revision, agency: p.agency, ...values as object }), success: 'Política atualizada. Autorizações deste órgão passaram para revalidação necessária.' })} />)}</div><div className="gov-note">Todos os processos deste perfil exigem revisão humana, inclusive abaixo do limiar de atenção. Os órgãos representam escopos de trabalho dentro de uma instalação; não são tenants isolados.</div></>}
      {tab === 'evidence' && <><div className="gov-pagehead"><div><p className="gov-eyebrow">TRILHA DE RESPONSABILIDADE</p><h1>Cada transição <em>conta.</em></h1><p>Eventos encadeados e journal do simulador, com evidência exportável.</p></div><span className={`gov-badge ${data.integrity ? 'executed' : 'rejected'}`}>{data.integrity ? 'Cadeia íntegra' : 'Integridade inválida'}</span></div>{!reviewer ? <div className="gov-empty"><LockKeyhole /><h2>Acesso reservado à revisão e governança</h2><p>Suas propostas continuam disponíveis em Processos.</p></div> : <><div className="gov-filters"><label><Search size={16} /><input aria-label="Buscar evidências" placeholder="Buscar ator, ação, hash ou processo…" value={evidenceQuery} onChange={e => updateQuery({ tab: 'evidence', evQ: e.target.value }, 'replace')} /></label><select aria-label="Filtrar ação" value={evidenceAction} onChange={e => updateQuery({ tab: 'evidence', evAction: e.target.value }, 'replace')}><option value={DEFAULT_GOVTECH_FILTER_ALL}>Todas as ações</option>{evidenceActions.map(act => <option key={act} value={act}>{GOV_EVIDENCE_ACTION_LABELS[act] || act}</option>)}</select>{hasEvidenceFilters && <button type="button" className="gov-secondary" onClick={() => updateQuery({ tab: 'evidence', evQ: '', evAction: DEFAULT_GOVTECH_FILTER_ALL }, 'replace')}><X size={14} aria-hidden="true" />Limpar</button>}<button type="button" className="gov-secondary" disabled={!filteredEvents.length} onClick={exportEvidenceCsv}><Download size={15} />Exportar CSV</button><span>{filteredEvents.length} de {data.events.length} eventos</span></div><section className="gov-panel"><div className="gov-panel-head"><h2>Eventos recentes</h2><span>{data.eventCount} no histórico</span></div><div className="gov-events">{filteredEvents.map(e => <div key={e.seq}><span className="gov-event-num">{String(e.seq).padStart(3, '0')}</span><div><strong>{GOV_EVIDENCE_ACTION_LABELS[e.event.action] || e.event.action}</strong><small>{date(e.event.at)} · {e.event.actor}</small><GovCopyCode label="Hash do evento" value={e.hash} /></div>{e.event.caseId && <button type="button" className="gov-icon" aria-label="Abrir processo do evento" onClick={() => openCase(e.event.caseId)}><ArrowUpRight size={17} /></button>}</div>)}{!filteredEvents.length && <div className="gov-empty"><p>{data.events.length ? 'Nenhum evento corresponde aos filtros aplicados.' : 'A primeira proposta inicia sua trilha de evidência.'}</p>{data.events.length > 0 && hasEvidenceFilters && <button type="button" className="gov-secondary" onClick={() => updateQuery({ tab: 'evidence', evQ: '', evAction: DEFAULT_GOVTECH_FILTER_ALL }, 'replace')}><X size={14} aria-hidden="true" />Limpar filtros</button>}</div>}</div></section><section className="gov-panel"><div className="gov-panel-head"><h2>Journal de execução local</h2><span>{data.journal.length} recibos</span></div>{data.journal.map(j => <div className="gov-journal" key={j.operationId}><CircleCheck size={20} /><div><strong>{j.target} · {money(j.total)}</strong><GovCopyCode label="OperationId" value={j.operationId} /><small>{date(j.at)} · efeito externo: não</small></div></div>)}{!data.journal.length && <div className="gov-empty">Nenhuma execução registrada.</div>}</section><div className="gov-note">A cadeia local detecta alterações contra um checkpoint confiável. Ela não substitui MMR, ancoragem externa ou armazenamento imutável sob controle independente.</div></>}</>}
      {tab === 'connectors' && <><div className="gov-pagehead"><div><p className="gov-eyebrow">INTEGRAÇÃO COM O ESTADO</p><h1>Conectividade com <em>clareza.</em></h1><p>O que está disponível nesta instalação e o que exige habilitação externa.</p></div></div><div className="gov-connectors">{data.connectors.map((c, i) => <section className="gov-panel gov-pad" key={c.name}><div className="gov-connector-top"><span className="gov-connector-icon"><Plug size={24} /></span><span className={`gov-badge ${i === 0 ? 'review' : ''}`}>{c.state}</span></div><h2>{c.name}</h2><p className="gov-muted">{c.detail}</p><div className="gov-panel-foot">{i === 0 ? 'Journal e recibos locais disponíveis' : 'Integração de produção não habilitada'}</div></section>)}</div><section className="gov-panel gov-pad"><p className="gov-eyebrow">QUALIFICAÇÃO DO PILOTO</p><h2>Antes de operar com efeitos reais</h2><div className="gov-checklist">{data.qualifications.map((item, i) => <div key={item.id}><span>{String(i + 1).padStart(2, '0')}</span><span>{item.title}<small>{item.finding}</small></span><span className="gov-badge">Pendente</span></div>)}</div><p className="gov-note">Nenhum dos cinco critérios está satisfeito nesta instalação. O recibo local grava efeito externo falso e o conector estatal permanece simulado.</p></section></>}
      {tab === 'verify' && <><div className="gov-pagehead"><div><p className="gov-eyebrow">VERIFICAÇÃO INDEPENDENTE</p><h1>A evidência <em>viaja.</em></h1><p>Verifique o pacote no navegador. O arquivo e a chave privada não são enviados ao servidor.</p></div><a className="gov-secondary" href="/govtech/offline.html" target="_blank" rel="noreferrer"><ArrowUpRight size={16} />Verificador independente</a></div><section className="gov-panel gov-pad gov-verify"><ShieldCheck size={38} /><h2>Conferir pacote de evidências</h2><label className="gov-upload"><Upload size={22} /><strong>Selecionar pacote JSON</strong><small>Arquivo exportado pelo GovTech · até 8 MiB</small><input type="file" accept=".json,application/json" aria-label="Selecionar pacote de evidências" disabled={busy} onChange={async e => { try { setError(''); setSuccess(''); setVerification(''); resetVerifyCopy({ clearAnnouncement: true }); setBundle(null); const f = e.target.files?.[0]; if (!f) return; setBundle(await readGovVerifyBundle(f)); setSuccess(`Pacote ${f.name} carregado.`); } catch (err) { setError(formatUiError(err, 'Arquivo inválido.')); } finally { e.target.value = ''; } }} /></label><label className="gov-field">Checkpoint SHA-256 retido por canal independente<input value={checkpoint} disabled={busy} onChange={e => setCheckpoint(e.target.value.trim())} placeholder="64 caracteres hexadecimais" maxLength={64} /></label><div className="gov-actions"><button type="button" className="gov-primary" disabled={!bundle || busy} onClick={() => run(async () => { setVerification(''); resetVerifyCopy({ clearAnnouncement: true }); const result = await verifyGovBundle(bundle, checkpoint); setVerification(`${result.events} eventos verificados · ${names[result.status] || result.status}. ${result.scope}`); }, 'Verificação local concluída.')}><Check size={16} />Verificar integridade e assinatura</button><button type="button" className="gov-secondary" disabled={!canClearGovVerifyState({ bundle, checkpoint, verification }, busy)} onClick={clearVerifyState}><X size={16} />Limpar</button></div>{verification && <><div className="gov-proof" role="status" aria-live="polite" aria-atomic="true"><CircleCheck /><p>{verification}</p></div><div className="gov-actions"><button type="button" className="gov-secondary" disabled={busy} onClick={() => void copyVerifySummary()}>{verifyCopyStatus === 'copied' ? <Check size={16} /> : <Copy size={16} />}{verifyCopyStatus === 'copied' ? 'Resumo copiado' : 'Copiar resumo'}</button><p className={verifyCopyAnnouncement ? 'gov-muted' : 'gov-sr'} {...verifyCopyLiveRegionProps}>{verifyCopyAnnouncement}</p></div></>}<p className="gov-muted">Não use apenas o checkpoint contido no próprio arquivo como fonte de confiança. Ele precisa ter sido retido pelo auditor antes da verificação.</p></section></>}
      {tab === 'queue' && <GovQueue data={mergedData!} open={openCase} onLoadMore={loadMoreCases} loadingMore={loadingMore} busy={busy} query={queueQuery} agency={queueAgency} onQueryChange={queueQ => updateQuery({ tab: 'queue', queueQ }, 'replace')} onAgencyChange={queueAgency => updateQuery({ tab: 'queue', queueAgency }, 'replace')} onClearFilters={() => updateQuery({ tab: 'queue', queueQ: '', queueAgency: DEFAULT_GOVTECH_FILTER_ALL }, 'replace')} />}
      {tab === 'execution' && <GovExecution data={mergedData!} open={openCase} onInspectReceipt={inspectReceipt} resolvingCaseId={resolvingCaseId} inspectError={executionInspectError} busy={busy} query={executionQuery} onQueryChange={execQ => updateQuery({ tab: 'execution', execQ }, 'replace')} onClearFilters={() => updateQuery({ tab: 'execution', execQ: '' }, 'replace')} onExportSuccess={setSuccess} onExportError={setError} />}
      {tab === 'pilot' && <GovPilotScreen key={data.pilot?.revision} data={data} busy={busy} save={async plan => { setBusy(true); setError(''); setSuccess(''); try { await api('govtech/pilot', plan); await qc.invalidateQueries({ queryKey: ['govtech'] }); setSuccess('Plano de piloto salvo com nova versão.'); } finally { setBusy(false); } }} />}
      {inspection && <GovInspect c={inspection} data={mergedData!} close={() => setInspection(null)} />}
      {confirmation && <GovConfirm title={confirmation.title} description={confirmation.description} error={error} busy={busy} close={() => setConfirmation(null)} confirm={() => { if (confirmation.success) { void run(async () => { await confirmation.fn(); setConfirmation(null); }, confirmation.success); } else { void confirmation.fn(); setConfirmation(null); } }} />}
      <div className="gov-bottom"><span><ShieldCheck size={14} /> Evidência antes da autoridade.</span><span>Arkhe GovTech · perfil local v1 · sem despacho estatal</span></div></div></div>;
}
