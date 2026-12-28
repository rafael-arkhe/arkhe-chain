'use client';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, ArrowRight, Check, CheckCircle2, Eye, LockKeyhole, RefreshCw, Search, X } from 'lucide-react';
import { resolveSurfaceUrls } from '@arkhe/ui';
import { CopyButton } from '@intra/components/copy-button';
import { ApiError, api } from '@intra/lib/client';
import type { Preview } from '@intra/lib/enterprise-types';
import { suggestSector } from '@intra/lib/enterprise-catalog.mjs';
import { PREVIEW_HASH_COPY_ERROR_FALLBACK, canJumpToOnboardingStep, clearOnboardingDraft, formatEnterpriseError, indexById, isPreviewExpired, loadOnboardingDraft, resolveEnterpriseCoreUrl, resolvePreviewHashCopyValue, resolveRestoredStep, saveOnboardingDraft } from '@/lib/onboarding-draft';
import { evaluateStep5CommitReadiness, filterOnboardingSectors } from '@/lib/onboarding-readiness';
import { useEnterprise } from './enterprise-context';
import { RepresentationDeclaration } from './enterprise-representation';

const steps = ['Empresa', 'Setor', 'Preview', 'Departamentos', 'Integrações', 'Confirmação'];

export function EnterpriseOnboarding() {
  const { data } = useEnterprise(), queryClient = useQueryClient();
  const [initial] = useState(() => {
    const activePreview = !data.profile && data.pendingPreview && !isPreviewExpired(data.pendingPreview) ? data.pendingPreview : null;
    const draft = data.profile || !data.canConfigure ? null : loadOnboardingDraft();
    return {
      step: resolveRestoredStep(draft, activePreview),
      company: draft?.company ?? activePreview?.configuration.company ?? '',
      cnpj: draft?.cnpj ?? activePreview?.configuration.cnpj ?? '',
      cnae: draft?.cnae ?? activePreview?.configuration.cnae ?? '',
      sectorId: draft?.sectorId ?? activePreview?.configuration.sectorId ?? '',
      departments: draft?.departments ?? activePreview?.configuration.departments ?? ['legal'],
      integrations: draft?.integrations ?? activePreview?.configuration.integrations ?? [],
      preview: activePreview,
    };
  });
  const [step, setStep] = useState(initial.step), [company, setCompany] = useState(initial.company), [cnpj, setCnpj] = useState(initial.cnpj), [cnae, setCnae] = useState(initial.cnae);
  const [sectorId, setSectorId] = useState(initial.sectorId), [departments, setDepartments] = useState<string[]>(initial.departments), [integrations, setIntegrations] = useState<string[]>(initial.integrations);
  const [preview, setPreview] = useState<Preview | null>(initial.preview), [confirmed, setConfirmed] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState(''), [copyError, setCopyError] = useState('');
  const [done, setDone] = useState(false);
  const [previewOnlyAccepted, setPreviewOnlyAccepted] = useState(false);
  const [representationId, setRepresentationId] = useState('');
  const [commitConflict, setCommitConflict] = useState(false);
  const [sectorQuery, setSectorQuery] = useState('');
  const [now, setNow] = useState(() => Date.now());
  const previewRequest = useRef<{ payload: string; key: string } | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const sectorSearchRef = useRef<HTMLInputElement | null>(null);
  const readiness = data.onboardingReadiness;
  const sector = data.sectors.find(item => item.id === sectorId);
  const filteredSectors = filterOnboardingSectors(data.sectors, sectorQuery);
  const suggestion = data.sectors.find(item => item.id === suggestSector(cnae));
  const input = { company, cnpj, cnae, sectorId, departments, integrations };
  const coreUrl = resolveEnterpriseCoreUrl(resolveSurfaceUrls());
  const personasById = indexById(data.personas);
  const integrationsById = indexById(data.integrations);
  const previewExpired = isPreviewExpired(preview, now);
  const previewHashValue = resolvePreviewHashCopyValue(data.profile ? data.profile.previewHash : preview?.previewHash);
  const step5Readiness = evaluateStep5CommitReadiness({ readiness, representationId, confirmed, previewExpired });

  useEffect(() => {
    if (data.profile || done) {
      clearOnboardingDraft();
      return;
    }
    if (!data.canConfigure) return;
    saveOnboardingDraft({ step, company, cnpj, cnae, sectorId, departments, integrations });
  }, [data.profile, data.canConfigure, done, step, company, cnpj, cnae, sectorId, departments, integrations]);

  useEffect(() => {
    if (!preview || isPreviewExpired(preview, now)) return;
    const delay = Math.max(0, preview.expiresAt - Date.now() + 50);
    const timer = setTimeout(() => setNow(Date.now()), delay);
    return () => clearTimeout(timer);
  }, [preview, now]);

  function clearSectorSearch() { setSectorQuery(''); sectorSearchRef.current?.focus(); }
  function go(value: number) { setStep(value); setError(''); setCopyError(''); setConfirmed(false); setCommitConflict(false); requestAnimationFrame(() => heading.current?.focus()); }
  async function generate(next: number) {
    setBusy(true); setError(''); setCopyError('');
    const payload = JSON.stringify(input);
    if (previewRequest.current?.payload !== payload) previewRequest.current = { payload, key: crypto.randomUUID() };
    try { const value = await api<Preview>('enterprise/preview', input, 'POST', { 'Idempotency-Key': previewRequest.current.key }); previewRequest.current = null; setPreview(value); setNow(Date.now()); setRepresentationId(''); setConfirmed(false); setCommitConflict(false); go(next); }
    catch (failure) { setError(formatEnterpriseError(failure, 'Não foi possível gerar a pré-visualização da organização.')); }
    finally { setBusy(false); }
  }
  async function commit() {
    if (!readiness.canCommit || !representationId || !preview || !confirmed || isPreviewExpired(preview) || busy) return;
    setBusy(true); setError(''); setCommitConflict(false);
    try { await api('enterprise/commit', { previewHash: preview.previewHash, representationId, confirm: true }); clearOnboardingDraft(); setDone(true); await queryClient.invalidateQueries({ queryKey: ['enterprise'] }); await queryClient.invalidateQueries({ queryKey: ['dashboard'] }); }
    catch (failure) {
      if (failure instanceof ApiError && failure.status === 409) {
        setCommitConflict(true);
        setError(`${formatEnterpriseError(failure, 'Conflito ao confirmar o perfil da organização.')} Clique em "Atualizar preview" para gerar um novo preview sem perder os dados preenchidos.`);
      } else {
        setError(formatEnterpriseError(failure, 'Não foi possível confirmar o perfil da organização.'));
      }
    }
    finally { setBusy(false); }
  }
  if (done) return <div className="ent-complete"><CheckCircle2 size={54} /><p className="ent-eyebrow">CONFIGURAÇÃO REGISTRADA</p><h1>Seu contexto está pronto.</h1><p>O perfil da organização foi vinculado à instalação após consulta cadastral na Receita Federal (Serpro) e verificação de representação ICP-Brasil com carimbo RFC 3161. Retenção, chaves e integrações permanecem como requisitos propostos.</p><div className="ent-actions"><Link className="ent-button" href="/">Abrir meu painel<ArrowRight size={16} /></Link><a className="ent-button secondary" href={`${coreUrl}/documentos`}>Acompanhar o primeiro documento</a></div><p className="ent-muted">A criação do documento exige uma conta de autoria. A governança acompanha revisão e publicação.</p></div>;
  if (data.profile) return <><div className="ent-heading"><div><p className="ent-eyebrow">CONFIGURAÇÃO / PERFIL IMUTÁVEL</p><h1>{data.profile.company}</h1><p>Perfil confirmado em {new Date(data.profile.confirmedAt).toLocaleString('pt-BR')}.</p></div><span className="ent-status published"><LockKeyhole size={14} />Registrado</span></div><section className="ent-panel"><h2>{data.profile.sectorSnapshot.name} · v{data.profile.sectorVersion}</h2><dl className="ent-details"><div><dt>CNPJ</dt><dd>{data.profile.cnpj}</dd></div><div><dt>CNAE</dt><dd>{data.profile.cnae}</dd></div><div><dt>Cadastro CNPJ</dt><dd>{data.profile.identityEvidence ? 'Consultado no Serpro' : 'Não verificado'}</dd></div><div><dt>Representação</dt><dd>{data.profile.representation_basis?.kind || 'Não verificada'} · {data.profile.representation_basis?.powers_verified ? 'verificada (ICP-Brasil + RFC 3161)' : 'poderes não verificados'}</dd></div><div><dt>Departamentos</dt><dd>{data.profile.departments.map(id => personasById.get(id)?.name).join(', ')}</dd></div><div><dt>Integrações desejadas</dt><dd>{data.profile.integrations.map(id => integrationsById.get(id)?.name).join(', ') || 'Nenhuma'}</dd></div></dl><p className="ent-muted">As integrações selecionadas não foram provisionadas. O perfil é imutável e não altera as políticas executadas pelo fluxo documental atual.</p><p className="ent-info">{data.profile.identityEvidence ? `Situação cadastral ativa consultada em ${new Date(data.profile.identityEvidence.checkedAt).toLocaleString('pt-BR')}.` : 'Perfil legado: sem evidência de consulta cadastral.'} O CNPJ não é identidade de assinatura dos documentos.</p><div className="ent-section-title"><p className="ent-label">SHA-256 DO PREVIEW CONFIRMADO</p><CopyButton value={previewHashValue} label="Copiar SHA-256" copiedLabel="SHA-256 copiado" failedLabel="Falha ao copiar" ariaLabel="Copiar SHA-256 do preview confirmado" copiedAnnouncement="SHA-256 do preview confirmado copiado para a área de transferência." failedAnnouncement="Não foi possível copiar o SHA-256 do preview confirmado." className="ent-button secondary" disabled={!previewHashValue || busy} onCopySuccess={() => setCopyError('')} onCopyError={copyFailure => setCopyError(formatEnterpriseError(copyFailure, PREVIEW_HASH_COPY_ERROR_FALLBACK))} /></div><code className="ent-hash">{data.profile.previewHash}</code>{copyError ? <p className="ent-alert" role="alert">{copyError}</p> : null}<Link className="ent-button" href="/">Voltar ao painel<ArrowRight size={16} /></Link></section></>;
  if (!data.canConfigure) return <section className="ent-panel"><LockKeyhole size={32} /><h1>A configuração aguarda a governança</h1><p>O responsável com papel de governança pode confirmar o perfil da organização. Você pode personalizar seus departamentos.</p><Link className="ent-button" href="/perfis">Escolher minhas personas<ArrowRight size={16} /></Link></section>;
  if (!readiness.canCommit && !previewOnlyAccepted) {
    return (
      <>
        <div className="ent-heading">
          <div>
            <p className="ent-eyebrow">ONBOARDING / PRÉ-REQUISITOS DO SERVIDOR</p>
            <h1>Confirmação da organização indisponível neste servidor</h1>
            <p>
              Um ou mais serviços obrigatórios ainda não estão configurados. Você pode explorar
              setores e gerar pré-visualizações agora, mas a confirmação final permanecerá
              desabilitada até que os requisitos abaixo sejam atendidos.
            </p>
          </div>
          <span className="ent-label">MODO PRÉ-VISUALIZAÇÃO</span>
        </div>
        <section className="ent-panel" aria-labelledby="onboarding-preflight-heading">
          <h2 id="onboarding-preflight-heading">Requisitos pendentes no servidor</h2>
          <dl className="ent-details">
            {readiness.blockers.map(blocker => (
              <div key={blocker.code}>
                <dt>{blocker.title}</dt>
                <dd>{blocker.detail}</dd>
              </div>
            ))}
          </dl>
          <div className="ent-actions">
            <button
              type="button"
              className="ent-button"
              onClick={() => {
                setPreviewOnlyAccepted(true);
                requestAnimationFrame(() => heading.current?.focus());
              }}
            >
              Continuar em modo de pré-visualização
              <ArrowRight size={16} />
            </button>
            <Link className="ent-button secondary" href="/">
              Voltar ao painel
            </Link>
          </div>
        </section>
      </>
    );
  }
  return <><div className="ent-heading"><div><p className="ent-eyebrow">ONBOARDING / ORGANIZAÇÃO</p><h1>Um ambiente que fala sua linguagem.</h1><p>Conheça o perfil antes de confirmar qualquer configuração.</p></div><span className="ent-label">{step + 1} / {steps.length}</span></div><ol className="ent-steps" aria-label="Etapas da configuração">{steps.map((label, index) => { const completed = canJumpToOnboardingStep(step, index); return <li key={label} aria-current={step === index ? 'step' : undefined} className={completed ? 'complete' : ''}>{completed ? <button type="button" className="ent-step-button" disabled={busy} onClick={() => go(index)} aria-label={`Voltar para etapa ${index + 1}: ${label}`}><span aria-hidden="true"><Check size={14} /></span>{label}</button> : <><span aria-hidden="true">{index + 1}</span>{label}</>}</li>; })}</ol><form className="ent-panel ent-wizard" onSubmit={event => { event.preventDefault(); if (step === 1) void generate(2); else if (step === 4) void generate(5); else if (step === 5) void commit(); else go(step + 1); }}><h2 ref={heading} tabIndex={-1}>{steps[step]}</h2>
  {step === 0 ? <><p>Informe os dados cadastrais. Na confirmação, o servidor consulta CNPJ, razão social e CNAE na API Serpro; divergências bloqueiam o registro.</p><label>Razão social<input autoComplete="organization" value={company} onChange={event => setCompany(event.target.value)} required minLength={2} maxLength={180} placeholder="Nome da sua organização" /></label><div className="ent-form-grid"><label>CNPJ numérico ou alfanumérico<input inputMode="text" autoCapitalize="characters" spellCheck={false} value={cnpj} onChange={event => setCnpj(event.target.value)} required maxLength={18} placeholder="12.ABC.345/01DE-35" /></label><label>CNAE principal<input inputMode="numeric" value={cnae} onChange={event => setCnae(event.target.value)} required pattern="(?:[0-9]{7}|[0-9]{4}-[0-9]/[0-9]{2})" maxLength={9} placeholder="6201-5/01" /></label></div>{suggestion ? <p className="ent-info">Setor sugerido pelo prefixo CNAE: <strong>{suggestion.name}</strong>. Confirme na próxima etapa.</p> : null}</> : null}
  {step === 1 ? <><p>Selecione o setor principal. O CNAE oferece uma sugestão; a escolha é sua.</p>{suggestion ? <button type="button" className="ent-button secondary" disabled={busy} onClick={() => setSectorId(suggestion.id)}>Usar sugestão: {suggestion.name}</button> : null}<div className="ent-search-toolbar"><label htmlFor="onboarding-sector-search">Buscar setor por nome ou retenção</label><div className="ent-search-controls"><div className="ent-search-field"><Search size={16} aria-hidden="true" /><input id="onboarding-sector-search" ref={sectorSearchRef} className="ent-search-input" type="search" value={sectorQuery} disabled={busy} onChange={event => setSectorQuery(event.target.value)} placeholder="Filtrar por nome ou retenção (ex.: Saúde, 5 anos, Permanente)…" /></div>{sectorQuery.length > 0 ? <button type="button" className="ent-button secondary" disabled={busy} onClick={clearSectorSearch}><X size={16} aria-hidden="true" />Limpar filtro</button> : null}</div><p className="ent-search-meta" aria-live="polite">{filteredSectors.length === 1 ? `1 de ${data.sectors.length} setores exibido` : `${filteredSectors.length} de ${data.sectors.length} setores exibidos`}{sector && !filteredSectors.some(item => item.id === sector.id) ? ` · Setor selecionado: ${sector.name} (preservado ao limpar o filtro)` : ''}</p></div><fieldset className="ent-fieldset"><legend>Setor principal</legend>{filteredSectors.length === 0 ? <div className="ent-empty-state"><p>Nenhum setor encontrado para <strong>{sectorQuery.trim()}</strong>.</p><button type="button" className="ent-button secondary" disabled={busy} onClick={clearSectorSearch}>Limpar busca</button></div> : <div className="ent-sector-grid">{filteredSectors.map(item => <label key={item.id} className={'ent-choice ' + (sectorId === item.id ? 'selected' : '')}><input type="radio" name="sector" required={!sectorId} value={item.id} checked={sectorId === item.id} disabled={busy} onChange={() => setSectorId(item.id)} /><div><strong>{item.name}</strong><small>Retenção proposta: {item.retention}</small></div></label>)}</div>}</fieldset></> : null}
  {step === 2 || step === 5 ? <><div className="ent-preview-heading"><Eye size={26} /><div><p className="ent-eyebrow">PRÉ-VISUALIZAÇÃO OBRIGATÓRIA</p><h3>{preview?.configuration.sectorSnapshot.name}</h3></div><span className="ent-label">PROPOSTA</span></div><p>{preview?.configuration.company} · CNPJ {preview?.configuration.cnpj}</p><dl className="ent-details"><div><dt>Retenção proposta</dt><dd>{sector?.retention}</dd></div><div><dt>Requisito de chaves</dt><dd>{sector?.keys}</dd></div><div><dt>Âncoras propostas</dt><dd>{sector?.anchors} · {sector?.batch}</dd></div><div><dt>Revisão proposta</dt><dd>{sector?.review}</dd></div><div><dt>Quota de referência</dt><dd>{sector?.documentsPerMonth === null ? sector.id === 'generic' ? 'A definir' : 'Sob contrato' : `${sector?.documentsPerMonth.toLocaleString('pt-BR')} documentos / mês`}</dd></div></dl><h3>Evidências previstas no preset</h3><div className="ent-tags">{sector?.evidence.map(item => <code key={item}>{item}</code>)}</div><p className="ent-info">Estes requisitos orientam uma futura implantação. Confirmar registra a configuração e não ativa retenção, quotas, HSM, RBB ou validações regulatórias.</p>{step === 5 ? <><dl className="ent-details"><div><dt>Departamentos</dt><dd>{departments.map(id => personasById.get(id)?.name).join(', ')}</dd></div><div><dt>Integrações desejadas</dt><dd>{integrations.map(id => integrationsById.get(id)?.name).join(', ') || 'Nenhuma'}</dd></div></dl><div className="ent-section-title"><p className="ent-label">CÓDIGO DE VERIFICAÇÃO DA PRÉ-VISUALIZAÇÃO (SHA-256)</p><CopyButton value={previewHashValue} label="Copiar SHA-256" copiedLabel="SHA-256 copiado" failedLabel="Falha ao copiar" ariaLabel="Copiar SHA-256 da pré-visualização" copiedAnnouncement="SHA-256 da pré-visualização copiado para a área de transferência." failedAnnouncement="Não foi possível copiar o SHA-256 da pré-visualização." className="ent-button secondary" disabled={!previewHashValue || busy} onCopySuccess={() => setCopyError('')} onCopyError={copyFailure => setCopyError(formatEnterpriseError(copyFailure, PREVIEW_HASH_COPY_ERROR_FALLBACK))} /></div><code className="ent-hash">{preview?.previewHash}</code>{copyError ? <p className="ent-alert" role="alert">{copyError}</p> : null}<p className={previewExpired || commitConflict ? 'ent-alert' : 'ent-muted'} role={previewExpired || commitConflict ? 'alert' : undefined}>{previewExpired || commitConflict ? 'Preview expirado ou substituído. Clique em "Atualizar preview" para gerar um novo prazo sem perder os dados preenchidos.' : `Preview válido até ${preview ? new Date(preview.expiresAt).toLocaleTimeString('pt-BR') : '-'}. Se expirar, clique em "Atualizar preview" para renovar sem perder os dados preenchidos.`}</p><p className="ent-info">{readiness.canCommit ? 'A confirmação exige consulta cadastral ativa na Receita Federal (Serpro) com dados coincidentes.' : 'Confirmação indisponível neste servidor: conclua os requisitos pendentes abaixo para habilitar o registro definitivo.'} A consulta não comprova que você representa a empresa.</p>{!readiness.canCommit ? <section className="ent-panel" aria-label="Bloqueios de confirmação no servidor"><h3>Requisitos pendentes para confirmar</h3><dl className="ent-details">{readiness.blockers.map(blocker => <div key={blocker.code}><dt>{blocker.title}</dt><dd>{blocker.detail}</dd></div>)}</dl></section> : null}{preview ? <RepresentationDeclaration key={`${preview.previewHash}-${preview.expiresAt}`} preview={preview} onRecorded={setRepresentationId} /> : null}<label className="ent-check"><input type="checkbox" required checked={confirmed} disabled={busy} onChange={event => setConfirmed(event.target.checked)} /><span>Revisei o preview e autorizo a consulta do CNPJ informado à API Serpro para confirmar este perfil imutável. Entendo que os controles setoriais ainda não estão ativos.</span></label></> : null}</> : null}
  {step === 3 ? <><p>Departamentos da organização. Cada usuário escolhe suas próprias personas; permissões permanecem vinculadas à conta.</p><fieldset className="ent-fieldset"><legend>Departamentos da organização</legend><div className="ent-persona-grid">{data.personas.map(item => <label key={item.id} className={'ent-choice ' + (departments.includes(item.id) ? 'selected' : '')}><input type="checkbox" checked={departments.includes(item.id)} onChange={event => setDepartments(values => event.target.checked ? [...values, item.id] : values.filter(id => id !== item.id))} /><div><strong>{item.name}</strong><small>{item.description}</small></div></label>)}</div></fieldset></> : null}
  {step === 4 ? <><p>Registre as integrações desejadas. Esta etapa não conecta serviços nem solicita credenciais.</p><fieldset className="ent-fieldset"><legend>Integrações desejadas</legend><div className="ent-persona-grid">{data.integrations.map(item => <label className={'ent-choice ' + (integrations.includes(item.id) ? 'selected' : '')} key={item.id}><input type="checkbox" checked={integrations.includes(item.id)} disabled={busy} onChange={event => setIntegrations(values => event.target.checked ? [...values, item.id] : values.filter(id => id !== item.id))} /><div><strong>{item.name}</strong><small>Disponibilidade: não integrado</small></div></label>)}</div></fieldset></> : null}
  {step === 5 && !step5Readiness.canCommit ? <section className="ent-panel" role="status" aria-live="polite" aria-label="Requisitos pendentes para confirmar o perfil"><h3>Pendências para habilitar a confirmação</h3><ul>{step5Readiness.blockers.map(blocker => <li key={blocker}>{blocker}</li>)}</ul></section> : null}
  {error ? <p className="ent-alert" role="alert">{error}</p> : null}<div className="ent-wizard-actions">{step > 0 ? <button className="ent-button secondary" type="button" disabled={busy} onClick={() => go(step - 1)}><ArrowLeft size={16} />Voltar</button> : <Link href="/" className="ent-text-link">Voltar ao painel</Link>}{step === 5 ? <button className="ent-button secondary" type="button" disabled={busy} onClick={() => void generate(5)}><RefreshCw size={16} />Atualizar preview</button> : null}<button className="ent-button" type="submit" disabled={busy || (step === 1 && !sectorId) || (step === 3 && !departments.length) || (step === 5 && !step5Readiness.canCommit)}>{busy ? 'Processando…' : step === 5 ? 'Confirmar perfil' : step === 1 || step === 4 ? 'Gerar preview' : 'Continuar'}<ArrowRight size={16} /></button></div></form></>;
}
