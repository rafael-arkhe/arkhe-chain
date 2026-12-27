'use client';
import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import { ArrowLeft, Plus, X, ArrowUpRight, ShieldCheck, Check, Landmark, History } from 'lucide-react';
import { cents, govSha, money, reais, type GovState } from '@intra/lib/govtech-types';
import { formatUiError } from '@intra/lib/client';
import {
  clearGovCaseDraft,
  formatGovDraftSavedTime,
  GOV_CASE_DRAFT_DEBOUNCE_MS,
  hasGovCaseDraftContent,
  isGovSaveShortcut,
  readGovCaseDraft,
  readGovSigningPem,
  readGovSourceDigest,
  writeGovCaseDraft,
  type GovCaseDraftInput,
  type GovCaseDraftItem,
} from '../lib/govtech-tabs';
import { GovDialog } from './govtech-operations';

export function GovNewCase({ data, busy, cancel, submit, onDirtyChange }: { data: GovState; busy: boolean; cancel: () => void; submit: (v: unknown) => Promise<boolean>; onDirtyChange?: (dirty: boolean) => void }) {
  const defaultAgency = data.agencies[0]?.id || '';
  const defaultKind = data.kinds.some(k => k.id === 'despesa') ? 'despesa' : (data.kinds[0]?.id || 'despesa');
  const [title, setTitle] = useState('');
  const [reference, setReference] = useState('');
  const [kind, setKind] = useState(defaultKind);
  const [agency, setAgency] = useState(defaultAgency);
  const [body, setBody] = useState('');
  const [items, setItems] = useState<GovCaseDraftItem[]>([{ label: '', amount: '' }]);
  const [source, setSource] = useState('');
  const [error, setError] = useState('');
  const [hydrated, setHydrated] = useState(false);
  const [restoredAt, setRestoredAt] = useState<string | null>(null);
  const [lastSavedAt, setLastSavedAt] = useState<string | null>(null);
  const submittedRef = useRef(false);
  const hydratedRef = useRef(false);
  const formRef = useRef<HTMLFormElement | null>(null);
  const titleInputRef = useRef<HTMLInputElement | null>(null);
  const latestDraftRef = useRef<GovCaseDraftInput>({
    title: '',
    reference: '',
    agency: defaultAgency,
    kind: defaultKind,
    body: '',
    source: '',
    items: [{ label: '', amount: '' }],
  });

  latestDraftRef.current = { title, reference, agency, kind, body, source, items };
  const dirty = hasGovCaseDraftContent({
    title,
    reference,
    body,
    source,
    items,
    agency,
    initialAgency: defaultAgency,
    kind,
    initialKind: defaultKind,
  });

  useEffect(() => {
    onDirtyChange?.(dirty);
  }, [dirty, onDirtyChange]);

  useEffect(() => () => {
    onDirtyChange?.(false);
  }, [onDirtyChange]);

  useEffect(() => {
    const saved = readGovCaseDraft(undefined, {
      validAgencies: data.agencies.map(a => a.id),
      validKinds: data.kinds.map(k => k.id),
      defaultAgency,
      defaultKind,
    });
    if (saved && hasGovCaseDraftContent(saved)) {
      setTitle(saved.title);
      setReference(saved.reference);
      setAgency(saved.agency);
      setKind(saved.kind);
      setBody(saved.body);
      setSource(saved.source);
      setItems(saved.items);
      setRestoredAt(saved.updatedAt);
      setLastSavedAt(saved.updatedAt);
    }
    hydratedRef.current = true;
    setHydrated(true);
    return () => {
      if (!hydratedRef.current || submittedRef.current) return;
      if (hasGovCaseDraftContent(latestDraftRef.current)) {
        writeGovCaseDraft(latestDraftRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!hydrated || submittedRef.current) return;
    const timer = window.setTimeout(() => {
      if (submittedRef.current) return;
      if (hasGovCaseDraftContent(latestDraftRef.current)) {
        const saved = writeGovCaseDraft(latestDraftRef.current);
        if (saved) setLastSavedAt(saved.updatedAt);
      } else {
        clearGovCaseDraft();
        setLastSavedAt(null);
        setRestoredAt(null);
      }
    }, GOV_CASE_DRAFT_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [hydrated, title, reference, agency, kind, body, source, items]);

  useEffect(() => {
    if (!dirty || typeof window === 'undefined') return;
    const handleBeforeUnload = (event: BeforeUnloadEvent) => {
      if (submittedRef.current) return;
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', handleBeforeUnload);
    return () => window.removeEventListener('beforeunload', handleBeforeUnload);
  }, [dirty]);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (!isGovSaveShortcut(event)) return;
      event.preventDefault();
      if (event.repeat || busy || submittedRef.current) return;
      formRef.current?.requestSubmit();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [busy]);

  function handleDiscardDraft() {
    clearGovCaseDraft();
    setTitle('');
    setReference('');
    setAgency(defaultAgency);
    setKind(defaultKind);
    setBody('');
    setItems([{ label: '', amount: '' }]);
    setSource('');
    setError('');
    setRestoredAt(null);
    setLastSavedAt(null);
    titleInputRef.current?.focus();
  }
  const policy = data.config.policies.find(p => p.agency === agency);
  let proposed: number | null = 0;
  for (const item of items) { if (!item.amount.trim()) { proposed = null; break; } try { proposed = (proposed ?? 0) + cents(item.amount); } catch { proposed = null; break; } }
  const agencyName = data.agencies.find(a => a.id === agency)?.short || agency;
  const restoredTimeLabel = restoredAt ? formatGovDraftSavedTime(restoredAt) : '';
  const savedTimeLabel = lastSavedAt ? formatGovDraftSavedTime(lastSavedAt) : '';

  async function send(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (busy || submittedRef.current) return;
    setError('');
    try {
      const payload = {
        title,
        reference,
        agency,
        kind,
        body,
        sourceDigest: source,
        items: items.map(i => ({ label: i.label, amount: cents(i.amount) })),
      };
      const ok = await submit(payload);
      if (ok) {
        submittedRef.current = true;
        clearGovCaseDraft();
        setRestoredAt(null);
        setLastSavedAt(null);
      }
    } catch (err) {
      submittedRef.current = false;
      setError(formatUiError(err, 'Dados inválidos.'));
    }
  }

  async function onSourceFileChange(e: ChangeEvent<HTMLInputElement>) {
    setError('');
    try {
      const f = e.target.files?.[0];
      if (!f) return;
      setSource(await readGovSourceDigest(f, govSha));
    } catch (err) {
      setSource('');
      setError(formatUiError(err, 'Falha ao ler fonte.'));
    } finally {
      e.target.value = '';
    }
  }
  const onTitleChange = (e: ChangeEvent<HTMLInputElement>) => setTitle(e.target.value);
  const onReferenceChange = (e: ChangeEvent<HTMLInputElement>) => setReference(e.target.value);
  const onBodyChange = (e: ChangeEvent<HTMLTextAreaElement>) => setBody(e.target.value);

  return <>
    <button type="button" className="gov-link gov-back" disabled={busy} onClick={cancel}><ArrowLeft size={16} />Cancelar e voltar</button>
    <div className="gov-pagehead"><div><p className="gov-eyebrow">PROPOSTA ESTRUTURADA</p><h1>Novo <em>processo.</em></h1><p>Declare o contexto, a fonte e os valores. A proposta ainda não concede autoridade.</p></div></div>
    <form ref={formRef} className="gov-panel gov-pad gov-create" onSubmit={send}>
      {restoredAt && (
        <div className="gov-note" role="status" aria-live="polite">
          <History size={16} aria-hidden="true" />
          <span>Rascunho local recuperado{restoredTimeLabel ? ` (salvo às ${restoredTimeLabel})` : ''}.</span>
          <button type="button" className="gov-link" disabled={busy} onClick={handleDiscardDraft}>Descartar rascunho</button>
        </div>
      )}
      {error && <div role="alert" className="gov-message error">{error}</div>}
      <div className="gov-form-grid">
        <label className="gov-field">Título<input ref={titleInputRef} name="title" value={title} required minLength={4} maxLength={180} disabled={busy} onChange={onTitleChange} placeholder="Ex.: Liquidação de equipamentos do laboratório" /></label>
        <label className="gov-field">Referência administrativa<input name="reference" value={reference} required minLength={3} maxLength={100} disabled={busy} onChange={onReferenceChange} placeholder="Ex.: PROC-2026/001" /></label>
        <label className="gov-field">Órgão<select name="agency" value={agency} disabled={busy} onChange={e => setAgency(e.target.value)}>{data.agencies.map(a => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label>
        <label className="gov-field">Modalidade<select value={kind} disabled={busy} onChange={e => setKind(e.target.value)}>{data.kinds.map(k => <option key={k.id} value={k.id}>{k.name}</option>)}</select></label>
      </div>
      <label className="gov-field">Justificativa e contexto<textarea name="body" value={body} required minLength={10} maxLength={12000} rows={4} disabled={busy} onChange={onBodyChange} placeholder="Descreva os insumos, o resultado proposto e o fundamento da solicitação." /></label>
      <h2>{kind === 'despesa' ? 'Itens da despesa' : 'Itens ou verificações propostas'}</h2>
      <p className="gov-muted">Valores em reais; para processos sem despesa, informe 0,00. A soma será conferida contra a política do órgão.</p>
      {items.map((item, i) => <div className="gov-item-edit" key={i}><label className="gov-field">Descrição {i + 1}<input value={item.label} required maxLength={120} disabled={busy} onChange={e => setItems(items.map((v, n) => n === i ? { ...v, label: e.target.value } : v))} /></label><label className="gov-field">Valor (R$)<input inputMode="decimal" value={item.amount} required disabled={busy} placeholder="0,00" onChange={e => setItems(items.map((v, n) => n === i ? { ...v, amount: e.target.value } : v))} /></label><button type="button" className="gov-icon" aria-label={`Remover item ${i + 1}`} disabled={busy || items.length === 1} onClick={() => setItems(items.filter((_, n) => n !== i))}><X size={17} /></button></div>)}
      <button className="gov-link" type="button" disabled={busy || items.length >= 256} onClick={() => setItems([...items, { label: '', amount: '' }])}><Plus size={16} />Adicionar item</button>
      <div className="gov-total"><span>Total proposto</span><strong>{proposed === null ? 'Valor incompleto' : money(proposed)}</strong></div>
      {policy && <p className="gov-note">{data.config.stopped ? 'Parada de emergência ativa. O rascunho pode ser gravado; o envio fica suspenso.' : proposed === null ? `Alçada de ${agencyName}: ${money(policy.limit)}. Informe os valores para comparar.` : `Alçada de ${agencyName}: ${money(policy.limit)}. ${proposed > policy.limit ? 'A soma passa da alçada. O rascunho pode ser gravado; o envio para revisão é recusado.' : 'A soma cabe na alçada registrada. O servidor confere de novo no envio.'}`}</p>}
      <label className="gov-field">Documento-fonte · gerar digest no navegador<input type="file" aria-label="Documento-fonte" disabled={busy} onChange={onSourceFileChange} /></label>
      <label className="gov-field">SHA-256 da fonte<input value={source} disabled={busy} onChange={e => setSource(e.target.value.trim().toLowerCase())} required pattern="[a-f0-9]{64}" maxLength={64} placeholder="Selecione um arquivo ou cole o digest de 64 caracteres" /></label>
      <div className="gov-note">O arquivo permanece no dispositivo. Retenha a fonte original para auditoria. O digest vincula bytes; não valida a autenticidade do documento.</div>
      <p className="gov-muted" role="status" aria-live="polite">{savedTimeLabel ? `Rascunho salvo localmente às ${savedTimeLabel} · Atalho Ctrl+S / Cmd+S` : 'Rascunho salvo automaticamente neste navegador · Atalho Ctrl+S / Cmd+S'}</p>
      <div className="gov-form-actions"><button type="button" className="gov-secondary" disabled={busy} onClick={cancel}>Cancelar</button><button type="submit" className="gov-primary" disabled={busy} aria-keyshortcuts="Control+S Meta+S">Registrar rascunho <ArrowUpRight size={16} /></button></div>
    </form>
  </>;
}

export function GovPolicy({ p, name, disabled, submit }: { p: GovState['config']['policies'][number]; name: string; disabled: boolean; submit: (v: unknown) => void }) {
  const [error, setError] = useState('');
  function onPolicySubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError('');
    try {
      const f = new FormData(e.currentTarget);
      submit({ limit: cents(String(f.get('limit'))), humanAbove: cents(String(f.get('humanAbove'))) });
    } catch (err) {
      setError(formatUiError(err, 'Valor inválido.'));
    }
  }
  return <form className="gov-panel gov-pad" onSubmit={onPolicySubmit}><Landmark size={24} /><h2>{name}</h2><label className="gov-field">Alçada máxima (R$)<input name="limit" defaultValue={reais(p.limit)} inputMode="decimal" required disabled={disabled} /></label><label className="gov-field">Limiar registrado (R$)<input name="humanAbove" defaultValue={reais(p.humanAbove)} inputMode="decimal" required disabled={disabled} /></label><p className="gov-muted">Até {p.maxItems} itens. O limiar fica gravado e não dispensa a revisão humana.</p>{error && <p role="alert" className="gov-message error">{error}</p>}<button type="submit" className="gov-secondary" disabled={disabled}>Salvar nova versão</button></form>;
}

export function GovReview({ busy, cancel, submit, serverError }: { busy: boolean; serverError?: string; cancel: () => void; submit: (pem: string) => void }) {
  const [key, setKey] = useState(''), [error, setError] = useState('');
  async function onKeyFileChange(e: ChangeEvent<HTMLInputElement>) {
    setError('');
    try {
      const f = e.target.files?.[0];
      if (!f) return;
      setKey(await readGovSigningPem(f));
    } catch (err) {
      setKey('');
      setError(formatUiError(err, 'Chave inválida.'));
    } finally {
      e.target.value = '';
    }
  }
  return <GovDialog title="Revisar e autorizar" busy={busy} icon={<ShieldCheck size={34} />} className="" closeLabel="Fechar revisão" close={cancel}><p>Ao assinar, você aprova a proposta e a política vigentes. Sua chave privada é usada somente neste navegador.</p><label className="gov-field">Chave privada Ed25519 (.pem)<input autoFocus type="file" accept=".pem" disabled={busy} onChange={onKeyFileChange} /></label>{(error || serverError) && <p role="alert" className="gov-message error">{error || serverError}</p>}<div className="gov-note">Assinatura do perfil local. Não constitui chancela e-CPF.</div><div className="gov-form-actions"><button type="button" className="gov-secondary" disabled={busy} onClick={cancel}>Cancelar</button><button type="button" className="gov-primary" disabled={busy || !key} onClick={() => submit(key)}>{busy ? 'Assinando…' : 'Assinar aprovação'}<Check size={16} /></button></div></GovDialog>;
}
