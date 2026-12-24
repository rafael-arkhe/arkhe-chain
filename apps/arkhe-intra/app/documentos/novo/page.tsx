'use client';
import { useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { Save, FilePlus2, History } from 'lucide-react';
import { api, formatUiError } from '@/lib/client';
import {
  clearLocalDraft,
  DEFAULT_DOCUMENT_DEPARTMENT,
  DOCUMENT_DEPARTMENTS,
  DOCUMENT_TEMPLATES,
  DRAFT_AUTOSAVE_DEBOUNCE_MS,
  formatDraftSavedTime,
  isSaveDraftShortcut,
  readLocalDraft,
  writeLocalDraft,
} from '@/lib/document-drafts';
import type { Document, DocumentTemplate, DraftStorageScope } from '@/lib/types';
import { PageTitle, Notice } from '@/components/ui';

const NEW_DRAFT_SCOPE: DraftStorageScope = { kind: 'new' };

export default function NewDocument() {
  const router = useRouter();
  const client = useQueryClient();

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [title, setTitle] = useState('');
  const [department, setDepartment] = useState<string>(DEFAULT_DOCUMENT_DEPARTMENT);
  const [body, setBody] = useState('');
  const [hydrated, setHydrated] = useState(false);
  const [restoredAt, setRestoredAt] = useState<string | null>(null);
  const [lastSavedAt, setLastSavedAt] = useState<string | null>(null);
  const [selectedTemplateId, setSelectedTemplateId] = useState<string | null>(null);
  const [pendingTemplate, setPendingTemplate] = useState<DocumentTemplate | null>(null);
  const submittedRef = useRef(false);
  const formRef = useRef<HTMLFormElement | null>(null);
  const titleInputRef = useRef<HTMLInputElement | null>(null);
  const templateButtonRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  const hasDraftContent = Boolean(title.trim() || body.trim());

  useEffect(() => {
    const saved = readLocalDraft(NEW_DRAFT_SCOPE);
    if (saved && (saved.title.trim() || saved.body.trim())) {
      setTitle(saved.title);
      setDepartment(
        DOCUMENT_DEPARTMENTS.includes(saved.department as (typeof DOCUMENT_DEPARTMENTS)[number])
          ? saved.department
          : DEFAULT_DOCUMENT_DEPARTMENT,
      );
      setBody(saved.body);
      setRestoredAt(saved.updatedAt);
      setLastSavedAt(saved.updatedAt);
      const matchingTemplate = DOCUMENT_TEMPLATES.find(
        template => template.department === saved.department && template.title === saved.title,
      );
      setSelectedTemplateId(matchingTemplate?.id ?? null);
    }
    setHydrated(true);
  }, []);

  useEffect(() => {
    if (!hydrated || submittedRef.current) return;
    const timer = window.setTimeout(() => {
      if (submittedRef.current) return;
      if (title.trim() || body.trim()) {
        const saved = writeLocalDraft(NEW_DRAFT_SCOPE, { title, department, body });
        if (saved) setLastSavedAt(saved.updatedAt);
      } else {
        clearLocalDraft(NEW_DRAFT_SCOPE);
        setLastSavedAt(null);
        setRestoredAt(null);
      }
    }, DRAFT_AUTOSAVE_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [hydrated, title, department, body]);

  useEffect(() => {
    if (!hasDraftContent) return;
    const handleBeforeUnload = (event: BeforeUnloadEvent) => {
      if (submittedRef.current) return;
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', handleBeforeUnload);
    return () => window.removeEventListener('beforeunload', handleBeforeUnload);
  }, [hasDraftContent]);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (!isSaveDraftShortcut(event)) return;
      event.preventDefault();
      if (event.repeat || busy || submittedRef.current || !body.trim()) return;
      formRef.current?.requestSubmit();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [busy, body]);

  function applyTemplate(template: DocumentTemplate, focusEditor = false) {
    setTitle(template.title);
    setDepartment(template.department);
    setBody(template.body);
    setSelectedTemplateId(template.id);
    setPendingTemplate(null);
    if (focusEditor) {
      titleInputRef.current?.focus();
    }
  }

  function handleTemplateClick(template: DocumentTemplate) {
    if (hasDraftContent && (title !== template.title || body !== template.body)) {
      setPendingTemplate(template);
      return;
    }
    applyTemplate(template);
  }

  function handleCancelPendingTemplate() {
    const templateId = pendingTemplate?.id;
    setPendingTemplate(null);
    if (templateId && templateButtonRefs.current[templateId]) {
      templateButtonRefs.current[templateId]?.focus();
    } else {
      titleInputRef.current?.focus();
    }
  }

  function handleDiscardDraft() {
    clearLocalDraft(NEW_DRAFT_SCOPE);
    setTitle('');
    setDepartment(DEFAULT_DOCUMENT_DEPARTMENT);
    setBody('');
    setRestoredAt(null);
    setLastSavedAt(null);
    setSelectedTemplateId(null);
    setPendingTemplate(null);
    titleInputRef.current?.focus();
  }

  const savedTimeLabel = lastSavedAt ? formatDraftSavedTime(lastSavedAt) : '';
  const restoredTimeLabel = restoredAt ? formatDraftSavedTime(restoredAt) : '';

  return (
    <>
      <PageTitle eyebrow="BIBLIOTECA / NOVO DOCUMENTO" title="Uma nova minuta">
        <Link href="/documentos" className="button secondary">
          Voltar à biblioteca
        </Link>
      </PageTitle>
      <div className="editor-layout">
        <form
          ref={formRef}
          className="panel editor"
          onSubmit={async event => {
            event.preventDefault();
            if (busy || submittedRef.current) return;
            setBusy(true);
            setError('');
            try {
              const doc = await api<Document>('documents', { title, department, body });
              submittedRef.current = true;
              clearLocalDraft(NEW_DRAFT_SCOPE);
              await client.invalidateQueries({ queryKey: ['dashboard'] });
              router.push('/documentos/' + doc.id);
            } catch (err) {
              submittedRef.current = false;
              setError(formatUiError(err, 'Não foi possível criar o documento. Tente novamente.'));
            } finally {
              setBusy(false);
            }
          }}
        >
          {restoredAt ? (
            <div className="draft-recovery-banner" role="status" aria-live="polite">
              <div className="draft-recovery-copy">
                <History size={17} aria-hidden="true" />
                <span>
                  Rascunho local recuperado
                  {restoredTimeLabel ? (
                    <>
                      {' '}
                      (salvo às <span className="draft-recovery-time">{restoredTimeLabel}</span>)
                    </>
                  ) : null}
                </span>
              </div>
              <button type="button" className="draft-link-action" onClick={handleDiscardDraft} disabled={busy}>
                Descartar rascunho
              </button>
            </div>
          ) : null}

          <div className="draft-templates">
            <span className="draft-templates-label">Modelos iniciais</span>
            <div className="draft-template-pills" role="group" aria-label="Modelos iniciais por departamento">
              {DOCUMENT_TEMPLATES.map(template => (
                <button
                  key={template.id}
                  ref={el => {
                    templateButtonRefs.current[template.id] = el;
                  }}
                  type="button"
                  className="draft-template-pill"
                  aria-pressed={selectedTemplateId === template.id}
                  disabled={busy}
                  onClick={() => handleTemplateClick(template)}
                >
                  {template.department}
                </button>
              ))}
            </div>
            {pendingTemplate ? (
              <div className="draft-confirm-prompt" role="alert">
                <span>
                  Substituir o texto atual pelo modelo de <strong>{pendingTemplate.department}</strong>?
                </span>
                <div className="draft-confirm-actions">
                  <button
                    type="button"
                    className="button secondary"
                    onClick={handleCancelPendingTemplate}
                    disabled={busy}
                  >
                    Cancelar
                  </button>
                  <button
                    type="button"
                    className="button"
                    onClick={() => applyTemplate(pendingTemplate, true)}
                    disabled={busy}
                  >
                    Substituir conteúdo
                  </button>
                </div>
              </div>
            ) : null}
          </div>

          <label>
            Título do documento
            <input
              ref={titleInputRef}
              disabled={busy}
              name="title"
              value={title}
              onChange={event => setTitle(event.target.value)}
              maxLength={180}
              required
              placeholder="Ex.: Política de uso de inteligência artificial"
            />
          </label>
          <label>
            Departamento
            <select
              disabled={busy}
              name="department"
              value={department}
              onChange={event => setDepartment(event.target.value)}
            >
              {DOCUMENT_DEPARTMENTS.map(dept => (
                <option key={dept} value={dept}>
                  {dept}
                </option>
              ))}
            </select>
          </label>
          <label>
            Conteúdo
            <textarea
              name="body"
              value={body}
              onChange={event => setBody(event.target.value)}
              disabled={busy}
              rows={17}
              required
              maxLength={50000}
              placeholder="Escreva o conteúdo da minuta. O texto é tratado como conteúdo, sem execução de HTML."
            />
            <span className="field-help">
              <span role="status" aria-live="polite">
                {savedTimeLabel
                  ? `Texto simples · Rascunho salvo localmente às ${savedTimeLabel}`
                  : 'Texto simples · edição disponível enquanto for rascunho'}
              </span>
              <span>{body.length.toLocaleString('pt-BR')} / 50.000</span>
            </span>
          </label>
          {error ? <Notice error>{error}</Notice> : null}
          <div className="editor-actions">
            <small>Salvar cria um rascunho. Nenhuma assinatura ou publicação será realizada nesta etapa.</small>
            <div className="draft-save-actions">
              <span className="draft-shortcut-hint" aria-hidden="true">
                <kbd>Ctrl+S</kbd> / <kbd>Cmd+S</kbd>
              </span>
              <button className="button" disabled={busy || !body.trim()} aria-keyshortcuts="Control+S Meta+S">
                <Save size={17} />
                {busy ? 'Salvando…' : 'Salvar rascunho'}
              </button>
            </div>
          </div>
        </form>
        <aside className="panel">
          <FilePlus2 size={30} className="text-primary" />
          <h2>Do conteúdo à evidência</h2>
          <ol className="flow-list">
            <li>Crie e revise o rascunho.</li>
            <li>Assine o envio para revisão.</li>
            <li>Uma pessoa revisora valida e assina.</li>
            <li>A governança aprova e assina.</li>
            <li>Publique após validar o recibo Rekor.</li>
          </ol>
          <Notice>O digest identifica esta versão exata. Qualquer edição do rascunho gera uma nova revisão.</Notice>
        </aside>
      </div>
    </>
  );
}
