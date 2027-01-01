'use client';
import { useEffect, useState, useRef } from 'react';
import { Send, Cpu, Trash2, ArrowUpRight, MessageSquareText, Square, ShieldAlert } from 'lucide-react';
import { api, formatUiError, isAbortError, shouldSubmitAssistantShortcut } from '@/lib/client';
import {
  ASSISTANT_RUNTIMES,
  type AssistantJcsCitation,
  type AssistantRuntime,
  type AssistantStructuredResponseV1,
} from '@/lib/types';
import { PageTitle, Notice, TauBadge, Digest, isTau, type Tau } from '@/components/ui';
import { ConfirmDialog } from '@/components/confirm-dialog';
import { CopyButton } from '../../components/copy-button';
const suggestions = ['Ajude a estruturar uma política de uso de IA.', 'Explique a diferença entre integridade e autenticidade.', 'Crie um checklist para revisar uma minuta.', 'Como escrever uma diretriz mais clara?'];
const RUNTIME_OPTIONS: readonly AssistantRuntime[] = ['bitllm', 'ollama'];
type AssistantMessage = {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  runtime?: AssistantRuntime;
  endpoint?: string;
  reasoning?: string;
  citations?: readonly AssistantJcsCitation[];
  dpgRejectedUngrounded?: boolean;
  dpgReason?: string;
  status?: string;
  requestId?: string;
  tauStatus?: Tau;
  metacognitionStatus?: string;
  degraded?: boolean;
};
function rollbackFailedUserTurn(messages: AssistantMessage[], turnId: string): AssistantMessage[] {
  return messages.filter(message => !(message.role === 'user' && message.id === turnId));
}
function isDpgS1RejectedUngrounded(
  result: Pick<AssistantStructuredResponseV1, 'dpgStatus' | 'dpgStage' | 'status'>,
): boolean {
  return result.dpgStatus === 'REJECTED_UNGROUNDED' || result.status === 'REJECTED_UNGROUNDED';
}
function normalizeAssistantCitations(
  citations?: readonly AssistantJcsCitation[],
): AssistantJcsCitation[] {
  if (!Array.isArray(citations)) return [];
  const normalized: AssistantJcsCitation[] = [];
  for (const item of citations) {
    if (!item || typeof item !== 'object') continue;
    const id = typeof item.id === 'string' ? item.id.trim() : '';
    if (!id) continue;
    const label = typeof item.label === 'string' && item.label.trim() ? item.label.trim() : undefined;
    const jcsDigest =
      typeof item.jcsDigest === 'string' && item.jcsDigest.trim() ? item.jcsDigest.trim() : undefined;
    const source = typeof item.source === 'string' && item.source.trim() ? item.source.trim() : undefined;
    normalized.push({ id, label, jcsDigest, source });
  }
  return normalized;
}
function resolveAssistantTau(result: AssistantStructuredResponseV1): { tauStatus: Tau; degraded: boolean } {
  if (isDpgS1RejectedUngrounded(result)) {
    return { tauStatus: 'NÃO ENCONTRADO', degraded: true };
  }
  const degraded = Boolean(result.degraded) || result.metacognitionStatus === 'unavailable';
  if (!result.answer?.trim()) {
    return { tauStatus: 'NÃO ENCONTRADO', degraded: true };
  }
  if (result.tauStatus && isTau(result.tauStatus)) {
    return { tauStatus: result.tauStatus, degraded };
  }
  if (result.status === 'UNTRUSTED_PROPOSAL') {
    return { tauStatus: 'HIPÓTESE', degraded };
  }
  return { tauStatus: 'HIPÓTESE', degraded };
}
export default function Assistant() {
  const promptInput = useRef<HTMLTextAreaElement>(null);
  const clearButtonRef = useRef<HTMLButtonElement | null>(null);
  const abortControllerRef = useRef<AbortController | null>(null);
  const turnCounter = useRef(0);
  const [runtime, setRuntime] = useState<AssistantRuntime>('ollama');
  const [messages, setMessages] = useState<AssistantMessage[]>([]);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [busy, setBusy] = useState(false), [error, setError] = useState(''), [cancelNotice, setCancelNotice] = useState(''), [prompt, setPrompt] = useState('');
  const activeRuntime = ASSISTANT_RUNTIMES[runtime];
  useEffect(() => () => {
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
  }, []);
  function cancelRequest() {
    const controller = abortControllerRef.current;
    if (!controller) return;
    controller.abort();
    abortControllerRef.current = null;
  }
  async function send(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const question = prompt.trim();
    if (busy || !question) return;
    const turnId = `turn-${++turnCounter.current}`;
    const selectedRuntime = runtime;
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    setBusy(true); setError(''); setCancelNotice(''); setPrompt('');
    setMessages(old => [...old, { id: turnId, role: 'user', text: question }]);
    try {
      const result = await api<AssistantStructuredResponseV1>('assistant', { prompt: question, runtime: selectedRuntime }, 'POST', {}, { signal: controller.signal });
      const { tauStatus, degraded } = resolveAssistantTau(result);
      const dpgRejectedUngrounded = isDpgS1RejectedUngrounded(result);
      const resolvedRuntime: AssistantRuntime =
        result.runtime === 'bitllm' || result.runtime === 'ollama' ? result.runtime : selectedRuntime;
      const reasoning = typeof result.reasoning === 'string' && result.reasoning.trim() ? result.reasoning.trim() : undefined;
      const citations = normalizeAssistantCitations(result.citations);
      const dpgReason = typeof result.dpgReason === 'string' && result.dpgReason.trim() ? result.dpgReason.trim() : undefined;
      const resolvedText = result.answer?.trim()
        ? result.answer
        : dpgRejectedUngrounded
          ? 'Resposta bloqueada pelo portão DPG · S1 por ausência de lastro verificável.'
          : '';
      setMessages(old => [...old, {
        id: `${turnId}-assistant`,
        role: 'assistant',
        text: resolvedText,
        runtime: resolvedRuntime,
        endpoint: result.endpoint ?? ASSISTANT_RUNTIMES[resolvedRuntime].endpoint,
        reasoning,
        citations,
        dpgRejectedUngrounded,
        dpgReason,
        status: dpgRejectedUngrounded ? 'REJECTED_UNGROUNDED' : (result.status ?? 'UNTRUSTED_PROPOSAL'),
        requestId: result.requestId,
        tauStatus,
        metacognitionStatus: result.metacognitionStatus ?? 'unavailable',
        degraded,
      }]);
    } catch (error) {
      setMessages(old => rollbackFailedUserTurn(old, turnId));
      setPrompt(question);
      if (isAbortError(error)) {
        setError('');
        setCancelNotice('Geração cancelada. Sua pergunta foi preservada para edição.');
        requestAnimationFrame(() => promptInput.current?.focus());
      } else {
        setError(formatUiError(error, 'Não foi possível obter resposta do assistente. Tente novamente.'));
      }
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null;
      }
      setBusy(false);
    }
  }
  function handlePromptKeyDown(event: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (
      !shouldSubmitAssistantShortcut(
        {
          key: event.key,
          ctrlKey: event.ctrlKey,
          metaKey: event.metaKey,
          altKey: event.altKey,
          isComposing: event.nativeEvent.isComposing,
        },
        { busy, prompt },
      )
    ) {
      return;
    }
    event.preventDefault();
    event.currentTarget.form?.requestSubmit();
  }
  return <><PageTitle eyebrow={activeRuntime.eyebrow} title="Um apoio para pensar melhor"><span className="tag"><Cpu size={15} />{activeRuntime.label}</span><div role="group" aria-label="Selecionar runtime de inferência" data-testid="assistant-runtime-selector" style={{ display: 'inline-flex', flexWrap: 'wrap', alignItems: 'center', gap: 6 }}>{RUNTIME_OPTIONS.map(optionId => {
    const option = ASSISTANT_RUNTIMES[optionId];
    const isSelected = runtime === optionId;
    return <button key={optionId} type="button" className={isSelected ? 'button selected' : 'arkhe-control-btn'} aria-pressed={isSelected} disabled={busy} data-testid={`assistant-runtime-${optionId}`} onClick={() => setRuntime(optionId)}>{option.label}</button>;
  })}</div>{messages.length ? <button ref={clearButtonRef} type="button" className="button secondary" aria-haspopup="dialog" disabled={busy} onClick={() => setConfirmClearOpen(true)}><Trash2 size={15} />Limpar conversa</button> : null}</PageTitle>
    <div className="assistant-layout"><section className="panel chat" aria-label="Conversa com o assistente">
      {!messages.length ? <><div className="chat-intro"><Cpu size={32} /><h2>Por onde vamos começar?</h2><p>Uma ideia, um texto ou uma dúvida. Explore possibilidades com o modelo local ({activeRuntime.label}) e revise cada resposta antes de usá-la.</p></div><div className="prompt-suggestions">{suggestions.map(text => <button key={text} type="button" onClick={() => { setCancelNotice(''); setPrompt(text); promptInput.current?.focus(); }}>{text} <ArrowUpRight size={14} aria-hidden="true" /></button>)}</div></> : null}
      <div aria-live="polite" aria-busy={busy}>{messages.map(message => {
        const messageRuntime = message.runtime ? ASSISTANT_RUNTIMES[message.runtime] : ASSISTANT_RUNTIMES.ollama;
        return <article key={message.id} className={'message ' + message.role}><strong>{message.role === 'user' ? 'Você' : messageRuntime.speakerLabel}{message.role === 'assistant' ? <> <TauBadge tau={message.tauStatus ?? 'HIPÓTESE'} degraded={message.degraded} data-testid="assistant-tau-badge" /></> : null}</strong>{message.role === 'assistant' && message.dpgRejectedUngrounded ? <div role="alert" data-testid="assistant-dpg-s1-banner"><Notice error><ShieldAlert size={15} aria-hidden="true" /><strong>DPG · S1 REJECTED_UNGROUNDED</strong> — Resposta bloqueada por ausência de lastro verificável (fail-closed).{message.dpgReason ? ` Motivo: ${message.dpgReason}` : ''}</Notice></div> : null}{message.role === 'assistant' && !message.dpgRejectedUngrounded && (message.status === 'UNTRUSTED_PROPOSAL' || message.metacognitionStatus === 'unavailable' || !message.status) ? <Notice>Saída não calibrada ({message.status || 'UNTRUSTED_PROPOSAL'}) · metacognição {message.metacognitionStatus === 'unavailable' ? 'indisponível' : message.metacognitionStatus} · revise antes de usar.</Notice> : null}{message.role === 'assistant' && message.reasoning ? <details data-testid="assistant-reasoning" style={{ marginTop: 10, padding: '8px 12px', borderRadius: 8, border: '1px solid var(--arkhe-input-border)', background: 'var(--surface)' }}><summary style={{ cursor: 'pointer', fontWeight: 600 }}>Raciocínio do modelo (reasoning)</summary><p style={{ whiteSpace: 'pre-wrap', marginTop: 8 }}>{message.reasoning}</p></details> : null}<p>{message.text}</p>{message.role === 'assistant' && message.citations && message.citations.length > 0 ? <div role="group" data-testid="assistant-jcs-citations" aria-label="Citações JCS" style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8, marginTop: 10 }}>{message.citations.map(citation => <span key={citation.id} className="tag" data-testid="assistant-jcs-citation"><span>JCS · {citation.label ?? citation.id}</span>{citation.jcsDigest ? <Digest value={citation.jcsDigest} compact /> : null}</span>)}</div> : null}{message.role === 'assistant' ? <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 10, marginTop: 12 }}><small>Estado: {message.status ?? 'UNTRUSTED_PROPOSAL'} · runtime {messageRuntime.label}{message.requestId ? ` · protocolo ${message.requestId}` : ''}</small><CopyButton value={message.text} label="Copiar resposta" copiedLabel="Resposta copiada" ariaLabel="Copiar resposta do assistente" copiedAnnouncement="Resposta do assistente copiada para a área de transferência." failedAnnouncement="Não foi possível copiar a resposta do assistente." /></div> : null}</article>;
      })}{busy ? <div className="thinking" role="status"><span className="spinner" aria-hidden="true" />O modelo ({activeRuntime.label}) está elaborando a resposta…</div> : null}</div>
      {cancelNotice ? <div role="status" aria-live="polite"><Notice>{cancelNotice}</Notice></div> : null}
      {error ? <Notice error>{error} Sua pergunta foi preservada para uma nova tentativa.</Notice> : null}
      <form onSubmit={send}><label className="sr-only" htmlFor="prompt">Sua pergunta</label><textarea ref={promptInput} id="prompt" name="prompt" rows={3} maxLength={8000} value={prompt} onChange={event => setPrompt(event.target.value)} onKeyDown={handlePromptKeyDown} aria-describedby="prompt-shortcut-hint" required disabled={busy} placeholder="Descreva sua ideia ou escreva uma pergunta…" /><div className="composer-actions"><div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}><small>Cada pergunta é independente · resposta JSON estruturada ({activeRuntime.label}) · {prompt.length.toLocaleString('pt-BR')} / 8.000 caracteres</small><span id="prompt-shortcut-hint" style={{ fontSize: 12, color: 'var(--text-secondary)', display: 'inline-flex', flexWrap: 'wrap', alignItems: 'center', gap: 4 }}>Enviar com <kbd style={{ fontFamily: 'inherit', fontSize: 11, fontWeight: 600, padding: '1px 5px', borderRadius: 4, border: '1px solid var(--border-control)', background: 'var(--surface)', color: 'var(--text-primary)' }}>Ctrl+Enter</kbd> / <kbd style={{ fontFamily: 'inherit', fontSize: 11, fontWeight: 600, padding: '1px 5px', borderRadius: 4, border: '1px solid var(--border-control)', background: 'var(--surface)', color: 'var(--text-primary)' }}>Cmd+Enter</kbd></span></div><div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>{busy ? <button type="button" className="button secondary" onClick={cancelRequest}><Square size={15} aria-hidden="true" />Cancelar resposta</button> : null}<button className="button" style={{ flexShrink: 0 }} disabled={busy || !prompt.trim()}><Send size={16} />{busy ? 'Elaborando…' : 'Enviar pergunta'}</button></div></div></form>
    </section><aside><section className="panel"><Cpu size={28} className="text-primary" /><h2>Seu modelo. Seu ambiente.</h2><p>As perguntas são processadas em resposta JSON estruturada pelo runtime selecionado ({activeRuntime.label}). O histórico fica apenas nesta página e não é enviado como contexto nas próximas perguntas.</p><Notice>As respostas são propostas. O assistente não assina, aprova, publica nem executa ferramentas. Saídas sem lastro sob o portão DPG · S1 são marcadas como REJECTED_UNGROUNDED.</Notice><p>O primeiro carregamento pode demorar. Se o modelo não estiver disponível, sua pergunta será preservada para tentar novamente.</p></section><section className="trust-note" style={{ marginTop: 20 }}><MessageSquareText size={23} /><h3>Peça algo concreto.</h3><p>Informe o objetivo, o público e o formato esperado. Depois, confira os fatos, as citações JCS e adapte o texto ao seu contexto.</p></section></aside></div>
    <ConfirmDialog
      id="assistente-clear-confirm-dialog"
      open={confirmClearOpen}
      onOpenChange={setConfirmClearOpen}
      eyebrow="CONFIRMAÇÃO DE LIMPEZA"
      title="Limpar conversa atual"
      description="O histórico local exibido nesta página será removido."
      details={[{ label: 'Mensagens na página', value: String(messages.length) }]}
      warning="Esta ação remove todo o histórico local desta página e não pode ser desfeita."
      confirmLabel="Confirmar limpeza"
      tone="danger"
      returnFocusTo={clearButtonRef}
      fallbackFocusRef={promptInput}
      onConfirm={() => {
        setMessages([]);
        setError('');
        setCancelNotice('');
        setConfirmClearOpen(false);
      }}
    />
  </>;
}
