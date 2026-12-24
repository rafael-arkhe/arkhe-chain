'use client';
import { useEffect, useState, useRef } from 'react';
import { Send, Cpu, Trash2, ArrowUpRight, MessageSquareText, Square } from 'lucide-react';
import { api, formatUiError, isAbortError, shouldSubmitAssistantShortcut } from '@/lib/client';
import { PageTitle, Notice, TauBadge, isTau, type Tau } from '@/components/ui';
import { ConfirmDialog } from '@/components/confirm-dialog';
import { CopyButton } from '../../components/copy-button';
const suggestions = ['Ajude a estruturar uma política de uso de IA.', 'Explique a diferença entre integridade e autenticidade.', 'Crie um checklist para revisar uma minuta.', 'Como escrever uma diretriz mais clara?'];
type AssistantResponse = {
  answer: string;
  status?: string;
  requestId?: string;
  tauStatus?: string;
  metacognitionStatus?: string;
  degraded?: boolean;
};
type AssistantMessage = {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  status?: string;
  requestId?: string;
  tauStatus?: Tau;
  metacognitionStatus?: string;
  degraded?: boolean;
};
function rollbackFailedUserTurn(messages: AssistantMessage[], turnId: string): AssistantMessage[] {
  return messages.filter(message => !(message.role === 'user' && message.id === turnId));
}
function resolveAssistantTau(result: AssistantResponse): { tauStatus: Tau; degraded: boolean } {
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
  const [messages, setMessages] = useState<AssistantMessage[]>([]);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [busy, setBusy] = useState(false), [error, setError] = useState(''), [cancelNotice, setCancelNotice] = useState(''), [prompt, setPrompt] = useState('');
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
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    setBusy(true); setError(''); setCancelNotice(''); setPrompt('');
    setMessages(old => [...old, { id: turnId, role: 'user', text: question }]);
    try {
      const result = await api<AssistantResponse>('assistant', { prompt: question }, 'POST', {}, { signal: controller.signal });
      const { tauStatus, degraded } = resolveAssistantTau(result);
      setMessages(old => [...old, {
        id: `${turnId}-assistant`,
        role: 'assistant',
        text: result.answer,
        status: result.status ?? 'UNTRUSTED_PROPOSAL',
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
  return <><PageTitle eyebrow="INTELIGÊNCIA / OLLAMA LOCAL" title="Um apoio para pensar melhor"><span className="tag"><Cpu size={15} />Inferência local</span>{messages.length ? <button ref={clearButtonRef} type="button" className="button secondary" aria-haspopup="dialog" disabled={busy} onClick={() => setConfirmClearOpen(true)}><Trash2 size={15} />Limpar conversa</button> : null}</PageTitle>
    <div className="assistant-layout"><section className="panel chat" aria-label="Conversa com o assistente">
      {!messages.length ? <><div className="chat-intro"><Cpu size={32} /><h2>Por onde vamos começar?</h2><p>Uma ideia, um texto ou uma dúvida. Explore possibilidades com o modelo local e revise cada resposta antes de usá-la.</p></div><div className="prompt-suggestions">{suggestions.map(text => <button key={text} type="button" onClick={() => { setCancelNotice(''); setPrompt(text); promptInput.current?.focus(); }}>{text} <ArrowUpRight size={14} aria-hidden="true" /></button>)}</div></> : null}
      <div aria-live="polite" aria-busy={busy}>{messages.map(message => <article key={message.id} className={'message ' + message.role}><strong>{message.role === 'user' ? 'Você' : 'Ollama · proposta para revisão'}{message.role === 'assistant' ? <> <TauBadge tau={message.tauStatus ?? 'HIPÓTESE'} degraded={message.degraded} data-testid="assistant-tau-badge" /></> : null}</strong>{message.role === 'assistant' && (message.status === 'UNTRUSTED_PROPOSAL' || message.metacognitionStatus === 'unavailable' || !message.status) ? <Notice>Saída não calibrada ({message.status || 'UNTRUSTED_PROPOSAL'}) · metacognição {message.metacognitionStatus === 'unavailable' ? 'indisponível' : message.metacognitionStatus} · revise antes de usar.</Notice> : null}<p>{message.text}</p>{message.role === 'assistant' ? <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 10, marginTop: 12 }}><small>Estado: {message.status ?? 'UNTRUSTED_PROPOSAL'}{message.requestId ? ` · protocolo ${message.requestId}` : ''}</small><CopyButton value={message.text} label="Copiar resposta" copiedLabel="Resposta copiada" ariaLabel="Copiar resposta do assistente" copiedAnnouncement="Resposta do assistente copiada para a área de transferência." failedAnnouncement="Não foi possível copiar a resposta do assistente." /></div> : null}</article>)}{busy ? <div className="thinking" role="status"><span className="spinner" aria-hidden="true" />O modelo está elaborando a resposta…</div> : null}</div>
      {cancelNotice ? <div role="status" aria-live="polite"><Notice>{cancelNotice}</Notice></div> : null}
      {error ? <Notice error>{error} Sua pergunta foi preservada para uma nova tentativa.</Notice> : null}
      <form onSubmit={send}><label className="sr-only" htmlFor="prompt">Sua pergunta</label><textarea ref={promptInput} id="prompt" name="prompt" rows={3} maxLength={8000} value={prompt} onChange={event => setPrompt(event.target.value)} onKeyDown={handlePromptKeyDown} aria-describedby="prompt-shortcut-hint" required disabled={busy} placeholder="Descreva sua ideia ou escreva uma pergunta…" /><div className="composer-actions"><div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}><small>Cada pergunta é independente · {prompt.length.toLocaleString('pt-BR')} / 8.000 caracteres</small><span id="prompt-shortcut-hint" style={{ fontSize: 12, color: 'var(--text-secondary, #334155)', display: 'inline-flex', flexWrap: 'wrap', alignItems: 'center', gap: 4 }}>Enviar com <kbd style={{ fontFamily: 'inherit', fontSize: 11, fontWeight: 600, padding: '1px 5px', borderRadius: 4, border: '1px solid var(--border-control, #64748b)', background: 'var(--surface, #f8fafc)', color: 'var(--text-primary, #0f172a)' }}>Ctrl+Enter</kbd> / <kbd style={{ fontFamily: 'inherit', fontSize: 11, fontWeight: 600, padding: '1px 5px', borderRadius: 4, border: '1px solid var(--border-control, #64748b)', background: 'var(--surface, #f8fafc)', color: 'var(--text-primary, #0f172a)' }}>Cmd+Enter</kbd></span></div><div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>{busy ? <button type="button" className="button secondary" onClick={cancelRequest}><Square size={15} aria-hidden="true" />Cancelar resposta</button> : null}<button className="button" style={{ flexShrink: 0 }} disabled={busy || !prompt.trim()}><Send size={16} />{busy ? 'Elaborando…' : 'Enviar pergunta'}</button></div></div></form>
    </section><aside><section className="panel"><Cpu size={28} className="text-primary" /><h2>Seu modelo. Seu ambiente.</h2><p>As perguntas são processadas pelo Ollama local. O histórico fica apenas nesta página e não é enviado como contexto nas próximas perguntas.</p><Notice>As respostas são propostas. O assistente não assina, aprova, publica nem executa ferramentas.</Notice><p>O primeiro carregamento pode demorar. Se o modelo não estiver disponível, sua pergunta será preservada para tentar novamente.</p></section><section className="trust-note" style={{ marginTop: 20 }}><MessageSquareText size={23} /><h3>Peça algo concreto.</h3><p>Informe o objetivo, o público e o formato esperado. Depois, confira os fatos e adapte o texto ao seu contexto.</p></section></aside></div>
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
