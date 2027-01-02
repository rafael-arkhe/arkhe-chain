'use client';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  ArrowUpRight,
  Cpu,
  GitBranch,
  Link2,
  Send,
  ShieldAlert,
  Square,
  Trash2,
  Wrench,
} from 'lucide-react';
import { formatUiError, isAbortError, shouldSubmitAssistantShortcut } from '@/lib/client';
import {
  buildCitationEvidencePayload,
  canDispatchCognitivePrompt,
  COGNITIVE_RUNTIME_IDS,
  COGNITIVE_RUNTIMES,
  consumeCognitiveSseStream,
  createInitialRuntimeHealthMap,
  createInitialTurnState,
  filterWormGraphEdges,
  formatCompactDigest,
  reduceCognitiveStreamState,
  type CognitiveCitationEvidencePayload,
  type CognitiveCitationEvent,
  type CognitiveDpgRejectEvent,
  type CognitiveRuntimeHealth,
  type CognitiveRuntimeId,
  type CognitiveRuntimeSelection,
  type CognitiveToolCallEvent,
  type CognitiveWormGraphEdgeEvent,
  type CognitiveWormGraphPolarity,
} from '@/lib/cognitive-stream';
import { PageTitle, Notice, TauBadge, isTau, type Tau } from '@/components/ui';
import { ConfirmDialog } from '@/components/confirm-dialog';
import { SlideOverDialog } from '@/components/slide-over-dialog';
import { CopyButton } from '../../components/copy-button';

const suggestions = [
  'Ajude a estruturar uma política de uso de IA.',
  'Explique a diferença entre integridade e autenticidade.',
  'Crie um checklist para revisar uma minuta.',
  'Como escrever uma diretriz mais clara?',
];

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
  runtime?: CognitiveRuntimeId;
  reasoning?: string;
  toolCalls?: readonly CognitiveToolCallEvent[];
  citations?: readonly CognitiveCitationEvent[];
  dpgReject?: CognitiveDpgRejectEvent | null;
  wormgraphEdges?: readonly CognitiveWormGraphEdgeEvent[];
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
  const evidenceTriggerRef = useRef<HTMLButtonElement | null>(null);
  const abortControllerRef = useRef<AbortController | null>(null);
  const turnCounter = useRef(0);

  const [messages, setMessages] = useState<AssistantMessage[]>([]);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [cancelNotice, setCancelNotice] = useState('');
  const [prompt, setPrompt] = useState('');

  // Default fail-closed: exige seleção explícita do runtime local + health check saudável
  const [selectedRuntime, setSelectedRuntime] = useState<CognitiveRuntimeSelection>(null);
  const [runtimeHealth, setRuntimeHealth] = useState<Record<CognitiveRuntimeId, CognitiveRuntimeHealth>>(
    () => createInitialRuntimeHealthMap(),
  );

  // Inspetor de evidência (agi-evidence-inspector) acionado por citações JCS clicáveis
  const [activeEvidence, setActiveEvidence] = useState<CognitiveCitationEvidencePayload | null>(null);
  const [evidenceCopyFeedback, setEvidenceCopyFeedback] = useState<{ kind: 'ok' | 'err'; message: string } | null>(null);

  // Aba/gaveta WormGraph (NEG) + Timeline Causal JCS (RFC 8785)
  const [causalDrawerTab, setCausalDrawerTab] = useState<'wormgraph' | 'timeline'>('wormgraph');
  const [wormPolarityFilter, setWormPolarityFilter] = useState<'ALL' | CognitiveWormGraphPolarity>('NEG');

  useEffect(() => () => {
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
  }, []);

  const dispatchAllowed = canDispatchCognitivePrompt(selectedRuntime, runtimeHealth);

  const allWormEdges = useMemo(
    () => messages.flatMap(message => message.wormgraphEdges ?? []),
    [messages],
  );
  const filteredWormEdges = useMemo(
    () => filterWormGraphEdges(allWormEdges, wormPolarityFilter),
    [allWormEdges, wormPolarityFilter],
  );
  const allCitations = useMemo(
    () => messages.flatMap(message => message.citations ?? []),
    [messages],
  );

  async function checkRuntimeHealth(runtime: CognitiveRuntimeId) {
    setRuntimeHealth(prev => ({
      ...prev,
      [runtime]: {
        ...prev[runtime],
        status: 'checking',
        detailPtBr: `Verificando saúde em ${COGNITIVE_RUNTIMES[runtime].healthUrl}…`,
      },
    }));
    try {
      const response = await fetch(`/api/assistant?health=1&runtime=${encodeURIComponent(runtime)}`, {
        method: 'GET',
        cache: 'no-store',
      });
      const payload = (await response.json().catch(() => null)) as
        | { healthy?: boolean; detailPtBr?: string; checkedAtUtc?: string; endpointUrl?: string }
        | null;
      const healthy = response.ok && payload?.healthy === true;
      setRuntimeHealth(prev => ({
        ...prev,
        [runtime]: {
          status: healthy ? 'healthy' : 'unhealthy',
          checkedAtUtc: payload?.checkedAtUtc ?? new Date().toISOString(),
          endpointUrl: payload?.endpointUrl ?? COGNITIVE_RUNTIMES[runtime].healthUrl,
          detailPtBr:
            payload?.detailPtBr ??
            (healthy
              ? `Runtime local ativo em ${COGNITIVE_RUNTIMES[runtime].baseUrl}.`
              : `Runtime indisponível em ${COGNITIVE_RUNTIMES[runtime].baseUrl} (fail-closed).`),
        },
      }));
    } catch {
      setRuntimeHealth(prev => ({
        ...prev,
        [runtime]: {
          status: 'unhealthy',
          checkedAtUtc: new Date().toISOString(),
          endpointUrl: COGNITIVE_RUNTIMES[runtime].healthUrl,
          detailPtBr: `Falha ao verificar ${COGNITIVE_RUNTIMES[runtime].baseUrl} (fail-closed).`,
        },
      }));
    }
  }

  function handleSelectRuntime(runtime: CognitiveRuntimeId) {
    setSelectedRuntime(runtime);
    setError('');
    void checkRuntimeHealth(runtime);
  }

  function cancelRequest() {
    const controller = abortControllerRef.current;
    if (!controller) return;
    controller.abort();
    abortControllerRef.current = null;
  }

  function openEvidenceInspector(
    citation: CognitiveCitationEvent,
    requestId?: string,
    triggerEl?: HTMLButtonElement | null,
  ) {
    evidenceTriggerRef.current = triggerEl ?? null;
    setEvidenceCopyFeedback(null);
    setActiveEvidence(buildCitationEvidencePayload(citation, requestId));
  }

  async function send(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const question = prompt.trim();
    if (busy || !question) return;
    if (!selectedRuntime || !canDispatchCognitivePrompt(selectedRuntime, runtimeHealth)) {
      setError('Selecione explicitamente um runtime local saudável (BitLLM 127.0.0.1:7778 ou Ollama local) antes de enviar.');
      return;
    }

    const turnId = `turn-${++turnCounter.current}`;
    const assistantMsgId = `${turnId}-assistant`;
    const activeRuntime = selectedRuntime;
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;

    setBusy(true);
    setError('');
    setCancelNotice('');
    setPrompt('');
    setMessages(old => [...old, { id: turnId, role: 'user', text: question }]);

    let turnState = createInitialTurnState(activeRuntime);
    let assistantInserted = false;

    const syncAssistantMessage = (finalized: boolean) => {
      const result: AssistantResponse = {
        answer: turnState.output,
        status: turnState.dpgReject ? 'REJECTED_UNGROUNDED' : 'UNTRUSTED_PROPOSAL',
        tauStatus: turnState.dpgReject ? 'NÃO ENCONTRADO' : 'HIPÓTESE',
        metacognitionStatus: 'unavailable',
        degraded: Boolean(turnState.dpgReject) || turnState.citations.length === 0,
      };
      const { tauStatus, degraded } = resolveAssistantTau(result);
      const nextMessage: AssistantMessage = {
        id: assistantMsgId,
        role: 'assistant',
        runtime: activeRuntime,
        text: turnState.output,
        reasoning: turnState.reasoning,
        toolCalls: turnState.toolCalls,
        citations: turnState.citations,
        dpgReject: turnState.dpgReject,
        wormgraphEdges: turnState.wormgraphEdges,
        status: result.status ?? 'UNTRUSTED_PROPOSAL',
        requestId: result.requestId ?? turnId,
        tauStatus: finalized ? tauStatus : 'HIPÓTESE',
        metacognitionStatus: result.metacognitionStatus ?? 'unavailable',
        degraded,
      };
      setMessages(old => {
        if (!assistantInserted) {
          assistantInserted = true;
          return [...old, nextMessage];
        }
        return old.map(item => (item.id === assistantMsgId ? nextMessage : item));
      });
    };

    try {
      const response = await fetch('/api/assistant', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'text/event-stream',
        },
        body: JSON.stringify({
          prompt: question,
          runtime: activeRuntime,
          stream: true,
        }),
        signal: controller.signal,
      });

      if (!response.ok) {
        const failurePayload = (await response.json().catch(() => null)) as { error?: string } | null;
        throw new Error(
          failurePayload?.error || `Falha no fluxo SSE do Composer Cognitivo (HTTP ${response.status}).`,
        );
      }

      if (!response.body) {
        throw new Error('Resposta sem ReadableStream SSE disponível (fail-closed).');
      }

      await consumeCognitiveSseStream(
        response.body,
        streamEvent => {
          turnState = reduceCognitiveStreamState(turnState, streamEvent);
          syncAssistantMessage(false);
        },
        controller.signal,
      );

      syncAssistantMessage(true);
    } catch (error) {
      setMessages(old => rollbackFailedUserTurn(old, turnId));
      setMessages(old => old.filter(m => m.id !== assistantMsgId));
      setPrompt(question);
      if (isAbortError(error)) {
        setError('');
        setCancelNotice('Geração cancelada. Sua pergunta foi preservada para edição.');
        requestAnimationFrame(() => promptInput.current?.focus());
      } else {
        setError(formatUiError(error, 'Não foi possível obter resposta do Composer Cognitivo. Tente novamente.'));
      }
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null;
      }
      setBusy(false);
    }
  }

  function handlePromptKeyDown(event: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (!dispatchAllowed) return;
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

  return (
    <>
      <PageTitle eyebrow="COMPOSER COGNITIVO · STREAMING TIPADO" title="Composer Cognitivo Local">
        <span className="tag" data-testid="composer-runtime-tag">
          <Cpu size={15} aria-hidden="true" />
          {selectedRuntime ? COGNITIVE_RUNTIMES[selectedRuntime].shortLabel : 'Runtime não selecionado (fail-closed)'}
        </span>
        {messages.length ? <button ref={clearButtonRef} type="button" className="button secondary" aria-haspopup="dialog" disabled={busy} onClick={() => setConfirmClearOpen(true)}><Trash2 size={15} aria-hidden="true" />Limpar conversa</button> : null}
      </PageTitle>

      <div className="assistant-layout">
        <section className="panel chat" aria-label="Composer Cognitivo com streaming tipado">
          {/* Seletor explícito de runtime local (fail-closed por padrão) */}
          <fieldset
            data-testid="cognitive-runtime-selector"
            style={{
              border: '1px solid var(--arkhe-border-strong, #64748b)',
              borderRadius: 8,
              padding: '12px 14px',
              marginBottom: 16,
              background: 'var(--surface)',
            }}
          >
            <legend style={{ fontSize: 12, fontWeight: 700, padding: '0 6px' }}>
              Runtime local obrigatório (fail-closed · somente loopback)
            </legend>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
              {COGNITIVE_RUNTIME_IDS.map(runtimeId => {
                const descriptor = COGNITIVE_RUNTIMES[runtimeId];
                const health = runtimeHealth[runtimeId];
                const isSelected = selectedRuntime === runtimeId;
                return (
                  <div
                    key={runtimeId}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 8,
                      padding: '6px 10px',
                      borderRadius: 6,
                      border: isSelected
                        ? '2px solid var(--accent, var(--arkhe-primary))'
                        : '1px solid var(--arkhe-border-strong, #64748b)',
                    }}
                  >
                    <button
                      type="button"
                      className={isSelected ? 'button' : 'button secondary'}
                      aria-pressed={isSelected}
                      data-testid={`runtime-option-${runtimeId}`}
                      disabled={busy}
                      onClick={() => handleSelectRuntime(runtimeId)}
                    >
                      <Cpu size={14} aria-hidden="true" />
                      {descriptor.label}
                    </button>
                    <span
                      data-testid={`runtime-health-${runtimeId}`}
                      style={{ fontSize: 12, fontVariantNumeric: 'tabular-nums' }}
                    >
                      {health.status === 'healthy'
                        ? 'Saudável'
                        : health.status === 'checking'
                          ? 'Verificando…'
                          : health.status === 'unhealthy'
                            ? 'Indisponível'
                            : 'Não verificado'}
                    </span>
                  </div>
                );
              })}
              {selectedRuntime ? (
                <button
                  type="button"
                  className="button secondary"
                  data-testid="runtime-recheck-health-btn"
                  disabled={busy}
                  onClick={() => void checkRuntimeHealth(selectedRuntime)}
                >
                  <Activity size={14} aria-hidden="true" />
                  Verificar saúde
                </button>
              ) : null}
            </div>
            <p style={{ margin: '8px 0 0', fontSize: 12, color: 'var(--text-secondary)' }} role="status" aria-live="polite">
              {selectedRuntime
                ? runtimeHealth[selectedRuntime].detailPtBr
                : 'Nenhum runtime selecionado. Escolha BitLLM (127.0.0.1:7778) ou Ollama local e aguarde o health check para habilitar o envio.'}
            </p>
          </fieldset>

          {!messages.length ? (
            <>
              <div className="chat-intro">
                <Cpu size={32} aria-hidden="true" />
                <h2>Streaming tipado com verificação epistêmica</h2>
                <p>
                  Raciocínio colapsável separado, citações verificáveis RFC 8785 JCS, bloqueio DPG S1 e trilha WormGraph (NEG).
                </p>
              </div>
              <div className="prompt-suggestions">
                {suggestions.map(text => (
                  <button
                    key={text}
                    type="button"
                    onClick={() => {
                      setCancelNotice('');
                      setPrompt(text);
                      promptInput.current?.focus();
                    }}
                  >
                    {text} <ArrowUpRight size={14} aria-hidden="true" />
                  </button>
                ))}
              </div>
            </>
          ) : null}

          <div aria-live="polite" aria-busy={busy}>
            {messages.map(message => (
              <article key={message.id} className={'message ' + message.role}>
                <strong>
                  {message.role === 'user'
                    ? 'Você'
                    : `${message.runtime ? COGNITIVE_RUNTIMES[message.runtime].shortLabel : 'Composer'} · proposta para revisão`}
                  {message.role === 'assistant' ? (
                    <>
                      {' '}
                      <TauBadge
                        tau={message.tauStatus ?? 'HIPÓTESE'}
                        degraded={message.degraded}
                        data-testid="assistant-tau-badge"
                      />
                    </>
                  ) : null}
                </strong>

                {/* Banner vermelho fail-closed em DPG · S1 REJECTED_UNGROUNDED */}
                {message.role === 'assistant' && message.dpgReject ? (
                  <div
                    role="alert"
                    data-testid="dpg-s1-reject-banner"
                    style={{
                      marginTop: 10,
                      marginBottom: 10,
                      padding: '10px 12px',
                      borderRadius: 6,
                      border: '1px solid var(--danger)',
                      background: 'var(--status-error-bg)',
                      color: 'var(--status-error-fg)',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 700 }}>
                      <AlertOctagon size={16} aria-hidden="true" />
                      <span>DPG · S1 {message.dpgReject.code}</span>
                    </div>
                    <p style={{ margin: '6px 0 0', color: 'var(--status-error-fg)' }}>{message.dpgReject.reason_pt_br}</p>
                  </div>
                ) : null}

                {message.role === 'assistant' &&
                (message.status === 'UNTRUSTED_PROPOSAL' ||
                  message.metacognitionStatus === 'unavailable' ||
                  !message.status) ? (
                  <Notice>
                    Saída não calibrada ({message.status || 'UNTRUSTED_PROPOSAL'}) · metacognição{' '}
                    {message.metacognitionStatus === 'unavailable'
                      ? 'indisponível'
                      : message.metacognitionStatus}{' '}
                    · revise antes de usar.
                  </Notice>
                ) : null}

                {/* Raciocínio separado em <details> colapsável */}
                {message.role === 'assistant' && message.reasoning ? (
                  <details
                    data-testid="composer-reasoning-details"
                    style={{
                      marginTop: 10,
                      marginBottom: 10,
                      padding: '8px 10px',
                      borderRadius: 6,
                      border: '1px solid var(--arkhe-border-strong, #64748b)',
                      background: 'var(--surface)',
                    }}
                  >
                    <summary style={{ cursor: 'pointer', fontWeight: 600, fontSize: 13 }}>
                      Raciocínio estruturado (trilha colapsável separada)
                    </summary>
                    <p style={{ margin: '8px 0 0', fontSize: 13, whiteSpace: 'pre-wrap' }}>
                      {message.reasoning}
                    </p>
                  </details>
                ) : null}

                {/* Chamadas de ferramenta (tool_call) */}
                {message.role === 'assistant' && message.toolCalls && message.toolCalls.length > 0 ? (
                  <ul
                    data-testid="composer-tool-calls"
                    style={{ listStyle: 'none', padding: 0, margin: '8px 0', display: 'flex', flexWrap: 'wrap', gap: 6 }}
                  >
                    {message.toolCalls.map(tc => (
                      <li
                        key={tc.call_id}
                        style={{
                          fontSize: 12,
                          padding: '3px 8px',
                          borderRadius: 4,
                          border: '1px solid var(--arkhe-border-strong, #64748b)',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: 6,
                        }}
                      >
                        <Wrench size={12} aria-hidden="true" />
                        <span>
                          {tc.tool_name} · {tc.status}
                        </span>
                      </li>
                    ))}
                  </ul>
                ) : null}

                {message.text ? <p>{message.text}</p> : null}

                {/* Selo inline de citações verificáveis (clicáveis para abrir agi-evidence-inspector) */}
                {message.role === 'assistant' && message.citations && message.citations.length > 0 ? (
                  <div
                    data-testid="composer-citations-list"
                    style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 10 }}
                  >
                    {message.citations.map(citation => (
                      <button
                        key={`${citation.jcs_sha256}-${citation.source_uri}`}
                        type="button"
                        className="button secondary"
                        data-testid="composer-citation-badge"
                        onClick={event => openEvidenceInspector(citation, message.requestId, event.currentTarget)}
                        style={{ fontSize: 12, padding: '4px 10px' }}
                      >
                        <Link2 size={13} aria-hidden="true" />
                        <span>
                          {citation.label || citation.source_uri} · {citation.signature_status} ·{' '}
                          <code>{formatCompactDigest(citation.jcs_sha256)}</code>
                        </span>
                      </button>
                    ))}
                  </div>
                ) : null}

                {message.role === 'assistant' ? (
                  <div
                    style={{
                      display: 'flex',
                      flexWrap: 'wrap',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 10,
                      marginTop: 12,
                    }}
                  >
                    <small>
                      Estado: {message.status ?? 'UNTRUSTED_PROPOSAL'}
                      {message.requestId ? ` · protocolo ${message.requestId}` : ''}
                    </small>
                    <CopyButton
                      value={message.text}
                      label="Copiar resposta"
                      copiedLabel="Resposta copiada"
                      ariaLabel="Copiar resposta do assistente"
                      copiedAnnouncement="Resposta do assistente copiada para a área de transferência."
                      failedAnnouncement="Não foi possível copiar a resposta do assistente."
                    />
                  </div>
                ) : null}
              </article>
            ))}
            {busy ? (
              <div className="thinking" role="status">
                <span className="spinner" aria-hidden="true" />
                Recebendo eventos tipados SSE…
              </div>
            ) : null}
          </div>

          {cancelNotice ? <div role="status" aria-live="polite"><Notice>{cancelNotice}</Notice></div> : null}
          {error ? <Notice error>{error} Sua pergunta foi preservada para uma nova tentativa.</Notice> : null}

          <form onSubmit={send}>
            <label className="sr-only" htmlFor="prompt">
              Sua pergunta
            </label>
            <textarea
              ref={promptInput}
              id="prompt"
              name="prompt"
              rows={3}
              maxLength={8000}
              value={prompt}
              onChange={event => setPrompt(event.target.value)}
              onKeyDown={handlePromptKeyDown}
              aria-describedby="prompt-shortcut-hint"
              required
              disabled={busy}
              placeholder="Descreva sua ideia ou escreva uma pergunta…"
            />
            <div className="composer-actions">
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                <small>
                  Cada pergunta é independente · {prompt.length.toLocaleString('pt-BR')} / 8.000 caracteres
                </small>
                <span
                  id="prompt-shortcut-hint"
                  style={{
                    fontSize: 12,
                    color: 'var(--text-secondary)',
                    display: 'inline-flex',
                    flexWrap: 'wrap',
                    alignItems: 'center',
                    gap: 4,
                  }}
                >
                  Enviar com{' '}
                  <kbd
                    style={{
                      fontFamily: 'inherit',
                      fontSize: 11,
                      fontWeight: 600,
                      padding: '1px 5px',
                      borderRadius: 4,
                      border: '1px solid var(--border-control)',
                      background: 'var(--surface)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    Ctrl+Enter
                  </kbd>{' '}
                  /{' '}
                  <kbd
                    style={{
                      fontFamily: 'inherit',
                      fontSize: 11,
                      fontWeight: 600,
                      padding: '1px 5px',
                      borderRadius: 4,
                      border: '1px solid var(--border-control)',
                      background: 'var(--surface)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    Cmd+Enter
                  </kbd>
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
                {busy ? <button type="button" className="button secondary" onClick={cancelRequest}><Square size={15} aria-hidden="true" />Cancelar resposta</button> : null}
                <button
                  className="button"
                  style={{ flexShrink: 0 }}
                  data-testid="composer-submit-btn"
                  disabled={busy || !dispatchAllowed || !prompt.trim()}
                >
                  <Send size={16} aria-hidden="true" />
                  {busy ? 'Transmitindo…' : 'Enviar pergunta'}
                </button>
              </div>
            </div>
          </form>
        </section>

        <aside>
          {/* Aba/gaveta WormGraph (NEG) + Timeline Causal JCS (RFC 8785) */}
          <section className="panel" data-testid="wormgraph-causal-panel" aria-label="WormGraph (NEG) e Timeline Causal JCS (RFC 8785)">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
              <GitBranch size={20} aria-hidden="true" />
              <h2 style={{ margin: 0, fontSize: 16 }}>WormGraph (NEG) + Timeline Causal JCS (RFC 8785)</h2>
            </div>

            <div role="tablist" aria-label="Abas de auditoria causal" style={{ display: 'flex', gap: 6, marginBottom: 12 }}>
              <button
                type="button"
                role="tab"
                id="tab-wormgraph-neg"
                aria-selected={causalDrawerTab === 'wormgraph'}
                aria-controls="panel-wormgraph-neg"
                className={causalDrawerTab === 'wormgraph' ? 'button' : 'button secondary'}
                onClick={() => setCausalDrawerTab('wormgraph')}
              >
                WormGraph ({allWormEdges.length})
              </button>
              <button
                type="button"
                role="tab"
                id="tab-timeline-jcs"
                aria-selected={causalDrawerTab === 'timeline'}
                aria-controls="panel-timeline-jcs"
                className={causalDrawerTab === 'timeline' ? 'button' : 'button secondary'}
                onClick={() => setCausalDrawerTab('timeline')}
              >
                Timeline JCS ({allCitations.length})
              </button>
            </div>

            {causalDrawerTab === 'wormgraph' ? (
              <div id="panel-wormgraph-neg" role="tabpanel" aria-labelledby="tab-wormgraph-neg">
                <div style={{ display: 'flex', gap: 6, marginBottom: 10 }}>
                  {(['NEG', 'POS', 'ALL'] as const).map(pol => (
                    <button
                      key={pol}
                      type="button"
                      className={wormPolarityFilter === pol ? 'button' : 'button secondary'}
                      aria-pressed={wormPolarityFilter === pol}
                      data-testid={`wormgraph-filter-${pol}`}
                      onClick={() => setWormPolarityFilter(pol)}
                      style={{ fontSize: 12, padding: '4px 8px' }}
                    >
                      {pol === 'ALL' ? 'Todos' : pol}
                    </button>
                  ))}
                </div>
                {filteredWormEdges.length === 0 ? (
                  <p style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
                    Nenhuma aresta WormGraph ({wormPolarityFilter}) registrada nesta sessão.
                  </p>
                ) : (
                  <ul style={{ listStyle: 'none', padding: 0, margin: 0, display: 'grid', gap: 8 }}>
                    {filteredWormEdges.map(edge => (
                      <li
                        key={`${edge.node_id}-${edge.parent_jcs_sha256}`}
                        data-testid={`wormgraph-edge-${edge.polarity}`}
                        style={{
                          padding: '8px 10px',
                          borderRadius: 6,
                          border: edge.polarity === 'NEG' ? '1px solid var(--danger)' : '1px solid var(--arkhe-border-strong, #64748b)',
                          fontSize: 12,
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 700 }}>
                          <span>{edge.node_id}</span>
                          <span>{edge.polarity}</span>
                        </div>
                        <div style={{ fontFamily: 'monospace', marginTop: 4 }}>
                          pai: {formatCompactDigest(edge.parent_jcs_sha256)}
                        </div>
                        {edge.label_pt_br ? <p style={{ margin: '4px 0 0' }}>{edge.label_pt_br}</p> : null}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ) : (
              <div id="panel-timeline-jcs" role="tabpanel" aria-labelledby="tab-timeline-jcs">
                {allCitations.length === 0 ? (
                  <p style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
                    Nenhuma evidência RFC 8785 JCS registrada nesta sessão.
                  </p>
                ) : (
                  <ol style={{ paddingLeft: 18, margin: 0, display: 'grid', gap: 8 }}>
                    {allCitations.map(citation => (
                      <li key={`${citation.jcs_sha256}-${citation.source_uri}`} style={{ fontSize: 12 }}>
                        <div>
                          <strong>{citation.source_uri}</strong> · {citation.signature_status}
                        </div>
                        <div style={{ fontFamily: 'monospace' }}>{formatCompactDigest(citation.jcs_sha256)}</div>
                      </li>
                    ))}
                  </ol>
                )}
              </div>
            )}
          </section>

          <section className="trust-note" style={{ marginTop: 20 }}>
            <ShieldAlert size={23} aria-hidden="true" />
            <h3>Loopback local e fail-closed</h3>
            <p>
              Somente runtimes locais (127.0.0.1:7778 BitLLM ou Ollama local) com health check ativo podem transmitir eventos tipados.
            </p>
          </section>
        </aside>
      </div>

      {/* Modal agi-evidence-inspector para citações JCS clicáveis */}
      <SlideOverDialog
        id="agi-evidence-inspector"
        open={activeEvidence !== null}
        onOpenChange={open => {
          if (!open) setActiveEvidence(null);
        }}
        eyebrow="RFC 8785 JCS · CITAÇÃO VERIFICÁVEL"
        title="Inspetor de Evidência AGI"
        description="Inspeção determinística da citação JCS emitida no fluxo CognitiveStreamEventV1."
        returnFocusTo={evidenceTriggerRef}
      >
        {activeEvidence ? (
          <div style={{ display: 'grid', gap: 12 }}>
            <dl>
              <div>
                <dt>Origem (source_uri)</dt>
                <dd style={{ fontFamily: 'monospace' }}>{activeEvidence.source_uri}</dd>
              </div>
              <div>
                <dt>Digest SHA-256 (JCS)</dt>
                <dd style={{ fontFamily: 'monospace', wordBreak: 'break-all' }}>{activeEvidence.jcs_sha256}</dd>
              </div>
              <div>
                <dt>Status de assinatura</dt>
                <dd>{activeEvidence.signature_status}</dd>
              </div>
              <div>
                <dt>Runtime</dt>
                <dd>{activeEvidence.runtime}</dd>
              </div>
            </dl>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <CopyButton
                value={activeEvidence.canonical_json}
                label="Copiar recibo JCS"
                copiedLabel="Recibo JCS copiado"
                ariaLabel="Copiar recibo JCS da citação"
                copiedAnnouncement="Recibo JCS copiado para a área de transferência."
                failedAnnouncement="Não foi possível copiar o recibo JCS."
                onCopySuccess={() =>
                  setEvidenceCopyFeedback({ kind: 'ok', message: 'Recibo JCS copiado para a área de transferência.' })
                }
                onCopyError={() =>
                  setEvidenceCopyFeedback({ kind: 'err', message: 'Não foi possível copiar o recibo JCS.' })
                }
              />
            </div>
            {evidenceCopyFeedback ? (
              <Notice error={evidenceCopyFeedback.kind === 'err'}>{evidenceCopyFeedback.message}</Notice>
            ) : null}
            <pre
              style={{
                padding: 10,
                borderRadius: 6,
                background: 'var(--surface)',
                border: '1px solid var(--arkhe-border-strong, #64748b)',
                fontSize: 12,
                overflowX: 'auto',
              }}
            >
              {activeEvidence.canonical_json}
            </pre>
          </div>
        ) : null}
      </SlideOverDialog>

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
    </>
  );
}
